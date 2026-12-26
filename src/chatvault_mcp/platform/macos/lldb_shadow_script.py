# Copyright (C) 2026 chatvault-mcp contributors
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Standalone LLDB Python hook script template for macOS shadow WeChat key capture."""
import hashlib
import hmac as hmac_mod
import json
import os
from pathlib import Path
import struct
import tempfile
import time

try:
    import lldb
except ImportError:  # pragma: no cover
    lldb = None

KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
PAGE_SZ = 4096
RESERVE_SZ = 80
PBKDF2_ROUNDS = 256000
SQLITE_HDR = b"SQLite format 3\x00"


def derive_mac_key(enc_key, salt):
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)


def verify_page1(page1, enc_key):
    if len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mac_key = derive_mac_key(enc_key, salt)
    data = page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ]
    stored = page1[PAGE_SZ - HMAC_SZ : PAGE_SZ]
    hm = hmac_mod.new(mac_key, data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hmac_mod.compare_digest(hm.digest(), stored)


_DB_DIR_PLACEHOLDER = "__WECHAT_MCP_DB_DIR__"
db_pages = {}
salt_to_rels = {}
db_dir = Path("__WECHAT_MCP_DB_DIR__")
_target_dbs = ["__WECHAT_MCP_TARGET_DBS__"]
if str(db_dir) != _DB_DIR_PLACEHOLDER:
    for rel in _target_dbs:
        p = db_dir / rel
        if not p.is_symlink() and p.is_file() and p.stat().st_size >= PAGE_SZ:
            with open(p, "rb") as f:
                p1 = f.read(PAGE_SZ)
            if len(p1) == PAGE_SZ and not p1.startswith(SQLITE_HDR):
                db_pages[rel] = p1
                salt_to_rels.setdefault(p1[:SALT_SZ], []).append(rel)

capture_state = {"passphrase_hex": None, "keys": {}}
seen_keys = set()
seen_pairs = set()
seen_sql_passphrases = set()
complete = False
output_path = Path("__WECHAT_MCP_OUTPUT_PATH__")


def _persist_capture():
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", dir=output_path.parent, delete=False, encoding="utf-8"
        ) as out_f:
            tmp_name = out_f.name
            if hasattr(os, "fchmod"):
                os.fchmod(out_f.fileno(), 0o600)
            json.dump(capture_state, out_f, indent=2)
            out_f.flush()
        Path(tmp_name).replace(output_path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)


def _record_key_bytes(key_bytes):
    global complete
    if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) != KEY_SZ:
        return False
    key_bytes = bytes(key_bytes)
    if key_bytes in seen_keys:
        return False
    seen_keys.add(key_bytes)
    changed = False
    for rel, p1 in db_pages.items():
        if rel in capture_state["keys"]:
            continue
        if verify_page1(p1, key_bytes):
            capture_state["keys"][rel] = key_bytes.hex()
            changed = True
    if changed:
        _persist_capture()
    if db_pages and len(capture_state["keys"]) >= len(db_pages):
        complete = True
        return True
    return False


def _read_key_from_ptr(frame, key_ptr, key_len):
    try:
        if not key_ptr or key_len != KEY_SZ:
            return False
        process = frame.GetThread().GetProcess()
        err = lldb.SBError()
        raw_key = process.ReadMemory(key_ptr, KEY_SZ, err)
        if not err.Success() or not isinstance(raw_key, (bytes, bytearray)) or len(raw_key) != KEY_SZ:
            return False
        return _record_key_bytes(bytes(raw_key))
    except Exception:
        return False


def _handle_pbkdf_bytes(pw_bytes, salt_bytes):
    pair = (pw_bytes, salt_bytes)
    if pair in seen_pairs:
        return False

    def _remember_pair(item):
        if len(seen_pairs) < 4096:
            seen_pairs.add(item)

    rels = salt_to_rels.get(salt_bytes, [])
    if not rels:
        for rel, p1 in db_pages.items():
            mac_salt = bytes(b ^ 0x3A for b in p1[:SALT_SZ])
            if salt_bytes == mac_salt and verify_page1(p1, pw_bytes):
                _remember_pair(pair)
                return _record_key_bytes(pw_bytes)
        _remember_pair(pair)
        if db_pages:
            first_rel = next(iter(db_pages))
            first_p1 = db_pages[first_rel]
            first_salt = first_p1[:SALT_SZ]
            probe_pair = (pw_bytes, first_salt)
            if probe_pair not in seen_pairs:
                derived = hashlib.pbkdf2_hmac(
                    "sha512", pw_bytes, first_salt, PBKDF2_ROUNDS, dklen=KEY_SZ
                )
                if verify_page1(first_p1, derived):
                    capture_state["passphrase_hex"] = pw_bytes.hex()
                    capture_state["keys"][first_rel] = derived.hex()
                    _persist_capture()
                    globals()["complete"] = True
                    return True
                _remember_pair(probe_pair)
        return False

    derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, salt_bytes, PBKDF2_ROUNDS, dklen=KEY_SZ)
    for rel in rels:
        if verify_page1(db_pages[rel], derived):
            capture_state["passphrase_hex"] = pw_bytes.hex()
            capture_state["keys"][rel] = derived.hex()
            _persist_capture()
            globals()["complete"] = True
            return True
    _remember_pair(pair)
    return False


def _pbkdf_args_compatible(frame):
    try:
        for names, checks in (
            (("x0", "x5", "x6"), ((0, 2), (1, 5), (2, PBKDF2_ROUNDS))),
            (("rdi", "r9"), ((0, 2), (1, 5))),
        ):
            regs = [frame.FindRegister(n) for n in names]
            if all(r and r.IsValid() for r in regs):
                values = [r.GetValueAsUnsigned() for r in regs]
                return all(values[idx] == expected for idx, expected in checks)
    except Exception:
        pass
    return True


def bp_pbkdf_callback(frame, bp_loc, dict_):
    try:
        if not _pbkdf_args_compatible(frame):
            return False
        regs_pair = None
        for names in (("x1", "x2", "x3", "x4"), ("rsi", "rdx", "rcx", "r8")):
            regs = [frame.FindRegister(n) for n in names]
            if all(r and r.IsValid() for r in regs):
                regs_pair = [r.GetValueAsUnsigned() for r in regs]
                break
        if regs_pair is None:
            return False
        pw_ptr, pw_len, salt_ptr, salt_len = regs_pair
        if not pw_ptr or pw_len != KEY_SZ or not salt_ptr or salt_len != SALT_SZ:
            return False

        process = frame.GetThread().GetProcess()
        err_pw = lldb.SBError()
        raw_pw = process.ReadMemory(pw_ptr, KEY_SZ, err_pw)
        err_salt = lldb.SBError()
        raw_salt = process.ReadMemory(salt_ptr, SALT_SZ, err_salt)
        if (
            not err_pw.Success()
            or not err_salt.Success()
            or not isinstance(raw_pw, (bytes, bytearray))
            or not isinstance(raw_salt, (bytes, bytearray))
            or len(raw_pw) != KEY_SZ
            or len(raw_salt) != SALT_SZ
        ):
            return False

        return _handle_pbkdf_bytes(bytes(raw_pw), bytes(raw_salt))
    except Exception:
        return False


def bp_openssl_pbkdf_callback(frame, bp_loc, dict_):
    try:
        regs_pair = None
        for names in (("x0", "x1", "x2", "x3"), ("rdi", "rsi", "rdx", "rcx")):
            regs = [frame.FindRegister(n) for n in names]
            if all(r and r.IsValid() for r in regs):
                regs_pair = [r.GetValueAsUnsigned() for r in regs]
                break
        if regs_pair is None:
            return False
        pw_ptr = regs_pair[0]
        pw_len = regs_pair[1] & 0xFFFFFFFF
        salt_ptr = regs_pair[2]
        salt_len = regs_pair[3] & 0xFFFFFFFF
        if not pw_ptr or pw_len not in (KEY_SZ, KEY_SZ * 2) or not salt_ptr or salt_len != SALT_SZ:
            return False

        process = frame.GetThread().GetProcess()
        err_pw = lldb.SBError()
        raw_pw = process.ReadMemory(pw_ptr, pw_len, err_pw)
        err_salt = lldb.SBError()
        raw_salt = process.ReadMemory(salt_ptr, SALT_SZ, err_salt)
        if (
            not err_pw.Success()
            or not err_salt.Success()
            or not isinstance(raw_pw, (bytes, bytearray))
            or not isinstance(raw_salt, (bytes, bytearray))
            or len(raw_pw) != pw_len
            or len(raw_salt) != SALT_SZ
        ):
            return False

        pw_bytes = bytes(raw_pw)
        if pw_len == KEY_SZ * 2:
            try:
                pw_bytes = bytes.fromhex(pw_bytes.decode("ascii"))
            except Exception:
                return False
        return _handle_pbkdf_bytes(pw_bytes, bytes(raw_salt))
    except Exception:
        return False


def bp_evp_cipher_callback(frame, bp_loc, dict_):
    try:
        key_ptr = None
        for rname in ("x3", "rcx"):
            reg = frame.FindRegister(rname)
            if reg and reg.IsValid():
                key_ptr = reg.GetValueAsUnsigned()
                break
        if not key_ptr:
            return False
        return _read_key_from_ptr(frame, key_ptr, KEY_SZ)
    except Exception:
        return False


def _handle_sqlite3_key_frame(frame, v2):
    regs = None
    pairs = (("x2", "x3"), ("rdx", "rcx")) if v2 else (("x1", "x2"), ("rsi", "rdx"))
    for p_name, l_name in pairs:
        rp = frame.FindRegister(p_name)
        rl = frame.FindRegister(l_name)
        if rp and rp.IsValid() and rl and rl.IsValid():
            regs = (rp.GetValueAsUnsigned(), rl.GetValueAsUnsigned() & 0xFFFFFFFF)
            break
    if regs is None:
        return False
    key_ptr, key_len = regs
    if not key_ptr or key_len not in (KEY_SZ, KEY_SZ * 2, 99):
        return False
    process = frame.GetThread().GetProcess()
    err = lldb.SBError()
    raw = process.ReadMemory(key_ptr, key_len, err)
    if not err.Success() or not isinstance(raw, (bytes, bytearray)) or len(raw) != key_len:
        return False
    raw_b = bytes(raw)
    if key_len == 99:
        if not (raw_b.startswith(b"x'") and raw_b.endswith(b"'")):
            return False
        try:
            cand = bytes.fromhex(raw_b[2:66].decode("ascii"))
        except Exception:
            return False
        return _record_key_bytes(cand)
    if key_len == KEY_SZ * 2:
        try:
            cand = bytes.fromhex(raw_b.decode("ascii"))
        except Exception:
            return False
    else:
        cand = raw_b
    if _record_key_bytes(cand):
        return True
    if cand in seen_sql_passphrases:
        return complete
    if len(seen_sql_passphrases) < 1024:
        seen_sql_passphrases.add(cand)
    if db_pages:
        first_rel = next(iter(db_pages))
        first_p1 = db_pages[first_rel]
        derived = hashlib.pbkdf2_hmac(
            "sha512", cand, first_p1[:SALT_SZ], PBKDF2_ROUNDS, dklen=KEY_SZ
        )
        if verify_page1(first_p1, derived):
            capture_state["passphrase_hex"] = cand.hex()
            capture_state["keys"][first_rel] = derived.hex()
            _persist_capture()
            globals()["complete"] = True
            return True
    return False


def bp_sqlite3_key_callback(frame, bp_loc, dict_):
    try:
        return _handle_sqlite3_key_frame(frame, False)
    except Exception:
        return False


def bp_sqlite3_key_v2_callback(frame, bp_loc, dict_):
    try:
        return _handle_sqlite3_key_frame(frame, True)
    except Exception:
        return False


def bp_crypt_callback(frame, bp_loc, dict_):
    try:
        r_key = frame.FindRegister("x3")
        r_len = frame.FindRegister("x4")
        if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
            r_key = frame.FindRegister("rcx")
            r_len = frame.FindRegister("r8")
        if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
            return False
        return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned())
    except Exception:
        return False


def bp_mode_callback(frame, bp_loc, dict_):
    try:
        r_key = frame.FindRegister("x5")
        r_len = frame.FindRegister("x6")
        if r_key and r_key.IsValid() and r_len and r_len.IsValid():
            return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned())
        r_key = frame.FindRegister("r9")
        if not (r_key and r_key.IsValid()):
            return False
        key_len = KEY_SZ
        r_rsp = frame.FindRegister("rsp")
        if r_rsp and r_rsp.IsValid():
            err = lldb.SBError()
            raw_len = frame.GetThread().GetProcess().ReadMemory(
                r_rsp.GetValueAsUnsigned() + 8, 8, err
            )
            if err.Success() and isinstance(raw_len, (bytes, bytearray)) and len(raw_len) == 8:
                key_len = struct.unpack("<Q", raw_len)[0]
        return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), key_len)
    except Exception:
        return False


def run_until(timeout_s, kill_on_exit=False):
    dbg = lldb.debugger if lldb is not None else None
    tgt = dbg.GetSelectedTarget() if dbg else None
    proc = tgt.GetProcess() if tgt else None
    if not proc or not proc.IsValid():
        return
    dbg.SetAsync(True)
    try:
        proc.Continue()
        deadline = time.monotonic() + float(timeout_s)
        while time.monotonic() < deadline:
            if complete:
                break
            st = proc.GetState()
            if st in (lldb.eStateExited, lldb.eStateDetached):
                break
            time.sleep(0.1)
        st = proc.GetState()
        if st not in (lldb.eStateExited, lldb.eStateDetached):
            if st != lldb.eStateStopped:
                proc.Stop()
            for _ in range(40):
                if proc.GetState() in (
                    lldb.eStateStopped,
                    lldb.eStateExited,
                    lldb.eStateDetached,
                ):
                    break
                time.sleep(0.05)
            if kill_on_exit and proc.GetState() not in (lldb.eStateExited, lldb.eStateDetached):
                proc.Kill()
    finally:
        dbg.SetAsync(False)
