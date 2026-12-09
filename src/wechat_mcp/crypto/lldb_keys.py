# Copyright (C) 2026 wechat-mcp contributors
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

"""LLDB register inspection and breakpoint hooks for macOS WeChat encryption keys."""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from wechat_mcp.crypto.decrypt import PAGE_SZ, SQLITE_HDR, verify_page1_hmac
from wechat_mcp.mcp.errors import redact_sensitive
from wechat_mcp.private_files import (
    cross_process_file_lock,
    invoking_user_owner,
    open_private_input,
    private_output,
)

logger = logging.getLogger("wechat_mcp.crypto.lldb_keys")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_IGNORED_DB_SUFFIXES = (
    "-wal",
    "-shm",
    "-journal",
    "-first.material",
    "-incremental.material",
    "-last.material",
    ".kvdb",
    "-wal.db",
    "-shm.db",
    ".kvdb.db",
)
_SIP_ATTACH_INDICATORS = (
    "attach failed",
    "cannot attach",
    "not allowed to attach",
    "operation not permitted",
    "system integrity protection",
    "hardened runtime",
    "process exited with status = -1",
)


def _read_page1_safe(db_path: Path) -> Optional[bytes]:
    if db_path.is_symlink():
        return None
    try:
        fd = os.open(
            db_path,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0),
        )
    except OSError:
        return None
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size < PAGE_SZ:
                return None
            page1 = fh.read(PAGE_SZ)
            return page1 if len(page1) == PAGE_SZ else None
    except OSError:
        return None


def _resolve_contained_db(db_dir: Path, rel_path: str) -> Optional[Path]:
    if not isinstance(rel_path, str) or not rel_path or "\\" in rel_path or "\x00" in rel_path:
        return None
    rel_p = Path(rel_path)
    if rel_p.is_absolute() or ".." in rel_p.parts:
        return None
    try:
        db_root = db_dir.resolve()
    except OSError:
        return None
    curr = db_dir
    for part in rel_p.parts:
        if part in ("", "."):
            continue
        curr = curr / part
        if curr.is_symlink():
            return None
    try:
        resolved = curr.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(db_root):
        return None
    return curr


def get_key_registers(frame: Any) -> Tuple[Optional[int], Optional[int]]:
    """Extract (key_ptr, key_len) from stack frame supporting ARM64 and x86_64."""
    # 1. ARM64 calling convention: arg3=x3 (key_ptr), arg4=x4 (key_len)
    r_key = frame.FindRegister("x3")
    r_len = frame.FindRegister("x4")
    if r_key and r_key.IsValid() and r_len and r_len.IsValid():
        return r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned()

    # 2. x86_64 calling convention: arg3=rcx (key_ptr), arg4=r8 (key_len)
    r_key = frame.FindRegister("rcx")
    r_len = frame.FindRegister("r8")
    if r_key and r_key.IsValid() and r_len and r_len.IsValid():
        return r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned()

    return None, None


def get_mode_key_registers(frame: Any) -> Tuple[Optional[int], Optional[int]]:
    """Extract (key_ptr, key_len) for CCCryptorCreateWithMode (ARM64 x5/x6, x86_64 r9/stack)."""
    # 1. ARM64 calling convention: arg5=x5 (key_ptr), arg6=x6 (key_len)
    r_key = frame.FindRegister("x5")
    r_len = frame.FindRegister("x6")
    if r_key and r_key.IsValid() and r_len and r_len.IsValid():
        return r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned()

    # 2. x86_64 calling convention: arg5=r9 (key_ptr), arg6=[rsp+8] (key_len) with 32-byte fallback
    r_key = frame.FindRegister("r9")
    if r_key and r_key.IsValid():
        key_ptr = r_key.GetValueAsUnsigned()
        key_len: Optional[int] = None
        r_rsp = frame.FindRegister("rsp")
        if r_rsp and r_rsp.IsValid():
            rsp_val = r_rsp.GetValueAsUnsigned()
            if isinstance(rsp_val, int) and rsp_val > 0:
                try:
                    thread = frame.GetThread()
                    process = thread.GetProcess() if thread else None
                    if process is not None:
                        try:
                            import lldb  # type: ignore

                            err = lldb.SBError()
                        except ImportError:
                            class _FallbackError:
                                def Success(self) -> bool:
                                    return True

                            err = _FallbackError()
                        raw_len = process.ReadMemory(rsp_val + 8, 8, err)
                        if (
                            err.Success()
                            and isinstance(raw_len, (bytes, bytearray))
                            and len(raw_len) == 8
                        ):
                            key_len = struct.unpack("<Q", raw_len)[0]
                except Exception:
                    pass
        if key_len is None:
            key_len = 32
        return key_ptr, key_len

    return None, None


def get_pbkdf_passphrase_registers(
    frame: Any,
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int]]:
    """Extract (pw_ptr, pw_len, salt_ptr, salt_len) for CCKeyDerivationPBKDF."""
    for reg_names in (("x1", "x2", "x3", "x4"), ("rsi", "rdx", "rcx", "r8")):
        regs = [frame.FindRegister(name) for name in reg_names]
        if all(r is not None and r.IsValid() for r in regs):
            return (
                regs[0].GetValueAsUnsigned(),
                regs[1].GetValueAsUnsigned(),
                regs[2].GetValueAsUnsigned(),
                regs[3].GetValueAsUnsigned(),
            )
    return None, None, None, None


def get_openssl_pbkdf_registers(
    frame: Any,
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int]]:
    """Extract (pw_ptr, pw_len, salt_ptr, salt_len) for OpenSSL/BoringSSL PKCS5_PBKDF2_HMAC."""
    for reg_names in (("x0", "x1", "x2", "x3"), ("rdi", "rsi", "rdx", "rcx")):
        regs = [frame.FindRegister(name) for name in reg_names]
        if all(r is not None and r.IsValid() for r in regs):
            return (
                regs[0].GetValueAsUnsigned(),
                regs[1].GetValueAsUnsigned() & 0xFFFFFFFF,
                regs[2].GetValueAsUnsigned(),
                regs[3].GetValueAsUnsigned() & 0xFFFFFFFF,
            )
    return None, None, None, None


def get_evp_key_register(frame: Any) -> Optional[int]:
    """Extract key pointer (arg3) for EVP_CipherInit_ex (ARM64 x3, x86_64 rcx)."""
    for reg_name in ("x3", "rcx"):
        reg = frame.FindRegister(reg_name)
        if reg is not None and reg.IsValid():
            return reg.GetValueAsUnsigned()
    return None


def get_sqlite3_key_registers(
    frame: Any, *, v2: bool = False
) -> Tuple[Optional[int], Optional[int]]:
    """Extract (key_ptr, key_len) for sqlite3_key / sqlite3_key_v2."""
    pair_list = (
        (("x2", "x3"), ("rdx", "rcx"))
        if v2
        else (("x1", "x2"), ("rsi", "rdx"))
    )
    for ptr_name, len_name in pair_list:
        r_ptr = frame.FindRegister(ptr_name)
        r_len = frame.FindRegister(len_name)
        if r_ptr is not None and r_ptr.IsValid() and r_len is not None and r_len.IsValid():
            return r_ptr.GetValueAsUnsigned(), (r_len.GetValueAsUnsigned() & 0xFFFFFFFF)
    return None, None


def collect_target_databases(db_dir: Path) -> Dict[str, bytes]:
    """Pre-scan db_storage and return dict of rel_path -> 4096-byte page 1."""
    targets: Dict[str, bytes] = {}
    if db_dir.is_symlink() or not db_dir.is_dir():
        return targets

    db_root = db_dir.resolve()
    for root, dirs, files in os.walk(db_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        for f in sorted(files):
            if not f.endswith(".db"):
                continue
            if f.endswith(_IGNORED_DB_SUFFIXES):
                continue
            abs_p = Path(root) / f
            if abs_p.is_symlink():
                continue
            try:
                if not abs_p.resolve().is_relative_to(db_root):
                    continue
                rel_p = abs_p.relative_to(db_dir).as_posix()
                page1 = _read_page1_safe(abs_p)
                if page1 is not None and not page1.startswith(SQLITE_HDR):
                    targets[rel_p] = page1
            except OSError:
                continue
    return targets


def _grab_key_with_extractor(
    frame: Any,
    state: Dict[str, Any],
    extractor: Callable[[Any], Tuple[Optional[int], Optional[int]]],
) -> bool:
    """Shared CommonCrypto key-capture logic parameterized by register extractor."""
    try:
        key_ptr, key_len = extractor(frame)
        if not key_ptr or key_len != 32:
            return False

        process = frame.GetThread().GetProcess()
        try:
            # lldb SBProcess.ReadMemory(addr, size, error)
            import lldb  # type: ignore

            err = lldb.SBError()
            raw_key = process.ReadMemory(key_ptr, 32, err)
            if not err.Success() or not raw_key or not isinstance(raw_key, (bytes, bytearray)) or len(raw_key) != 32:
                return False
            key_bytes = bytes(raw_key)
        except Exception:
            return False

        seen_keys = state.setdefault("seen_keys", set())
        if key_bytes in seen_keys:
            return False
        seen_keys.add(key_bytes)

        target_dbs: Dict[str, bytes] = state.get("target_dbs", {})
        discovered: Dict[str, str] = state.setdefault("discovered", {})
        matched_any = False

        for rel_path, page1 in list(target_dbs.items()):
            if rel_path in discovered:
                continue
            if verify_page1_hmac(page1, key_bytes):
                discovered[rel_path] = key_bytes.hex()
                matched_any = True
                logger.info("Matched key for %s", rel_path)

        # If all target databases are matched, stop execution
        if target_dbs and len(discovered) >= len(target_dbs):
            state["complete"] = True

        return matched_any
    except Exception as e:
        logger.debug("Error in grab_key_from_frame: %s", e)
        return False


def grab_key_from_frame(frame: Any, state: Dict[str, Any]) -> bool:
    """Callback for CommonCrypto CCCrypt/CCCryptorCreate breakpoints."""
    return _grab_key_with_extractor(frame, state, get_key_registers)


def grab_mode_key_from_frame(frame: Any, state: Dict[str, Any]) -> bool:
    """Callback for CommonCrypto CCCryptorCreateWithMode breakpoints."""
    return _grab_key_with_extractor(frame, state, get_mode_key_registers)


def verify_keys_file(keys_file: Path, db_dir: Path) -> Dict[str, bool]:
    """Verify keys in JSON file against actual Page 1 headers in db_dir."""
    results: Dict[str, bool] = {}
    if keys_file.is_symlink() or not keys_file.is_file() or db_dir.is_symlink() or not db_dir.is_dir():
        return results

    try:
        with open_private_input(keys_file, require_owner=True) as f:
            data = json.load(f)
    except Exception as e:
        logger.error("Failed to parse keys file: %s", type(e).__name__)
        return results

    if not isinstance(data, dict):
        return results

    for rel_path, key_info in data.items():
        if not isinstance(rel_path, str) or rel_path.startswith("_"):
            continue
        db_path = _resolve_contained_db(db_dir, rel_path)
        if db_path is None:
            results[rel_path] = False
            continue

        raw_key = key_info.get("enc_key") if isinstance(key_info, dict) else key_info
        if not isinstance(raw_key, str):
            results[rel_path] = False
            continue
        try:
            key_bytes = bytes.fromhex(raw_key.strip())
        except ValueError:
            results[rel_path] = False
            continue
        if len(key_bytes) != 32:
            results[rel_path] = False
            continue

        page1 = _read_page1_safe(db_path)
        if page1 is None:
            results[rel_path] = False
            continue
        results[rel_path] = verify_page1_hmac(page1, key_bytes)

    return results


def find_wechat_pid() -> Optional[int]:
    """Find running WeChat PID via pgrep."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return None
    owner = invoking_user_owner()
    uid = owner[0] if owner is not None else geteuid()
    try:
        res = subprocess.run(
            ["pgrep", "-u", str(uid), "-x", "WeChat"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            pids = res.stdout.strip().split()
            return int(pids[0])
    except Exception:
        pass
    return None


def _validate_extracted_entries(raw: Any) -> Dict[str, Dict[str, str]]:
    if not isinstance(raw, dict):
        return {}
    validated: Dict[str, Dict[str, str]] = {}
    for rel, info in raw.items():
        if not isinstance(rel, str) or not rel or rel.startswith("_") or "\\" in rel:
            continue
        rel_p = Path(rel)
        if rel_p.is_absolute() or ".." in rel_p.parts:
            continue
        if not isinstance(info, dict):
            continue
        enc_key = info.get("enc_key")
        if not isinstance(enc_key, str) or not _HEX64_RE.fullmatch(enc_key.strip()):
            continue
        validated[rel] = {"enc_key": enc_key.strip().lower()}
    return validated


def run_lldb_extraction(
    db_dir: Path,
    output_keys_file: Path,
    pid: Optional[int] = None,
    timeout_seconds: int = 180,
    *,
    on_passphrase: Optional[Callable[[bytes], None]] = None,
) -> Dict[str, str]:
    """Launch LLDB process attached to WeChat, extract keys via breakpoints, and save JSON."""
    target_pid = pid if pid is not None else find_wechat_pid()
    if target_pid is None or isinstance(target_pid, bool) or target_pid <= 0:
        raise RuntimeError("WeChat process is not running. Please start WeChat first.")

    target_dbs = collect_target_databases(db_dir)
    if not target_dbs:
        logger.warning("No .db files found in target database directory")
        return {}

    with tempfile.TemporaryDirectory(prefix="wechat-keys-") as work_dir:
        work_path = Path(work_dir)
        os.chmod(work_path, 0o700)
        staged_keys = work_path / "keys.json"
        staged_passphrase = (work_path / "passphrase.key") if on_passphrase is not None else None
        # Keep the 5-arg call when unused so legacy test mocks on _capture_lldb_keys remain compatible.
        if staged_passphrase is not None:
            _capture_lldb_keys(
                target_pid,
                db_dir,
                target_dbs,
                staged_keys,
                timeout_seconds,
                staged_passphrase=staged_passphrase,
            )
        else:
            _capture_lldb_keys(
                target_pid,
                db_dir,
                target_dbs,
                staged_keys,
                timeout_seconds,
            )
        if staged_keys.is_symlink():
            return {}
        try:
            with staged_keys.open(encoding="utf-8") as source:
                raw = json.load(source)
        except (OSError, ValueError):
            return {}

        validated_new = _validate_extracted_entries(raw)
        if not validated_new:
            return {}

        with cross_process_file_lock(output_keys_file):
            merged: Dict[str, Any] = {}
            if output_keys_file.exists() or output_keys_file.is_symlink():
                try:
                    with open_private_input(output_keys_file, require_owner=True) as existing_fh:
                        existing_data = json.load(existing_fh)
                except FileNotFoundError:
                    existing_data = {}
                except (OSError, ValueError) as exc:
                    raise ValueError("Refusing to overwrite unreadable or invalid keys file") from exc
                if not isinstance(existing_data, dict):
                    raise ValueError("Refusing to overwrite non-object JSON keys file")
                merged.update(existing_data)

            merged.update(validated_new)
            with private_output(output_keys_file, "w", owner=invoking_user_owner()) as output:
                json.dump(merged, output, indent=2)

        if (
            on_passphrase is not None
            and staged_passphrase is not None
            and not staged_passphrase.is_symlink()
            and staged_passphrase.is_file()
        ):
            try:
                pp_hex = staged_passphrase.read_text(encoding="utf-8").strip()
                if _HEX64_RE.fullmatch(pp_hex):
                    on_passphrase(bytes.fromhex(pp_hex))
            except Exception as exc:
                logger.warning(
                    "Extracted keys saved, but passphrase callback failed (%s)",
                    type(exc).__name__,
                )
            finally:
                staged_passphrase.unlink(missing_ok=True)

        return {rel: info["enc_key"] for rel, info in validated_new.items()}


def _capture_lldb_keys(
    target_pid: int,
    db_dir: Path,
    target_dbs: Dict[str, bytes],
    staged_keys: Path,
    timeout_seconds: int,
    *,
    staged_passphrase: Optional[Path] = None,
) -> None:
    wait_seconds = max(1.0, float(timeout_seconds))
    outer_timeout = max(int(timeout_seconds) + 15, int(float(timeout_seconds) * 1.2) + 5)

    # Create temporary python script inside private 0o700 work_dir for LLDB to execute
    with tempfile.NamedTemporaryFile(
        "w",
        suffix=".py",
        dir=staged_keys.parent,
        delete=False,
        encoding="utf-8",
    ) as script_file:
        fchmod = getattr(os, "fchmod", None)
        if fchmod is not None:
            fchmod(script_file.fileno(), 0o600)
        script_code = f"""
import lldb
import json
import os
import struct
import hashlib
import hmac as hmac_mod
import tempfile
import time
from pathlib import Path

KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
PAGE_SZ = 4096
RESERVE_SZ = 80
PBKDF2_ROUNDS = 256000
SQLITE_HDR = b"SQLite format 3\\x00"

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

db_pages = {{}}
salt_to_rels = {{}}
db_dir = Path({json.dumps(str(db_dir))})
for rel in {json.dumps(list(target_dbs.keys()))}:
    p = db_dir / rel
    if not p.is_symlink() and p.is_file() and p.stat().st_size >= PAGE_SZ:
        with open(p, "rb") as f:
            page1 = f.read(PAGE_SZ)
        if len(page1) == PAGE_SZ and not page1.startswith(SQLITE_HDR):
            db_pages[rel] = page1
            salt_to_rels.setdefault(page1[:SALT_SZ], []).append(rel)

discovered = {{}}
seen_keys = set()
seen_pairs = set()
seen_sql_passphrases = set()
complete = False
output_path = Path({json.dumps(str(staged_keys))})
passphrase_output_raw = {json.dumps(str(staged_passphrase)) if staged_passphrase is not None else "None"}
passphrase_output_path = Path(passphrase_output_raw) if passphrase_output_raw else None

def _persist_discovered():
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=output_path.parent, delete=False, encoding="utf-8") as out_f:
            tmp_name = out_f.name
            if hasattr(os, "fchmod"):
                os.fchmod(out_f.fileno(), 0o600)
            json.dump(discovered, out_f, indent=2)
            out_f.flush()
        Path(tmp_name).replace(output_path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)

def _persist_passphrase(pw_bytes):
    if passphrase_output_path is None:
        return
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=passphrase_output_path.parent, delete=False, encoding="utf-8") as out_f:
            tmp_name = out_f.name
            if hasattr(os, "fchmod"):
                os.fchmod(out_f.fileno(), 0o600)
            out_f.write(pw_bytes.hex())
            out_f.flush()
        Path(tmp_name).replace(passphrase_output_path)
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
        if rel in discovered:
            continue
        if verify_page1(p1, key_bytes):
            discovered[rel] = {{"enc_key": key_bytes.hex()}}
            changed = True
    if changed:
        _persist_discovered()
    if db_pages and len(discovered) >= len(db_pages):
        complete = True
        return True
    return False

def _record_key_from_ptr(frame, key_ptr, key_len):
    try:
        if not key_ptr or key_len != KEY_SZ:
            return False
        process = frame.GetThread().GetProcess()
        err = lldb.SBError()
        raw_key = process.ReadMemory(key_ptr, KEY_SZ, err)
        if not err.Success() or not raw_key or not isinstance(raw_key, (bytes, bytearray)) or len(raw_key) != KEY_SZ:
            return False
        return _record_key_bytes(bytes(raw_key))
    except Exception:
        return False

def _derive_all_from_passphrase(pw_bytes):
    global complete
    changed = False
    for rel, p1 in db_pages.items():
        if rel in discovered:
            continue
        derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, p1[:SALT_SZ], PBKDF2_ROUNDS, dklen=KEY_SZ)
        if verify_page1(p1, derived):
            discovered[rel] = {{"enc_key": derived.hex()}}
            changed = True
    if changed:
        _persist_discovered()
    if db_pages and len(discovered) >= len(db_pages):
        complete = True
        return True
    return changed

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
        unmatched = [r for r in db_pages if r not in discovered]
        if unmatched:
            probe_rel = unmatched[0]
            probe_p1 = db_pages[probe_rel]
            probe_salt = probe_p1[:SALT_SZ]
            probe_pair = (pw_bytes, probe_salt)
            if probe_pair not in seen_pairs:
                derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, probe_salt, PBKDF2_ROUNDS, dklen=KEY_SZ)
                if verify_page1(probe_p1, derived):
                    _persist_passphrase(pw_bytes)
                    discovered[probe_rel] = {{"enc_key": derived.hex()}}
                    _persist_discovered()
                    _derive_all_from_passphrase(pw_bytes)
                    return True
                _remember_pair(probe_pair)
        return False

    derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, salt_bytes, PBKDF2_ROUNDS, dklen=KEY_SZ)
    for rel in rels:
        if verify_page1(db_pages[rel], derived):
            _persist_passphrase(pw_bytes)
            discovered[rel] = {{"enc_key": derived.hex()}}
            _persist_discovered()
            _derive_all_from_passphrase(pw_bytes)
            return True
    _remember_pair(pair)
    return False

def bp_pbkdf_callback(frame, bp_loc, dict_):
    try:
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
        return _record_key_from_ptr(frame, key_ptr, KEY_SZ)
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
    unmatched = [r for r in db_pages if r not in discovered]
    if unmatched:
        probe_rel = unmatched[0]
        probe_p1 = db_pages[probe_rel]
        derived = hashlib.pbkdf2_hmac("sha512", cand, probe_p1[:SALT_SZ], PBKDF2_ROUNDS, dklen=KEY_SZ)
        if verify_page1(probe_p1, derived):
            _persist_passphrase(cand)
            discovered[probe_rel] = {{"enc_key": derived.hex()}}
            _persist_discovered()
            _derive_all_from_passphrase(cand)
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

def bp_callback(frame, bp_loc, dict_):
    try:
        r_key = frame.FindRegister("x3")
        r_len = frame.FindRegister("x4")
        if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
            r_key = frame.FindRegister("rcx")
            r_len = frame.FindRegister("r8")
        if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
            return False
        return _record_key_from_ptr(frame, r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned())
    except Exception:
        return False

def bp_mode_callback(frame, bp_loc, dict_):
    try:
        r_key = frame.FindRegister("x5")
        r_len = frame.FindRegister("x6")
        if r_key and r_key.IsValid() and r_len and r_len.IsValid():
            return _record_key_from_ptr(frame, r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned())
        r_key = frame.FindRegister("r9")
        if not (r_key and r_key.IsValid()):
            return False
        key_len = KEY_SZ
        r_rsp = frame.FindRegister("rsp")
        if r_rsp and r_rsp.IsValid():
            err = lldb.SBError()
            raw_len = frame.GetThread().GetProcess().ReadMemory(r_rsp.GetValueAsUnsigned() + 8, 8, err)
            if err.Success() and isinstance(raw_len, (bytes, bytearray)) and len(raw_len) == 8:
                key_len = struct.unpack("<Q", raw_len)[0]
        return _record_key_from_ptr(frame, r_key.GetValueAsUnsigned(), key_len)
    except Exception:
        return False

def run_until(timeout_s):
    dbg = lldb.debugger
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
                if proc.GetState() in (lldb.eStateStopped, lldb.eStateExited, lldb.eStateDetached):
                    break
                time.sleep(0.05)
    finally:
        dbg.SetAsync(False)
"""
        script_file.write(script_code)
        script_file_path = script_file.name

    script_mod = Path(script_file_path).stem
    try:
        lldb_cmd = [
            "lldb",
            "--batch",
            "--no-lldbinit",
            "-p",
            str(target_pid),
            "-o",
            f"command script import {json.dumps(str(script_file_path))}",
            "-o",
            "process handle SIGPIPE SIGUSR1 SIGUSR2 SIGALRM SIGCHLD -p true -s false -n false",
            "-o",
            "breakpoint set -n CCKeyDerivationPBKDF",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_pbkdf_callback",
            "-o",
            "breakpoint set -n CCCrypt",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_callback",
            "-o",
            "breakpoint set -n CCCryptorCreate",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_callback",
            "-o",
            "breakpoint set -n CCCryptorCreateWithMode",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_mode_callback",
            "-o",
            "breakpoint set -n PKCS5_PBKDF2_HMAC",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_openssl_pbkdf_callback",
            "-o",
            "breakpoint set -n EVP_CipherInit_ex",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_evp_cipher_callback",
            "-o",
            "breakpoint set -n sqlite3_key",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_sqlite3_key_callback",
            "-o",
            "breakpoint set -n sqlite3_key_v2",
            "-o",
            f"breakpoint command add -F {script_mod}.bp_sqlite3_key_v2_callback",
            "-o",
            f"script {script_mod}.run_until({wait_seconds!r})",
            "-o",
            "process detach",
            "-o",
            "quit",
        ]
        proc = subprocess.run(
            lldb_cmd,
            timeout=outer_timeout,
            capture_output=True,
            text=True,
            start_new_session=True,
        )
        _log_lldb_diagnostics(
            logger,
            proc,
            has_output=staged_keys.is_file(),
            restricted_msg=(
                "LLDB could not attach to WeChat (SIP/Hardened Runtime restriction). "
                "Try 'wechat-mcp keys --shadow-bootstrap' or 'wechat-mcp keys --discover-external'."
            ),
            exit_prefix="LLDB exited with code %s without extracting keys",
        )
    except subprocess.TimeoutExpired:
        logger.warning(
            "LLDB capture timed out after %ds; attempting best-effort detach",
            outer_timeout,
        )
        try:
            subprocess.run(
                [
                    "lldb",
                    "--batch",
                    "--no-lldbinit",
                    "-p",
                    str(target_pid),
                    "-o",
                    "process detach",
                    "-o",
                    "quit",
                ],
                timeout=5,
                capture_output=True,
                text=True,
                start_new_session=True,
            )
        except Exception:
            pass
    except Exception as e:
        logger.error("LLDB execution error: %s", type(e).__name__)
    finally:
        try:
            os.unlink(script_file_path)
        except OSError:
            pass


def _log_lldb_diagnostics(
    log: logging.Logger,
    proc: Any,
    *,
    has_output: bool,
    restricted_msg: str,
    exit_prefix: str,
) -> None:
    """Log redacted attach-restriction or non-zero LLDB exit diagnostics safely."""
    stdout_txt = proc.stdout if isinstance(getattr(proc, "stdout", None), str) else ""
    stderr_txt = proc.stderr if isinstance(getattr(proc, "stderr", None), str) else ""
    combined_low = (stdout_txt + "\n" + stderr_txt).lower()
    if any(ind in combined_low for ind in _SIP_ATTACH_INDICATORS):
        log.warning("%s", restricted_msg)
        return
    returncode = getattr(proc, "returncode", None)
    if isinstance(returncode, int) and returncode != 0 and not has_output:
        diag = redact_sensitive((stderr_txt or stdout_txt).strip()[:200])
        if diag:
            log.warning(f"{exit_prefix}: %s", returncode, diag)
        else:
            log.warning(exit_prefix, returncode)
