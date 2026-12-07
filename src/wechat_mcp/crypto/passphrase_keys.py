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

"""SQLCipher 4 passphrase derivation, no-SIP APFS shadow bootstrap, and BYOK key import."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from wechat_mcp.config import get_user_home
from wechat_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ, verify_page1_hmac
from wechat_mcp.private_files import _make_private_directory, invoking_user_owner, private_output

logger = logging.getLogger("wechat_mcp.crypto.passphrase_keys")

SQLCIPHER4_PBKDF2_ITERATIONS = 256_000
SHADOW_SKIP_DIRS = frozenset(
    {"msg", "cache", "log", "temp", "Crashpad", "Backup", "Sns", "Thumb"}
)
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
_WECHAT_BUNDLE_ID = "com.tencent.xinWeChat"
_DEFAULT_SOURCE_APP = Path("/Applications/WeChat.app")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def parse_passphrase_bytes(raw: Union[str, bytes, bytearray]) -> bytes:
    """Parse a 32-byte passphrase from raw bytes or an optional-0x 64-char hex string."""
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if len(raw_bytes) != KEY_SZ:
            raise ValueError(f"Passphrase must be {KEY_SZ} raw bytes (got {len(raw_bytes)})")
        return raw_bytes

    if isinstance(raw, str):
        cleaned = raw.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        if not _HEX_64_RE.fullmatch(cleaned):
            raise ValueError(
                "Passphrase hex string must be 64 hexadecimal characters (optionally 0x-prefixed)"
            )
        return bytes.fromhex(cleaned)

    raise ValueError("Passphrase must be 32 raw bytes or a 64-character hex string")


def derive_db_key_from_passphrase(passphrase: Union[bytes, str], salt: bytes) -> bytes:
    """Derive a 32-byte SQLCipher 4 database encryption key via PBKDF2-HMAC-SHA512."""
    passphrase_bytes = parse_passphrase_bytes(passphrase)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_SZ:
        raise ValueError(f"Database salt must be exactly {SALT_SZ} bytes")
    return hashlib.pbkdf2_hmac(
        "sha512",
        passphrase_bytes,
        bytes(salt),
        SQLCIPHER4_PBKDF2_ITERATIONS,
        dklen=KEY_SZ,
    )


def _collect_real_db_pages(db_dir: Path) -> Dict[str, bytes]:
    """Walk *db_dir* without following symlinks and read 4096-byte page 1 for real .db shards."""
    pages: Dict[str, bytes] = {}
    if not db_dir.is_dir():
        return pages

    for root, dirs, files in os.walk(db_dir, followlinks=False):
        root_path = Path(root)
        dirs[:] = sorted(d for d in dirs if not (root_path / d).is_symlink())
        for fname in sorted(files):
            if not fname.endswith(".db") or fname.endswith(_IGNORED_DB_SUFFIXES):
                continue
            abs_p = root_path / fname
            if abs_p.is_symlink() or not abs_p.is_file():
                continue
            try:
                if abs_p.stat().st_size < PAGE_SZ:
                    continue
                with abs_p.open("rb") as fh:
                    page1 = fh.read(PAGE_SZ)
                if len(page1) == PAGE_SZ:
                    rel_p = abs_p.relative_to(db_dir).as_posix()
                    pages[rel_p] = page1
            except OSError:
                continue
    return pages


def derive_all_db_keys_from_passphrase(
    passphrase: Union[bytes, str],
    db_dir: Path,
) -> Dict[str, Dict[str, str]]:
    """Derive and HMAC-verify per-shard encryption keys across *db_dir* offline."""
    passphrase_bytes = parse_passphrase_bytes(passphrase)
    root = Path(db_dir).expanduser()
    if not root.is_dir():
        return {}

    db_pages = _collect_real_db_pages(root)
    derived_by_salt: Dict[bytes, bytes] = {}
    verified: Dict[str, Dict[str, str]] = {}

    for rel_path, page1 in db_pages.items():
        salt = page1[:SALT_SZ]
        enc_key = derived_by_salt.get(salt)
        if enc_key is None:
            enc_key = derive_db_key_from_passphrase(passphrase_bytes, salt)
            derived_by_salt[salt] = enc_key
        if verify_page1_hmac(page1, enc_key):
            verified[rel_path] = {"enc_key": enc_key.hex()}

    return verified


def _read_regular_text(path: Path) -> str:
    """Read UTF-8 text from a non-symlink regular file without mutating its permissions."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8-sig") as fh:
        return fh.read()


def _load_existing_keys_json(keys_file: Path) -> Dict[str, Any]:
    """Load an existing keys.json strictly without following symlinks or overwriting invalid JSON."""
    if keys_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink keys file: {keys_file}")
    if not keys_file.exists():
        return {}
    if not keys_file.is_file():
        raise ValueError(f"Keys file path is not a regular file: {keys_file}")
    try:
        raw_text = _read_regular_text(keys_file)
        data = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid JSON in existing keys file: {keys_file}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Existing keys file must contain a JSON object: {keys_file}")
    return data


def _merge_and_write_keys_json(
    keys_file: Path,
    verified_keys: Dict[str, Dict[str, str]],
) -> None:
    """Safely merge verified keys into *keys_file* using owner-only 0600 atomic writes."""
    existing = _load_existing_keys_json(keys_file)
    for rel_path, info in verified_keys.items():
        existing[rel_path] = {"enc_key": info["enc_key"]}
    with private_output(keys_file, "w", owner=invoking_user_owner()) as out_f:
        json.dump(existing, out_f, indent=2)


def _read_bundle_version(app_path: Path) -> Optional[Tuple[str, str]]:
    """Return (CFBundleShortVersionString, CFBundleVersion) if readable from Info.plist."""
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    try:
        with plist_path.open("rb") as fh:
            info = plistlib.load(fh)
        short_ver = str(info.get("CFBundleShortVersionString") or "")
        build_ver = str(info.get("CFBundleVersion") or "")
        if short_ver or build_ver:
            return short_ver, build_ver
    except Exception:
        return None
    return None


def _subtree_has_skips_or_symlinks(root_dir: Path, skip_dirs: Iterable[str]) -> bool:
    """Return True if *root_dir* contains any symlink or skipped subdirectory."""
    skip_set = set(skip_dirs)
    for dirpath, dirs, files in os.walk(root_dir, followlinks=False):
        current = Path(dirpath)
        for d in dirs:
            if d in skip_set or (current / d).is_symlink():
                return True
        for f in files:
            if (current / f).is_symlink():
                return True
    return False


def _tighten_tree_permissions(root: Path) -> None:
    """Enforce 0700 on directories and strip group/other permission bits on files."""
    if root.is_symlink():
        return
    if root.is_file():
        mode = root.stat().st_mode & 0o700
        os.chmod(root, mode)
        return
    if not root.is_dir():
        return

    os.chmod(root, 0o700)
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        if not dp.is_symlink():
            os.chmod(dp, 0o700)
        for fname in files:
            fp = dp / fname
            if not fp.is_symlink() and fp.is_file():
                os.chmod(fp, fp.stat().st_mode & 0o700)
        dirs[:] = [d for d in dirs if not (dp / d).is_symlink()]


def _apfs_clone_path(src: Path, dst: Path) -> None:
    """Clone *src* to *dst* via APFS `cp -cR`, falling back to standard copy if unsupported."""
    try:
        subprocess.run(
            ["cp", "-cR", str(src), str(dst)],
            check=True,
            capture_output=True,
            text=True,
        )
    except (subprocess.CalledProcessError, OSError):
        if dst.exists():
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            else:
                dst.unlink(missing_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, symlinks=False, ignore_dangling_symlinks=True)
        else:
            shutil.copy2(src, dst)


def _clone_filtered_tree(src_dir: Path, dst_dir: Path) -> None:
    """Clone *src_dir* into *dst_dir*, skipping SHADOW_SKIP_DIRS and all symlinks."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dst_dir, 0o700)

    with os.scandir(src_dir) as it:
        entries = sorted(it, key=lambda e: e.name)

    for entry in entries:
        if entry.is_symlink():
            continue
        src_item = Path(entry.path)
        dst_item = dst_dir / entry.name
        if entry.is_dir(follow_symlinks=False):
            if entry.name in SHADOW_SKIP_DIRS:
                continue
            if _subtree_has_skips_or_symlinks(src_item, SHADOW_SKIP_DIRS):
                _clone_filtered_tree(src_item, dst_item)
            else:
                _apfs_clone_path(src_item, dst_item)
                _tighten_tree_permissions(dst_item)
        elif entry.is_file(follow_symlinks=False):
            _apfs_clone_path(src_item, dst_item)
            _tighten_tree_permissions(dst_item)


class ShadowWeChatBootstrap:
    """No-SIP APFS shadow WeChat bootstrap and LLDB passphrase capture."""

    def __init__(self, work_root: Optional[Path] = None) -> None:
        default_root = get_user_home() / "Library" / "Application Support" / "wechat-mcp"
        self.work_root = Path(work_root).expanduser() if work_root is not None else default_root
        self.shadow_app_path = self.work_root / "shadow-app" / "WeChat.app"
        self.shadow_home_path = self.work_root / "shadow-home"

    def _validate_shadow_home_boundary(
        self,
        shadow_home: Path,
        *,
        parent_boundary: Optional[Path] = None,
    ) -> Path:
        """Ensure *shadow_home* is safe to manage/delete inside its parent boundary."""
        if ".." in shadow_home.parts:
            raise ValueError(f"Refusing path traversal in shadow_home: {shadow_home}")
        if shadow_home.is_symlink():
            raise ValueError(f"Refusing symlinked shadow_home: {shadow_home}")

        resolved = shadow_home.resolve()
        parent_resolved = shadow_home.parent.resolve()
        if resolved == parent_resolved or resolved.parent != parent_resolved:
            raise ValueError(f"shadow_home escapes its parent directory: {shadow_home}")

        if parent_boundary is not None:
            boundary_resolved = Path(parent_boundary).expanduser().resolve()
            if resolved == boundary_resolved or not resolved.is_relative_to(boundary_resolved):
                raise ValueError(f"shadow_home is outside parent boundary: {shadow_home}")

        user_home = get_user_home().resolve()
        real_container = (user_home / "Library" / "Containers" / _WECHAT_BUNDLE_ID).resolve()
        protected = {
            Path("/"),
            Path.home().resolve(),
            user_home,
            self.work_root.resolve(),
            Path(tempfile.gettempdir()).resolve(),
        }
        if len(resolved.parts) < 3 or resolved in protected:
            raise ValueError(f"Refusing protected path as shadow_home: {shadow_home}")
        if (
            resolved == real_container
            or resolved.is_relative_to(real_container)
            or real_container.is_relative_to(resolved)
        ):
            raise ValueError(f"Refusing real WeChat container path as shadow_home: {shadow_home}")

        return resolved

    def prepare_shadow_app(
        self,
        source_app: Path = _DEFAULT_SOURCE_APP,
        dest_app: Optional[Path] = None,
        *,
        force_rebuild: bool = False,
    ) -> Path:
        """Copy WeChat.app via ditto and ad-hoc sign the copy without touching source_app."""
        source = Path(source_app).expanduser()
        dest = Path(dest_app).expanduser() if dest_app is not None else self.shadow_app_path

        if dest.is_symlink():
            raise ValueError(f"Refusing symlink destination for shadow app: {dest}")

        src_resolved = source.resolve()
        dst_resolved = dest.resolve()
        system_wechat = _DEFAULT_SOURCE_APP.resolve()
        if (
            dst_resolved == src_resolved
            or dst_resolved == system_wechat
            or system_wechat in dst_resolved.parents
            or src_resolved in dst_resolved.parents
        ):
            raise ValueError(f"Refusing to modify source WeChat bundle: {dest}")

        if not source.is_dir():
            raise FileNotFoundError(f"Source WeChat.app not found: {source}")

        src_ver = _read_bundle_version(source)
        if not force_rebuild and dest.is_dir() and src_ver is not None:
            dst_ver = _read_bundle_version(dest)
            shadow_bin = dest / "Contents" / "MacOS" / "WeChat"
            if dst_ver == src_ver and shadow_bin.is_file():
                return dest

        _make_private_directory(dest.parent, invoking_user_owner())
        if dest.exists():
            shutil.rmtree(dest)

        try:
            subprocess.run(
                ["ditto", str(source), str(dest)],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["codesign", "--force", "--deep", "--sign", "-", str(dest)],
                check=True,
                capture_output=True,
                text=True,
            )
        except Exception:
            if dest.exists() and not dest.is_symlink():
                shutil.rmtree(dest, ignore_errors=True)
            raise

        return dest

    def prepare_shadow_home(
        self,
        account_dir: Path,
        shadow_home: Optional[Path] = None,
    ) -> Path:
        """Create an isolated APFS-cloned shadow container home with 0700 permissions."""
        src_account = Path(account_dir).expanduser()
        if src_account.is_symlink() or not src_account.is_dir():
            raise FileNotFoundError(f"WeChat account directory not found: {src_account}")

        target_home = (
            Path(shadow_home).expanduser()
            if shadow_home is not None
            else self.shadow_home_path
        )
        self._validate_shadow_home_boundary(target_home)

        if target_home.exists():
            self.cleanup_shadow_home(target_home)

        owner = invoking_user_owner()
        _make_private_directory(target_home, owner)
        os.chmod(target_home, 0o700)

        parts = src_account.parts
        rel_account: Optional[Path] = None
        for idx in range(len(parts) - 2):
            if parts[idx] == "Library" and parts[idx + 1] == "Containers":
                rel_account = Path(*parts[idx:])
                break
        if rel_account is None:
            if "xwechat_files" in parts:
                xwf_idx = parts.index("xwechat_files")
                rel_tail = Path(*parts[xwf_idx:])
            else:
                rel_tail = Path("xwechat_files") / src_account.name
            rel_account = (
                Path("Library")
                / "Containers"
                / _WECHAT_BUNDLE_ID
                / "Data"
                / "Documents"
                / rel_tail
            )

        dest_account = target_home / rel_account
        _make_private_directory(dest_account.parent, owner)
        _clone_filtered_tree(src_account, dest_account)

        sibling_all_users = src_account.parent / "all_users"
        if (
            src_account.name != "all_users"
            and sibling_all_users.is_dir()
            and not sibling_all_users.is_symlink()
        ):
            _clone_filtered_tree(sibling_all_users, dest_account.parent / "all_users")

        _tighten_tree_permissions(target_home)
        return target_home

    def cleanup_shadow_home(
        self,
        shadow_home: Optional[Path] = None,
        *,
        parent_boundary: Optional[Path] = None,
    ) -> bool:
        """Safely remove temporary *shadow_home* after verifying parent boundary checks."""
        target = (
            Path(shadow_home).expanduser()
            if shadow_home is not None
            else self.shadow_home_path
        )
        self._validate_shadow_home_boundary(target, parent_boundary=parent_boundary)
        if not target.exists():
            return False
        if not target.is_dir():
            raise ValueError(f"Expected shadow_home directory, found non-directory: {target}")
        shutil.rmtree(target)
        return True

    def _resolve_shadow_binary(self, shadow_app: Path) -> Path:
        """Locate the Mach-O executable inside *shadow_app*."""
        direct = shadow_app / "Contents" / "MacOS" / "WeChat"
        if direct.is_file():
            return direct
        macos_dir = shadow_app / "Contents" / "MacOS"
        if macos_dir.is_dir():
            for child in sorted(macos_dir.iterdir()):
                if child.is_file() and not child.is_symlink():
                    return child
        raise FileNotFoundError(f"Shadow WeChat executable not found in: {shadow_app}")

    def _capture_shadow_lldb(
        self,
        shadow_app: Path,
        shadow_home: Path,
        db_dir: Path,
        target_dbs: Dict[str, bytes],
        timeout_seconds: int,
        *,
        pid: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Launch or attach LLDB to *shadow_app* hooking PBKDF and CommonCrypto primitives."""
        shadow_binary = self._resolve_shadow_binary(shadow_app)

        with tempfile.TemporaryDirectory(prefix="wechat-shadow-keys-") as work_dir:
            work_path = Path(work_dir)
            os.chmod(work_path, 0o700)
            staged_capture = work_path / "capture.json"
            script_path = work_path / "lldb_shadow_hook.py"

            script_code = f"""
import lldb
import json
import os
import struct
import hashlib
import hmac as hmac_mod
import tempfile
from pathlib import Path

KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
PAGE_SZ = 4096
RESERVE_SZ = 80
PBKDF2_ROUNDS = 256000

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
            p1 = f.read(PAGE_SZ)
        if len(p1) == PAGE_SZ:
            db_pages[rel] = p1
            salt_to_rels.setdefault(p1[:SALT_SZ], []).append(rel)

capture_state = {{"passphrase_hex": None, "keys": {{}}}}
seen_keys = set()
seen_passphrases = set()
output_path = Path({json.dumps(str(staged_capture))})

def _persist_capture():
    with tempfile.NamedTemporaryFile("w", dir=output_path.parent, delete=False, encoding="utf-8") as out_f:
        os.fchmod(out_f.fileno(), 0o600)
        json.dump(capture_state, out_f, indent=2)
    Path(out_f.name).replace(output_path)

def _record_key_bytes(key_bytes):
    if len(key_bytes) != KEY_SZ or key_bytes in seen_keys:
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
    return bool(db_pages) and len(capture_state["keys"]) >= len(db_pages)

def _read_key_from_ptr(frame, key_ptr, key_len):
    if not key_ptr or key_len != KEY_SZ:
        return False
    process = frame.GetThread().GetProcess()
    err = lldb.SBError()
    key_bytes = process.ReadMemory(key_ptr, KEY_SZ, err)
    if not err.Success() or len(key_bytes) != KEY_SZ:
        return False
    return _record_key_bytes(key_bytes)

def bp_pbkdf_callback(frame, bp_loc, dict_):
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
    pw_bytes = process.ReadMemory(pw_ptr, KEY_SZ, err_pw)
    err_salt = lldb.SBError()
    salt_bytes = process.ReadMemory(salt_ptr, SALT_SZ, err_salt)
    if not err_pw.Success() or not err_salt.Success() or len(pw_bytes) != KEY_SZ or len(salt_bytes) != SALT_SZ:
        return False

    if pw_bytes in seen_passphrases:
        return False
    seen_passphrases.add(pw_bytes)

    rels = salt_to_rels.get(salt_bytes, [])
    if not rels:
        for rel, p1 in db_pages.items():
            mac_salt = bytes(b ^ 0x3A for b in p1[:SALT_SZ])
            if salt_bytes == mac_salt and verify_page1(p1, pw_bytes):
                return _record_key_bytes(pw_bytes)
        if db_pages:
            first_rel = next(iter(db_pages))
            first_p1 = db_pages[first_rel]
            derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, first_p1[:SALT_SZ], PBKDF2_ROUNDS, dklen=KEY_SZ)
            if verify_page1(first_p1, derived):
                capture_state["passphrase_hex"] = pw_bytes.hex()
                capture_state["keys"][first_rel] = derived.hex()
                _persist_capture()
                return True
        return False

    derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, salt_bytes, PBKDF2_ROUNDS, dklen=KEY_SZ)
    for rel in rels:
        if verify_page1(db_pages[rel], derived):
            capture_state["passphrase_hex"] = pw_bytes.hex()
            capture_state["keys"][rel] = derived.hex()
            _persist_capture()
            return True
    return False

def bp_crypt_callback(frame, bp_loc, dict_):
    r_key = frame.FindRegister("x3")
    r_len = frame.FindRegister("x4")
    if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
        r_key = frame.FindRegister("rcx")
        r_len = frame.FindRegister("r8")
    if not (r_key and r_key.IsValid() and r_len and r_len.IsValid()):
        return False
    return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), r_len.GetValueAsUnsigned())

def bp_mode_callback(frame, bp_loc, dict_):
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
        raw_len = frame.GetThread().GetProcess().ReadMemory(r_rsp.GetValueAsUnsigned() + 8, 8, err)
        if err.Success() and len(raw_len) == 8:
            key_len = struct.unpack("<Q", raw_len)[0]
    return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), key_len)
"""
            with script_path.open("w", encoding="utf-8") as sf:
                os.fchmod(sf.fileno(), 0o600)
                sf.write(script_code)

            common_bps = [
                "-o",
                f"command script import {json.dumps(str(script_path))}",
                "-o",
                "breakpoint set -n CCKeyDerivationPBKDF -F bp_pbkdf_callback",
                "-o",
                "breakpoint set -n CCCrypt -F bp_crypt_callback",
                "-o",
                "breakpoint set -n CCCryptorCreate -F bp_crypt_callback",
                "-o",
                "breakpoint set -n CCCryptorCreateWithMode -F bp_mode_callback",
            ]
            if pid is not None:
                lldb_cmd = [
                    "lldb",
                    "-b",
                    "-p",
                    str(pid),
                    *common_bps,
                    "-o",
                    "continue",
                    "-o",
                    "detach",
                    "-o",
                    "quit",
                ]
            else:
                lldb_cmd = [
                    "lldb",
                    "-b",
                    "-o",
                    f"target create {json.dumps(str(shadow_binary))}",
                    "-o",
                    f"settings set target.env-vars HOME={json.dumps(str(shadow_home))}",
                    *common_bps,
                    "-o",
                    "process launch",
                    "-o",
                    "process kill",
                    "-o",
                    "quit",
                ]

            try:
                subprocess.run(lldb_cmd, timeout=timeout_seconds, capture_output=True)
            except Exception as exc:
                logger.warning("Shadow LLDB capture ended with condition: %s", type(exc).__name__)

            if not staged_capture.is_file():
                return {"passphrase": None, "keys": {}}

            try:
                raw_data = json.loads(staged_capture.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {"passphrase": None, "keys": {}}

            passphrase: Optional[bytes] = None
            raw_pp = raw_data.get("passphrase_hex") if isinstance(raw_data, dict) else None
            if isinstance(raw_pp, str):
                try:
                    passphrase = parse_passphrase_bytes(raw_pp)
                except ValueError:
                    passphrase = None

            keys_map = raw_data.get("keys") if isinstance(raw_data, dict) else {}
            return {
                "passphrase": passphrase,
                "keys": keys_map if isinstance(keys_map, dict) else {},
            }

    def run_shadow_passphrase_capture(
        self,
        account_dir: Path,
        output_keys_file: Optional[Path] = None,
        *,
        source_app: Path = _DEFAULT_SOURCE_APP,
        shadow_app: Optional[Path] = None,
        shadow_home: Optional[Path] = None,
        db_dir: Optional[Path] = None,
        timeout_seconds: int = 180,
        force_rebuild_app: bool = False,
        pid: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Run no-SIP shadow WeChat LLDB capture, derive missing shards offline, and clean up."""
        account_path = Path(account_dir).expanduser()
        target_db_dir = (
            Path(db_dir).expanduser() if db_dir is not None else (account_path / "db_storage")
        )
        if not target_db_dir.is_dir():
            raise FileNotFoundError(f"Database storage directory not found: {target_db_dir}")

        target_output: Optional[Path] = None
        if output_keys_file is not None:
            target_output = Path(output_keys_file).expanduser()
            _load_existing_keys_json(target_output)

        target_shadow_home = (
            Path(shadow_home).expanduser()
            if shadow_home is not None
            else self.shadow_home_path
        )
        self._validate_shadow_home_boundary(target_shadow_home)

        target_dbs = _collect_real_db_pages(target_db_dir)
        if not target_dbs:
            return {
                "passphrase_captured": False,
                "captured_count": 0,
                "derived_count": 0,
                "verified_dbs": [],
                "skipped_count": 0,
            }

        prepared_app = self.prepare_shadow_app(
            source_app=source_app,
            dest_app=shadow_app,
            force_rebuild=force_rebuild_app,
        )

        capture_result: Dict[str, Any] = {"passphrase": None, "keys": {}}
        try:
            prepared_home = self.prepare_shadow_home(account_path, target_shadow_home)
            capture_result = self._capture_shadow_lldb(
                prepared_app,
                prepared_home,
                target_db_dir,
                target_dbs,
                timeout_seconds,
                pid=pid,
            )
        finally:
            self.cleanup_shadow_home(target_shadow_home)

        verified_keys: Dict[str, Dict[str, str]] = {}
        captured_count = 0
        derived_count = 0
        passphrase_captured = False

        raw_captured = capture_result.get("keys") or {}
        if isinstance(raw_captured, dict):
            for rel_path, key_val in raw_captured.items():
                page1 = target_dbs.get(rel_path)
                if page1 is None:
                    continue
                key_bytes = _normalize_hex_key(key_val)
                if key_bytes is not None and verify_page1_hmac(page1, key_bytes):
                    verified_keys[rel_path] = {"enc_key": key_bytes.hex()}
                    captured_count += 1

        raw_passphrase = capture_result.get("passphrase")
        if raw_passphrase is not None:
            try:
                pp_bytes = parse_passphrase_bytes(raw_passphrase)
                derived_all = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
                if derived_all:
                    passphrase_captured = True
                for rel_path, info in derived_all.items():
                    if rel_path not in verified_keys:
                        verified_keys[rel_path] = info
                        derived_count += 1
            except ValueError:
                pass

        if target_output is not None and verified_keys:
            _merge_and_write_keys_json(target_output, verified_keys)

        return {
            "passphrase_captured": passphrase_captured,
            "captured_count": captured_count,
            "derived_count": derived_count,
            "verified_dbs": sorted(verified_keys.keys()),
            "skipped_count": max(0, len(target_dbs) - len(verified_keys)),
        }


# ---------------------------------------------------------------------------
# Cross-Tool BYOK Key Discovery & Verification
# ---------------------------------------------------------------------------

_DEFAULT_EXTERNAL_SOURCES = (
    ("wxkey", "per_db_keys", (".config", "wxcli", "config.json")),
    ("wechat-cli", "per_db_keys", (".wechat-cli", "all_keys.json")),
    ("wcdb-key-tool", "passphrase", (".wcdb-key-tool", "wechat-passphrase.json")),
    ("greenbubbles", "passphrase", (".greenbubbles-acquire", "passphrase.txt")),
)


def _normalize_hex_key(raw: Any) -> Optional[bytes]:
    """Return 32-byte key from a dict/string entry or None if invalid (never raises with secrets)."""
    val = raw.get("enc_key") if isinstance(raw, dict) else raw
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not _HEX_64_RE.fullmatch(cleaned):
        return None
    return bytes.fromhex(cleaned)


def _normalize_rel_db_path(raw_key: str) -> str:
    """Normalize an imported relative database path to POSIX form relative to db_storage."""
    norm = raw_key.replace("\\", "/").strip()
    if norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    marker = "db_storage/"
    if marker in norm:
        norm = norm.split(marker, 1)[1]
    return norm


def _extract_wcdb_tool_passphrases(data: Any) -> List[str]:
    """Extract candidate hex passphrase strings from wcdb-key-tool JSON structures."""
    candidates: List[str] = []
    if isinstance(data, str):
        candidates.append(data)
        return candidates
    if not isinstance(data, dict):
        return candidates

    explicit_fields = ("passphrase", "passphrase_hex", "master_key", "raw_passphrase", "key")
    for field in explicit_fields:
        val = data.get(field)
        if isinstance(val, str) and val.strip():
            candidates.append(val)

    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        candidates.extend(_extract_wcdb_tool_passphrases(accounts))

    for k, v in data.items():
        if k in (*explicit_fields, "accounts"):
            continue
        if isinstance(v, dict):
            candidates.extend(_extract_wcdb_tool_passphrases(v))
        elif (
            not candidates
            and isinstance(k, str)
            and k.startswith("wxid_")
            and isinstance(v, str)
            and v.strip()
        ):
            candidates.append(v)

    return candidates


def _extract_greenbubbles_passphrase(text: str) -> str:
    """Parse greenbubbles passphrase.txt content without leaking raw content in errors."""
    lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        raise ValueError("Empty greenbubbles passphrase file")

    for ln in lines:
        candidate = ln
        if "=" in ln:
            _, rhs = ln.split("=", 1)
            candidate = rhs.strip()
        elif ":" in ln:
            _, rhs = ln.split(":", 1)
            candidate = rhs.strip()
        try:
            parse_passphrase_bytes(candidate)
            return candidate
        except ValueError:
            continue

    raise ValueError("No valid 64-character hex passphrase found in passphrase.txt")


def _count_source_entries(path: Path, source_format: str) -> Tuple[bool, int]:
    """Inspect format validity and entry count without exposing or retaining secret values."""
    try:
        raw_text = _read_regular_text(path)
    except OSError:
        return False, 0

    if source_format == "greenbubbles":
        try:
            _extract_greenbubbles_passphrase(raw_text)
            return True, 1
        except ValueError:
            return False, 0

    try:
        data = json.loads(raw_text)
    except ValueError:
        return False, 0

    if source_format == "wcdb-key-tool":
        valid_count = 0
        for cand in _extract_wcdb_tool_passphrases(data):
            try:
                parse_passphrase_bytes(cand)
                valid_count += 1
            except ValueError:
                pass
        return valid_count > 0, valid_count

    if not isinstance(data, dict):
        return False, 0

    if source_format == "wxkey":
        key_map = data.get("keys") if isinstance(data.get("keys"), dict) else data.get("salt_keys")
        if isinstance(key_map, dict):
            return True, len(key_map)
        return False, 0

    # wechat-cli all_keys.json
    db_entries = [k for k in data.keys() if not str(k).startswith("_")]
    return True, len(db_entries)


def discover_external_key_sources(home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Probe default external tool key locations, returning presence and format metadata ONLY."""
    base_home = Path(home).expanduser() if home is not None else get_user_home()
    discovered: List[Dict[str, Any]] = []

    for source_format, material_type, rel_parts in _DEFAULT_EXTERNAL_SOURCES:
        candidate = base_home.joinpath(*rel_parts)
        is_symlink = candidate.is_symlink()
        exists = not is_symlink and candidate.is_file()
        readable = bool(exists and os.access(candidate, os.R_OK))
        valid_format = False
        entry_count = 0
        if readable:
            valid_format, entry_count = _count_source_entries(candidate, source_format)

        discovered.append(
            {
                "source_format": source_format,
                "material_type": material_type,
                "path": str(candidate),
                "exists": exists,
                "readable": readable,
                "valid_format": valid_format,
                "entry_count": entry_count,
            }
        )

    return discovered


def _detect_external_format(source_path: Path, raw_text: str, explicit_format: Optional[str]) -> Tuple[str, Any]:
    """Detect source format and return (source_format, parsed_payload)."""
    if explicit_format is not None:
        if explicit_format == "greenbubbles":
            return "greenbubbles", raw_text
        try:
            payload = json.loads(raw_text)
        except ValueError as exc:
            raise ValueError(f"Invalid JSON in key source: {source_path}") from exc
        return explicit_format, payload

    if source_path.suffix.lower() == ".txt" or source_path.name == "passphrase.txt":
        return "greenbubbles", raw_text

    try:
        payload = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"Invalid JSON in key source: {source_path}") from exc

    if isinstance(payload, str):
        return "wcdb-key-tool", payload

    if not isinstance(payload, dict):
        raise ValueError(f"Unsupported key source structure in: {source_path}")

    if source_path.name == "wechat-passphrase.json" or any(
        k in payload for k in ("passphrase", "passphrase_hex", "master_key", "raw_passphrase")
    ):
        return "wcdb-key-tool", payload

    if isinstance(payload.get("keys"), dict):
        return "wxkey", payload

    if source_path.name == "all_keys.json" or ".wechat-cli" in source_path.parts:
        return "wechat-cli", payload

    if isinstance(payload.get("salt_keys"), dict):
        return "wxkey", payload

    return "keys.json", payload


def _verify_salt_or_path_entries(
    entries: Dict[str, Any],
    db_pages: Dict[str, bytes],
    salt_to_rels: Dict[bytes, List[str]],
) -> Tuple[Dict[str, Dict[str, str]], int]:
    """Verify key mappings (keyed by 32-hex salt or relative db path) against page-1 HMAC."""
    verified: Dict[str, Dict[str, str]] = {}
    skipped = 0

    for raw_k, raw_v in entries.items():
        if not isinstance(raw_k, str) or raw_k.startswith("_"):
            continue
        key_bytes = _normalize_hex_key(raw_v)
        if key_bytes is None:
            skipped += 1
            continue

        clean_k = raw_k.strip()
        clean_salt = clean_k[2:] if clean_k.startswith(("0x", "0X")) else clean_k
        if _HEX_32_RE.fullmatch(clean_salt):
            salt_bytes = bytes.fromhex(clean_salt)
            rels = salt_to_rels.get(salt_bytes, [])
            if not rels:
                skipped += 1
                continue
            matched_for_salt = False
            for rel in rels:
                if verify_page1_hmac(db_pages[rel], key_bytes):
                    verified[rel] = {"enc_key": key_bytes.hex()}
                    matched_for_salt = True
            if not matched_for_salt:
                skipped += 1
            continue

        rel_path = _normalize_rel_db_path(clean_k)
        page1 = db_pages.get(rel_path)
        if page1 is not None and verify_page1_hmac(page1, key_bytes):
            verified[rel_path] = {"enc_key": key_bytes.hex()}
        else:
            skipped += 1

    return verified, skipped


def import_external_keys(
    source_path: Path,
    db_dir: Path,
    output_keys_file: Optional[Path] = None,
    *,
    source_format: Optional[str] = None,
) -> Dict[str, Any]:
    """Import, verify against page-1 HMAC, and optionally merge external BYOK keys/passphrase.

    Supports wxkey (`config.json`), wechat-cli (`all_keys.json`), wcdb-key-tool
    (`wechat-passphrase.json`), greenbubbles (`passphrase.txt`), and native `keys.json`.
    Returns redacted summary metadata without exposing raw passphrases or key values.
    """
    src = Path(source_path).expanduser()
    if src.is_symlink():
        raise ValueError(f"Refusing symlink key source: {src}")
    if not src.is_file():
        raise FileNotFoundError(f"Key source file not found: {src}")

    target_db_dir = Path(db_dir).expanduser()
    if not target_db_dir.is_dir():
        raise FileNotFoundError(f"Database storage directory not found: {target_db_dir}")

    target_output: Optional[Path] = None
    if output_keys_file is not None:
        target_output = Path(output_keys_file).expanduser()
        _load_existing_keys_json(target_output)

    raw_text = _read_regular_text(src)
    detected_format, payload = _detect_external_format(src, raw_text, source_format)

    db_pages = _collect_real_db_pages(target_db_dir)
    salt_to_rels: Dict[bytes, List[str]] = {}
    for rel, page1 in db_pages.items():
        salt_to_rels.setdefault(page1[:SALT_SZ], []).append(rel)

    verified_keys: Dict[str, Dict[str, str]] = {}
    imported_count = 0
    derived_count = 0
    skipped_count = 0

    if detected_format == "greenbubbles":
        pp_str = _extract_greenbubbles_passphrase(payload)
        pp_bytes = parse_passphrase_bytes(pp_str)
        verified_keys = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)

    elif detected_format == "wcdb-key-tool":
        candidates = _extract_wcdb_tool_passphrases(payload)
        if not candidates:
            raise ValueError(f"No passphrase found in wcdb-key-tool file: {src}")
        parsed_candidates: List[bytes] = []
        for cand in candidates:
            parsed_candidates.append(parse_passphrase_bytes(cand))
        for pp_bytes in parsed_candidates:
            derived = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
            verified_keys.update(derived)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)

    elif detected_format == "wxkey":
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid wxkey JSON object in: {src}")
        key_map: Dict[str, Any] = {}
        if isinstance(payload.get("keys"), dict):
            key_map.update(payload["keys"])
        if isinstance(payload.get("salt_keys"), dict):
            key_map.update(payload["salt_keys"])
        if not key_map:
            # Handle flat salt/path mapping if present
            key_map = {
                k: v
                for k, v in payload.items()
                if isinstance(k, str)
                and (
                    _HEX_32_RE.fullmatch(k.strip())
                    or k.strip().endswith(".db")
                )
            }
        verified_keys, skipped_count = _verify_salt_or_path_entries(
            key_map, db_pages, salt_to_rels
        )
        imported_count = len(verified_keys)

    elif detected_format in ("wechat-cli", "keys.json"):
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid keys JSON object in: {src}")
        flattened: Dict[str, Any] = {}
        for k, v in payload.items():
            if k == "salt_keys" and isinstance(v, dict):
                flattened.update(v)
            else:
                flattened[k] = v
        verified_keys, skipped_count = _verify_salt_or_path_entries(
            flattened, db_pages, salt_to_rels
        )
        imported_count = len(verified_keys)

    else:
        raise ValueError(f"Unsupported key source format: {detected_format}")

    if target_output is not None and verified_keys:
        _merge_and_write_keys_json(target_output, verified_keys)

    return {
        "source_format": detected_format,
        "imported_count": imported_count,
        "derived_count": derived_count,
        "verified_dbs": sorted(verified_keys.keys()),
        "skipped_count": skipped_count,
    }
