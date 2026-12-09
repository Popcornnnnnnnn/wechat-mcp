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
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]

from wechat_mcp.config import get_user_home
from wechat_mcp.crypto.decrypt import KEY_SZ, PAGE_SZ, SALT_SZ, SQLITE_HDR, verify_page1_hmac
from wechat_mcp.crypto.lldb_keys import _log_lldb_diagnostics, find_wechat_pid
from wechat_mcp.privacy import redact_sensitive
from wechat_mcp.private_files import (
    _make_private_directory,
    cross_process_file_lock,
    invoking_user_owner,
    open_private_input,
    private_output,
)

logger = logging.getLogger("wechat_mcp.crypto.passphrase_keys")

SQLCIPHER4_PBKDF2_ITERATIONS = 256_000
_MAX_KEY_SOURCE_BYTES = 10 * 1024 * 1024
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
PASSPHRASE_KEYCHAIN_SERVICE = "wechat-mcp-passphrase"
_SAFE_PASSPHRASE_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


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
                if len(page1) == PAGE_SZ and not page1.startswith(SQLITE_HDR):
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
    """Read bounded UTF-8 text from a non-symlink regular file without mutating permissions."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Expected regular file: {path}")
        raw = fh.read(_MAX_KEY_SOURCE_BYTES + 1)
    if len(raw) > _MAX_KEY_SOURCE_BYTES:
        raise ValueError(f"Key source file exceeds maximum allowed size: {path}")
    return raw.decode("utf-8-sig")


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
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON in existing keys file: {keys_file}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Existing keys file must contain a JSON object: {keys_file}")
    return data


def _merge_and_write_keys_json(
    keys_file: Path,
    verified_keys: Dict[str, Dict[str, str]],
) -> None:
    """Safely merge verified keys into *keys_file* using cross-process lock + owner-only 0600 atomic writes."""
    with cross_process_file_lock(keys_file):
        existing = _load_existing_keys_json(keys_file)
        for rel_path, info in verified_keys.items():
            cur_entry = existing.get(rel_path)
            if isinstance(cur_entry, dict):
                updated_entry = dict(cur_entry)
                updated_entry["enc_key"] = info["enc_key"]
                existing[rel_path] = updated_entry
            else:
                existing[rel_path] = {"enc_key": info["enc_key"]}
        with private_output(keys_file, "w", owner=invoking_user_owner()) as out_f:
            json.dump(existing, out_f, indent=2)


def _validate_wechat_bundle(app_path: Path) -> Tuple[str, str, Path]:
    """Validate that *app_path* is a non-symlink WeChat.app bundle with valid Info.plist & binary."""
    if app_path.is_symlink() or not app_path.is_dir():
        raise ValueError(f"Invalid WeChat bundle directory: {app_path}")
    contents = app_path / "Contents"
    if contents.is_symlink() or not contents.is_dir():
        raise ValueError(f"Missing Contents directory in WeChat bundle: {app_path}")
    plist_path = contents / "Info.plist"
    if plist_path.is_symlink() or not plist_path.is_file():
        raise ValueError(f"Missing Info.plist in WeChat bundle: {app_path}")
    try:
        with plist_path.open("rb") as fh:
            info = plistlib.load(fh)
    except Exception as exc:
        raise ValueError(f"Unreadable Info.plist in WeChat bundle: {app_path}") from exc
    if not isinstance(info, dict) or info.get("CFBundleIdentifier") != _WECHAT_BUNDLE_ID:
        raise ValueError(
            f"Bundle is not {_WECHAT_BUNDLE_ID} (unexpected CFBundleIdentifier): {app_path}"
        )

    short_ver = str(info.get("CFBundleShortVersionString") or "")
    build_ver = str(info.get("CFBundleVersion") or "")

    macos_dir = contents / "MacOS"
    if macos_dir.is_symlink() or not macos_dir.is_dir():
        raise ValueError(f"Missing Contents/MacOS directory in WeChat bundle: {app_path}")

    candidates: List[Path] = []
    exec_name = info.get("CFBundleExecutable")
    if isinstance(exec_name, str) and exec_name and "/" not in exec_name and "\\" not in exec_name:
        candidates.append(macos_dir / exec_name)
    candidates.append(macos_dir / "WeChat")
    for child in sorted(macos_dir.iterdir()):
        if child not in candidates:
            candidates.append(child)

    for cand in candidates:
        try:
            st = cand.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        if os.access(cand, os.X_OK):
            return short_ver, build_ver, cand

    raise ValueError(f"No valid non-symlink executable found in {macos_dir}")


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


def _clear_immutable_flags(root: Path) -> None:
    """Clear macOS BSD user immutable (`uchg`) flags under *root* without following symlinks."""
    chflags = getattr(os, "chflags", None)
    uf_immutable = getattr(stat, "UF_IMMUTABLE", 0)
    if chflags is None or not uf_immutable:
        return
    supports_nofollow = chflags in getattr(os, "supports_follow_symlinks", set())

    def _clear_path(path: Path) -> None:
        try:
            st = os.lstat(path)
        except OSError:
            return
        flags = getattr(st, "st_flags", 0)
        if not (flags & uf_immutable):
            return
        if stat.S_ISLNK(st.st_mode):
            if not supports_nofollow:
                return
            try:
                chflags(path, flags & ~uf_immutable, follow_symlinks=False)
            except (OSError, NotImplementedError):
                return
            return
        try:
            chflags(path, flags & ~uf_immutable)
        except (OSError, NotImplementedError):
            return

    _clear_path(root)
    try:
        root_st = os.lstat(root)
    except OSError:
        return
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return

    for dirpath, dirs, files in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        _clear_path(dp)
        kept_dirs: List[str] = []
        for dname in dirs:
            sub = dp / dname
            _clear_path(sub)
            if not sub.is_symlink():
                kept_dirs.append(dname)
        dirs[:] = kept_dirs
        for fname in files:
            _clear_path(dp / fname)


def _is_valid_adhoc_signed_bundle(app_path: Path) -> bool:
    """Verify that *app_path* is validly ad-hoc signed without Tencent TeamID or Hardened Runtime."""
    try:
        verify_res = subprocess.run(
            ["codesign", "-v", str(app_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if verify_res.returncode != 0:
            return False
        dv_res = subprocess.run(
            ["codesign", "-dv", str(app_path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    if dv_res.returncode != 0:
        return False
    dv_out = ((dv_res.stdout or "") + "\n" + (dv_res.stderr or "")).lower()
    if "signature=adhoc" not in dv_out:
        return False
    if "(runtime)" in dv_out or "flags=0x10000(runtime)" in dv_out:
        return False
    if "teamidentifier=5a4re8sf68" in dv_out:
        return False
    return True


def inspect_shadow_bootstrap_risks(source_app: Path = _DEFAULT_SOURCE_APP) -> List[str]:
    """Return read-only preflight warnings before launching a shadow WeChat capture."""
    warnings: List[str] = []
    source = Path(source_app).expanduser()
    uf_immutable = getattr(stat, "UF_IMMUTABLE", 0x2)

    is_pinned = False
    for probe in (source, source / "Contents" / "MacOS" / "WeChat"):
        try:
            st = os.lstat(probe)
            if getattr(st, "st_flags", 0) & uf_immutable:
                is_pinned = True
                break
        except OSError:
            continue

    short_ver = ""
    try:
        short_ver, _, _ = _validate_wechat_bundle(source)
    except Exception:
        pass

    if is_pinned:
        ver_note = f" (version {short_ver})" if short_ver else ""
        warnings.append(
            f"Source WeChat.app{ver_note} has the immutable flag (`uchg`) set. "
            "The shadow copy clears `uchg` without modifying /Applications/WeChat.app, "
            "but pinned older builds (such as 4.1.x) may be blocked by Tencent's App Store update gate during a fresh shadow QR login."
        )

    live_pid = find_wechat_pid()
    if live_pid is not None:
        warnings.append(
            f"Desktop WeChat is currently running (pid {live_pid}). "
            "Logging into a shadow copy on the same account may sign out the active desktop session; "
            "consider `--import`, `--discover-external`, saved passphrase, or `--method vm` (with SIP off) first."
        )

    return warnings


def _apfs_clone_path(src: Path, dst: Path) -> None:
    """Clone *src* to *dst* via APFS `cp -cR`, falling back to standard copy if unsupported."""
    try:
        subprocess.run(
            ["cp", "-cR", "--", str(src), str(dst)],
            check=True,
            capture_output=True,
            text=True,
        )
    except (subprocess.CalledProcessError, OSError):
        if dst.exists() or dst.is_symlink():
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

        if ".." in dest.parts:
            raise ValueError(f"Refusing path traversal in shadow app path: {dest}")
        if source.is_symlink():
            raise ValueError(f"Refusing symlink source WeChat bundle: {source}")
        if not source.exists():
            raise FileNotFoundError(f"Source WeChat.app not found: {source}")
        if not source.is_dir():
            raise ValueError(f"Source WeChat.app is not a directory: {source}")

        if dest.is_symlink():
            raise ValueError(f"Refusing symlink destination for shadow app: {dest}")
        if dest.parent.is_symlink():
            raise ValueError(f"Refusing symlink parent for shadow app: {dest.parent}")
        if self.work_root.is_symlink():
            raise ValueError(f"Refusing symlink work_root: {self.work_root}")

        src_resolved = source.resolve()
        dst_resolved = dest.resolve()
        system_wechat = _DEFAULT_SOURCE_APP.resolve()
        user_home = get_user_home().resolve()
        real_container = (user_home / "Library" / "Containers" / _WECHAT_BUNDLE_ID).resolve()
        protected_exact = {
            Path("/"),
            Path("/Applications").resolve(),
            Path.home().resolve(),
            user_home,
            self.work_root.resolve(),
            Path(tempfile.gettempdir()).resolve(),
            real_container,
        }
        if (
            len(dst_resolved.parts) < 3
            or dst_resolved in protected_exact
            or dst_resolved == src_resolved
            or dst_resolved == system_wechat
            or dst_resolved in system_wechat.parents
            or system_wechat in dst_resolved.parents
            or dst_resolved in src_resolved.parents
            or src_resolved in dst_resolved.parents
            or dst_resolved in real_container.parents
            or real_container in dst_resolved.parents
        ):
            raise ValueError(f"Refusing protected or source WeChat bundle path: {dest}")

        src_short_ver, src_build_ver, _ = _validate_wechat_bundle(source)
        src_ver = (src_short_ver, src_build_ver) if (src_short_ver or src_build_ver) else None

        if not force_rebuild and dest.is_dir() and not dest.is_symlink() and src_ver is not None:
            try:
                dst_short, dst_build, _ = _validate_wechat_bundle(dest)
                if (dst_short, dst_build) == src_ver and _is_valid_adhoc_signed_bundle(dest):
                    return dest
            except (ValueError, OSError):
                pass

        _make_private_directory(dest.parent, invoking_user_owner())
        if dest.exists():
            _clear_immutable_flags(dest)
            shutil.rmtree(dest)

        try:
            subprocess.run(
                ["ditto", "--noqtn", "--", str(source), str(dest)],
                check=True,
                capture_output=True,
                text=True,
            )
            _clear_immutable_flags(dest)
            try:
                subprocess.run(
                    ["xattr", "-dr", "com.apple.quarantine", str(dest)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
            except OSError:
                pass
            subprocess.run(
                ["codesign", "--force", "--deep", "--sign", "-", str(dest)],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            if dest.exists() and not dest.is_symlink():
                _clear_immutable_flags(dest)
                shutil.rmtree(dest, ignore_errors=True)
            stderr_text = exc.stderr if isinstance(exc.stderr, str) else ""
            first_line = next((ln.strip() for ln in stderr_text.splitlines() if ln.strip()), "")
            msg = redact_sensitive(str(exc))
            if first_line:
                msg = f"{msg}: {redact_sensitive(first_line)}"
            raise RuntimeError(msg) from exc
        except Exception:
            if dest.exists() and not dest.is_symlink():
                _clear_immutable_flags(dest)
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
        src_resolved = src_account.resolve()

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
        target_home_resolved = target_home.resolve()

        parts = src_resolved.parts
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
                rel_tail = Path("xwechat_files") / src_resolved.name
            rel_account = (
                Path("Library")
                / "Containers"
                / _WECHAT_BUNDLE_ID
                / "Data"
                / "Documents"
                / rel_tail
            )

        dest_account = target_home / rel_account
        dest_account_resolved = dest_account.resolve()
        if (
            dest_account_resolved == target_home_resolved
            or not dest_account_resolved.is_relative_to(target_home_resolved)
        ):
            raise ValueError(f"Computed shadow account path escapes shadow_home: {dest_account}")

        _make_private_directory(dest_account.parent, owner)
        _clone_filtered_tree(src_resolved, dest_account)

        sibling_all_users = src_resolved.parent / "all_users"
        if (
            src_resolved.name != "all_users"
            and sibling_all_users.is_dir()
            and not sibling_all_users.is_symlink()
        ):
            dest_all_users = dest_account.parent / "all_users"
            if dest_all_users.resolve().is_relative_to(target_home_resolved):
                _clone_filtered_tree(sibling_all_users.resolve(), dest_all_users)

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
        """Locate and validate the non-symlink Mach-O executable inside *shadow_app*."""
        _, _, bin_path = _validate_wechat_bundle(shadow_app)
        return bin_path

    def _terminate_shadow_children(self, shadow_binary: Path) -> None:
        """Best-effort termination of orphaned shadow binary children after LLDB timeout."""
        targets = {str(shadow_binary), str(shadow_binary.resolve())}
        try:
            proc = subprocess.Popen(
                ["ps", "-ax", "-o", "pid=,comm="],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            stdout, _ = proc.communicate(timeout=3)
        except Exception:
            return
        if proc.returncode != 0 or not stdout:
            return

        current_pid = os.getpid()
        for line in stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split(None, 1)
            if len(parts) != 2:
                continue
            try:
                child_pid = int(parts[0])
            except ValueError:
                continue
            comm = parts[1].strip()
            if child_pid != current_pid and comm in targets:
                try:
                    os.kill(child_pid, signal.SIGTERM)
                except OSError:
                    pass

    def _capture_shadow_lldb(
        self,
        shadow_app: Optional[Path],
        shadow_home: Optional[Path],
        db_dir: Path,
        target_dbs: Dict[str, bytes],
        timeout_seconds: int,
        *,
        pid: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Launch or attach LLDB to *shadow_app* hooking PBKDF and CommonCrypto primitives."""
        shadow_binary: Optional[Path] = None
        if pid is None:
            if shadow_app is None or shadow_home is None:
                raise ValueError("shadow_app and shadow_home are required when launching shadow WeChat")
            shadow_binary = self._resolve_shadow_binary(shadow_app)

        with tempfile.TemporaryDirectory(prefix="wechat-shadow-keys-") as work_dir:
            work_path = Path(work_dir)
            os.chmod(work_path, 0o700)
            staged_capture = work_path / "capture.json"
            script_path = work_path / "lldb_shadow_hook.py"
            script_mod = script_path.stem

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
            p1 = f.read(PAGE_SZ)
        if len(p1) == PAGE_SZ and not p1.startswith(SQLITE_HDR):
            db_pages[rel] = p1
            salt_to_rels.setdefault(p1[:SALT_SZ], []).append(rel)

capture_state = {{"passphrase_hex": None, "keys": {{}}}}
seen_keys = set()
seen_pairs = set()
seen_sql_passphrases = set()
complete = False
output_path = Path({json.dumps(str(staged_capture))})

def _persist_capture():
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=output_path.parent, delete=False, encoding="utf-8") as out_f:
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
                derived = hashlib.pbkdf2_hmac("sha512", pw_bytes, first_salt, PBKDF2_ROUNDS, dklen=KEY_SZ)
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
        derived = hashlib.pbkdf2_hmac("sha512", cand, first_p1[:SALT_SZ], PBKDF2_ROUNDS, dklen=KEY_SZ)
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
            raw_len = frame.GetThread().GetProcess().ReadMemory(r_rsp.GetValueAsUnsigned() + 8, 8, err)
            if err.Success() and isinstance(raw_len, (bytes, bytearray)) and len(raw_len) == 8:
                key_len = struct.unpack("<Q", raw_len)[0]
        return _read_key_from_ptr(frame, r_key.GetValueAsUnsigned(), key_len)
    except Exception:
        return False

def run_until(timeout_s, kill_on_exit=False):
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
            if kill_on_exit and proc.GetState() not in (lldb.eStateExited, lldb.eStateDetached):
                proc.Kill()
    finally:
        dbg.SetAsync(False)
"""
            with script_path.open("w", encoding="utf-8") as sf:
                fchmod = getattr(os, "fchmod", None)
                if fchmod is not None:
                    fchmod(sf.fileno(), 0o600)
                sf.write(script_code)

            wait_seconds = max(1.0, float(timeout_seconds))
            outer_timeout = max(int(timeout_seconds) + 15, int(wait_seconds * 1.2) + 5)

            common_bps = [
                "-o",
                f"command script import {json.dumps(str(script_path))}",
                "-o",
                "process handle SIGPIPE SIGUSR1 SIGUSR2 SIGALRM SIGCHLD -p true -s false -n false",
                "-o",
                "breakpoint set -n CCKeyDerivationPBKDF",
                "-o",
                f"breakpoint command add -F {script_mod}.bp_pbkdf_callback",
                "-o",
                "breakpoint set -n CCCrypt",
                "-o",
                f"breakpoint command add -F {script_mod}.bp_crypt_callback",
                "-o",
                "breakpoint set -n CCCryptorCreate",
                "-o",
                f"breakpoint command add -F {script_mod}.bp_crypt_callback",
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
            ]
            if pid is not None:
                lldb_cmd = [
                    "lldb",
                    "--batch",
                    "--no-lldbinit",
                    "-p",
                    str(pid),
                    *common_bps,
                    "-o",
                    f"script {script_mod}.run_until({wait_seconds!r}, kill_on_exit=False)",
                    "-o",
                    "process detach",
                    "-o",
                    "quit",
                ]
            else:
                lldb_cmd = [
                    "lldb",
                    "--batch",
                    "--no-lldbinit",
                    "-o",
                    f"target create {json.dumps(str(shadow_binary))}",
                    "-o",
                    f"settings set target.env-vars HOME={json.dumps(str(shadow_home))}",
                    *common_bps,
                    "-o",
                    "process launch --stop-at-entry",
                    "-o",
                    f"script {script_mod}.run_until({wait_seconds!r}, kill_on_exit=True)",
                    "-o",
                    "quit",
                ]

            try:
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
                    has_output=staged_capture.is_file(),
                    restricted_msg="Shadow LLDB capture blocked by macOS attach/debug restrictions",
                    exit_prefix="Shadow LLDB capture exited with code %s",
                )
            except subprocess.TimeoutExpired:
                logger.warning("Shadow LLDB capture timed out after %ds", timeout_seconds)
                if shadow_binary is not None:
                    self._terminate_shadow_children(shadow_binary)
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
        on_passphrase: Optional[Callable[[bytes], None]] = None,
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

        target_dbs = _collect_real_db_pages(target_db_dir)
        if not target_dbs:
            return {
                "passphrase_captured": False,
                "captured_count": 0,
                "derived_count": 0,
                "verified_dbs": [],
                "skipped_count": 0,
            }

        capture_result: Dict[str, Any] = {"passphrase": None, "keys": {}}
        if pid is not None:
            capture_result = self._capture_shadow_lldb(
                None,
                None,
                target_db_dir,
                target_dbs,
                timeout_seconds,
                pid=pid,
            )
        else:
            target_shadow_home = (
                Path(shadow_home).expanduser()
                if shadow_home is not None
                else self.shadow_home_path
            )
            self._validate_shadow_home_boundary(target_shadow_home)
            prepared_app = self.prepare_shadow_app(
                source_app=source_app,
                dest_app=shadow_app,
                force_rebuild=force_rebuild_app,
            )
            try:
                prepared_home = self.prepare_shadow_home(account_path, target_shadow_home)
                capture_result = self._capture_shadow_lldb(
                    prepared_app,
                    prepared_home,
                    target_db_dir,
                    target_dbs,
                    timeout_seconds,
                    pid=None,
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
        captured_passphrase: Optional[bytes] = None
        if raw_passphrase is not None:
            try:
                pp_bytes = parse_passphrase_bytes(raw_passphrase)
                derived_all = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
                if derived_all:
                    passphrase_captured = True
                    captured_passphrase = pp_bytes
                for rel_path, info in derived_all.items():
                    if rel_path not in verified_keys:
                        verified_keys[rel_path] = info
                        derived_count += 1
            except ValueError:
                pass

        if target_output is not None and verified_keys:
            _merge_and_write_keys_json(target_output, verified_keys)

        if captured_passphrase is not None and on_passphrase is not None:
            try:
                on_passphrase(captured_passphrase)
            except Exception as exc:
                logger.warning("Passphrase callback failed after shadow capture (%s)", type(exc).__name__)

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


def _extract_wcdb_tool_passphrases(data: Any) -> Tuple[List[str], List[str]]:
    """Extract (primary_candidates, secondary_candidates) from wcdb-key-tool JSON structures."""
    primary: List[str] = []
    secondary: List[str] = []
    if isinstance(data, str):
        primary.append(data)
        return primary, secondary
    if not isinstance(data, dict):
        return primary, secondary

    primary_fields = ("passphrase", "passphrase_hex", "master_key", "raw_passphrase")
    for field in primary_fields:
        val = data.get(field)
        if isinstance(val, str) and val.strip():
            primary.append(val)

    sec_val = data.get("key")
    if isinstance(sec_val, str) and sec_val.strip():
        secondary.append(sec_val)

    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        sub_p, sub_s = _extract_wcdb_tool_passphrases(accounts)
        primary.extend(sub_p)
        secondary.extend(sub_s)

    for k, v in data.items():
        if k in (*primary_fields, "key", "accounts"):
            continue
        if isinstance(v, dict):
            sub_p, sub_s = _extract_wcdb_tool_passphrases(v)
            primary.extend(sub_p)
            secondary.extend(sub_s)
        elif isinstance(k, str) and k.startswith("wxid_") and isinstance(v, str) and v.strip():
            primary.append(v)

    return primary, secondary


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


def _extract_wxkey_map(data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract salt/path key map from wxkey nested or flat config structures."""
    key_map: Dict[str, Any] = {}
    if isinstance(data.get("keys"), dict):
        key_map.update(data["keys"])
    if isinstance(data.get("salt_keys"), dict):
        key_map.update(data["salt_keys"])
    if not key_map:
        key_map = {
            k: v
            for k, v in data.items()
            if isinstance(k, str)
            and (_HEX_32_RE.fullmatch(k.strip()) or k.strip().endswith(".db"))
        }
    return key_map


def _count_source_entries(path: Path, source_format: str) -> Tuple[bool, int]:
    """Inspect format validity and entry count without exposing or retaining secret values."""
    try:
        raw_text = _read_regular_text(path)
    except (OSError, UnicodeDecodeError, ValueError):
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
        primary, secondary = _extract_wcdb_tool_passphrases(data)
        valid_count = 0
        for cand in (*primary, *secondary):
            try:
                parse_passphrase_bytes(cand)
                valid_count += 1
            except ValueError:
                pass
        return valid_count > 0, valid_count

    if not isinstance(data, dict):
        return False, 0

    if source_format == "wxkey":
        key_map = _extract_wxkey_map(data)
        valid_count = sum(1 for v in key_map.values() if _normalize_hex_key(v) is not None)
        return valid_count > 0, valid_count

    # wechat-cli all_keys.json / keys.json
    flattened: Dict[str, Any] = {}
    for k, v in data.items():
        if k == "salt_keys" and isinstance(v, dict):
            flattened.update(v)
        elif not str(k).startswith("_"):
            flattened[str(k)] = v
    valid_count = sum(1 for v in flattened.values() if _normalize_hex_key(v) is not None)
    return valid_count > 0, valid_count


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

    if (
        source_path.name == "wechat-passphrase.json"
        or any(
            k in payload for k in ("passphrase", "passphrase_hex", "master_key", "raw_passphrase")
        )
        or (isinstance(payload.get("accounts"), dict) and "keys" not in payload)
        or (
            bool(payload)
            and all(
                isinstance(k, str) and k.startswith("wxid_") and isinstance(v, str)
                for k, v in payload.items()
            )
        )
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
    on_passphrase: Optional[Callable[[bytes], None]] = None,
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

    try:
        raw_text = _read_regular_text(src)
    except UnicodeDecodeError as exc:
        raise ValueError(f"Key source file is not valid UTF-8 text: {src}") from exc
    detected_format, payload = _detect_external_format(src, raw_text, source_format)

    db_pages = _collect_real_db_pages(target_db_dir)
    salt_to_rels: Dict[bytes, List[str]] = {}
    for rel, page1 in db_pages.items():
        salt_to_rels.setdefault(page1[:SALT_SZ], []).append(rel)

    verified_keys: Dict[str, Dict[str, str]] = {}
    imported_count = 0
    derived_count = 0
    skipped_count = 0

    matched_passphrase: Optional[bytes] = None

    if detected_format == "greenbubbles":
        pp_str = _extract_greenbubbles_passphrase(payload)
        pp_bytes = parse_passphrase_bytes(pp_str)
        verified_keys = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)
        if verified_keys:
            matched_passphrase = pp_bytes

    elif detected_format == "wcdb-key-tool":
        primary_cands, secondary_cands = _extract_wcdb_tool_passphrases(payload)
        if not primary_cands and not secondary_cands:
            raise ValueError(f"No passphrase found in wcdb-key-tool file: {src}")
        parsed_candidates: List[bytes] = []
        for cand in primary_cands:
            try:
                parsed_candidates.append(parse_passphrase_bytes(cand))
            except ValueError:
                pass
        for cand in secondary_cands:
            try:
                parsed_candidates.append(parse_passphrase_bytes(cand))
            except ValueError:
                pass
        if not parsed_candidates:
            raise ValueError(f"No valid 32-byte passphrase found in wcdb-key-tool file: {src}")
        for pp_bytes in parsed_candidates:
            derived = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
            if derived:
                matched_passphrase = pp_bytes
            verified_keys.update(derived)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)

    elif detected_format == "wxkey":
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid wxkey JSON object in: {src}")
        key_map = _extract_wxkey_map(payload)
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

    if matched_passphrase is not None and on_passphrase is not None:
        try:
            on_passphrase(matched_passphrase)
        except Exception as exc:
            logger.warning("Passphrase callback failed after external import (%s)", type(exc).__name__)

    return {
        "source_format": detected_format,
        "imported_count": imported_count,
        "derived_count": derived_count,
        "verified_dbs": sorted(verified_keys.keys()),
        "skipped_count": skipped_count,
    }


# ---------------------------------------------------------------------------
# Optional Account Passphrase Storage (macOS Keychain / Private 0600 File)
# ---------------------------------------------------------------------------


def _normalize_passphrase_account(wxid: Optional[str]) -> str:
    """Return a validated Keychain account name derived from *wxid* (defaulting cleanly)."""
    if wxid is None:
        return "default"
    cleaned = wxid.strip()
    if not cleaned:
        return "default"
    if not _SAFE_PASSPHRASE_ACCOUNT_RE.fullmatch(cleaned):
        raise ValueError("Invalid account identifier for passphrase storage")
    return cleaned


def _default_passphrase_file(keys_file: Optional[Path] = None) -> Path:
    """Resolve the private 0600 fallback passphrase file path."""
    override = os.environ.get("WECHAT_PASSPHRASE_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    base_dir = (
        Path(keys_file).expanduser().parent
        if keys_file is not None
        else (get_user_home() / ".config" / "wechat-mcp")
    )
    return base_dir / "passphrase.key"


def _keychain_allowed(keys_file: Optional[Path] = None) -> bool:
    """Return True when macOS Keychain access is permitted and not inside a sandboxed HOME/temp test."""
    if sys.platform != "darwin":
        return False
    if os.environ.get("WECHAT_MCP_DISABLE_KEYCHAIN", "").strip().lower() in ("1", "true", "yes"):
        return False

    getuid = getattr(os, "getuid", None)
    geteuid = getattr(os, "geteuid", None)
    try:
        real_home = (
            Path(pwd.getpwuid(getuid()).pw_dir).resolve()
            if (pwd is not None and getuid is not None)
            else None
        )
    except (KeyError, OSError):
        real_home = None

    if geteuid is not None and geteuid() != 0 and real_home is not None:
        env_home = os.environ.get("HOME")
        if env_home:
            try:
                if Path(env_home).expanduser().resolve() != real_home:
                    return False
            except OSError:
                return False

    if keys_file is not None:
        try:
            resolved_keys = Path(keys_file).expanduser().resolve()
            tmp_roots = [Path("/tmp").resolve(), Path("/private/tmp").resolve(), Path(tempfile.gettempdir()).resolve()]
            if any(resolved_keys == r or resolved_keys.is_relative_to(r) for r in tmp_roots):
                return False
            if real_home is not None and not resolved_keys.is_relative_to(real_home):
                return False
        except OSError:
            return False

    return True


def _build_security_cmd(args: List[str]) -> Tuple[List[str], Optional[Dict[str, str]]]:
    """Build `/usr/bin/security` invocation targeting the invoking user's session under sudo."""
    owner = invoking_user_owner()
    if owner is not None and owner[0] != 0:
        uid, gid = owner
        try:
            user_name = pwd.getpwuid(uid).pw_name if pwd is not None else os.environ.get("SUDO_USER", "")
        except (KeyError, ValueError, OverflowError):
            user_name = os.environ.get("SUDO_USER", "")
        env = {
            "HOME": str(get_user_home()),
            "PATH": "/usr/bin:/bin",
        }
        if user_name:
            env["USER"] = user_name
            env["LOGNAME"] = user_name
        return [
            "/bin/launchctl",
            "asuser",
            str(uid),
            "/usr/bin/sudo",
            "-n",
            "-u",
            f"#{uid}",
            "-g",
            f"#{gid}",
            "-H",
            "/usr/bin/security",
            *args,
        ], env
    return ["/usr/bin/security", *args], None


def save_passphrase_keychain(passphrase: Union[bytes, str], *, wxid: Optional[str] = None) -> bool:
    """Persist validated 64-hex SQLCipher 4 passphrase to macOS Keychain via stdin pipe (zero argv secret)."""
    if sys.platform != "darwin":
        return False
    pp_hex = parse_passphrase_bytes(passphrase).hex()
    account = _normalize_passphrase_account(wxid)
    cmd, env = _build_security_cmd(["-i"])
    # Feed add-generic-password over stdin (-i) so secret material never appears in process argv (`ps`).
    stdin_script = (
        f"add-generic-password -U -T /usr/bin/security "
        f"-s {PASSPHRASE_KEYCHAIN_SERVICE} -a {account} -w {pp_hex}\n"
    )
    try:
        res = subprocess.run(
            cmd,
            input=stdin_script,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def has_passphrase_keychain(*, wxid: Optional[str] = None) -> bool:
    """Check whether a saved passphrase Keychain item exists without reading secret data (-w)."""
    if sys.platform != "darwin":
        return False
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return False
    cmd, env = _build_security_cmd(
        ["find-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account]
    )
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def load_passphrase_keychain(*, wxid: Optional[str] = None) -> Optional[bytes]:
    """Load and validate the 32-byte passphrase from macOS Keychain (returns None when absent)."""
    if sys.platform != "darwin":
        return None
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return None
    cmd, env = _build_security_cmd(
        ["find-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account, "-w"]
    )
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    try:
        return parse_passphrase_bytes(res.stdout)
    except ValueError:
        return None


def delete_passphrase_keychain(*, wxid: Optional[str] = None) -> bool:
    """Delete a saved passphrase item from macOS Keychain."""
    if sys.platform != "darwin":
        return False
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return False
    cmd, env = _build_security_cmd(
        ["delete-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account]
    )
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _has_valid_passphrase_file(path: Path) -> bool:
    """Strictly read-only check that *path* is an owner-valid non-symlink passphrase file with valid content."""
    if path.is_symlink():
        return False
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode):
                return False
            geteuid = getattr(os, "geteuid", None)
            if geteuid is not None:
                euid = geteuid()
                allowed_uids = {euid}
                if euid == 0:
                    sudo_owner = invoking_user_owner()
                    if sudo_owner is not None:
                        allowed_uids.add(sudo_owner[0])
                if info.st_uid not in allowed_uids:
                    return False
            raw = fh.read(257)
        if len(raw) > 256:
            return False
        if len(raw) == KEY_SZ:
            parse_passphrase_bytes(raw)
            return True
        parse_passphrase_bytes(raw.decode("utf-8"))
        return True
    except (OSError, UnicodeDecodeError, ValueError):
        return False


def _load_passphrase_file(path: Path) -> Optional[bytes]:
    """Read and validate a 32-byte or 64-hex passphrase from a private regular file."""
    if path.is_symlink() or not path.exists() or not path.is_file():
        return None
    try:
        with open_private_input(path, require_owner=True, mode="rb") as fh:
            raw = fh.read(257)
        if len(raw) > 256:
            return None
        if len(raw) == KEY_SZ:
            return parse_passphrase_bytes(raw)
        return parse_passphrase_bytes(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def save_saved_passphrase(
    passphrase: Union[bytes, str],
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    store: str = "auto",
) -> str:
    """Persist validated passphrase to Keychain or private 0600 file. Returns 'keychain' or 'file'."""
    if store not in ("auto", "keychain", "file"):
        raise ValueError(f"Unsupported passphrase store: {store}")

    pp_hex = parse_passphrase_bytes(passphrase).hex()
    _normalize_passphrase_account(wxid)
    explicit_file_env = bool(os.environ.get("WECHAT_PASSPHRASE_FILE", "").strip())

    if store == "keychain":
        if not _keychain_allowed(keys_file):
            raise RuntimeError("macOS Keychain passphrase store is disabled or unavailable in this environment")
        if not save_passphrase_keychain(pp_hex, wxid=wxid):
            raise RuntimeError("Failed to save passphrase to macOS Keychain")
        return "keychain"

    if store == "auto" and not explicit_file_env and _keychain_allowed(keys_file):
        if save_passphrase_keychain(pp_hex, wxid=wxid):
            return "keychain"

    target_file = _default_passphrase_file(keys_file)
    with private_output(target_file, "w", owner=invoking_user_owner()) as out_f:
        out_f.write(f"{pp_hex}\n")
    return "file"


def load_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> Optional[bytes]:
    """Load saved passphrase from Keychain or private 0600 file (returns None if missing)."""
    explicit_file_env = bool(os.environ.get("WECHAT_PASSPHRASE_FILE", "").strip())
    file_path = _default_passphrase_file(keys_file)

    if explicit_file_env:
        pp = _load_passphrase_file(file_path)
        if pp is not None:
            return pp

    if _keychain_allowed(keys_file):
        pp = load_passphrase_keychain(wxid=wxid)
        if pp is not None:
            return pp
        if wxid and wxid.strip():
            # Fallback to account='default' only if per-wxid entry was saved before wxid discovery
            pp_default = load_passphrase_keychain(wxid=None)
            if pp_default is not None:
                return pp_default

    if not explicit_file_env:
        return _load_passphrase_file(file_path)
    return None


def has_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> bool:
    """Check whether a valid saved passphrase exists without mutating permissions or caching secrets."""
    file_path = _default_passphrase_file(keys_file)
    if _has_valid_passphrase_file(file_path):
        return True

    if _keychain_allowed(keys_file):
        if has_passphrase_keychain(wxid=wxid):
            return True
        if wxid and wxid.strip():
            return has_passphrase_keychain(wxid=None)
    return False


def clear_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> Dict[str, bool]:
    """Remove saved passphrase from Keychain and local private file (validating file path first)."""
    file_path = _default_passphrase_file(keys_file)
    if file_path.is_symlink():
        raise ValueError(f"Refusing to delete symlink passphrase file: {file_path}")
    file_exists = file_path.exists()
    if file_exists and not file_path.is_file():
        raise ValueError(f"Passphrase path is not a regular file: {file_path}")

    keychain_cleared = False
    if _keychain_allowed(keys_file):
        target_wxid = wxid.strip() if (wxid and wxid.strip()) else None
        if delete_passphrase_keychain(wxid=target_wxid):
            keychain_cleared = True

    file_cleared = False
    if file_exists:
        file_path.unlink()
        file_cleared = True

    return {
        "keychain_cleared": keychain_cleared,
        "file_cleared": file_cleared,
    }
