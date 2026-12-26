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

"""macOS no-SIP APFS shadow WeChat bootstrap and LLDB passphrase capture."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import stat
import subprocess
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from chatvault_mcp.crypto.byok_import import (
    _collect_real_db_pages,
    _load_existing_keys_json,
    _merge_and_write_keys_json,
    _normalize_hex_key,
    derive_all_db_keys_from_passphrase,
)
from chatvault_mcp.crypto.decrypt import verify_page1_hmac
from chatvault_mcp.crypto.kdf import parse_passphrase_bytes
from chatvault_mcp.crypto.lldb_keys import _log_lldb_diagnostics, find_wechat_pid
from chatvault_mcp.platform.fs import clone_or_copy
from chatvault_mcp.platform.macos.shadow_compat import (
    bundle_has_wxld_layout,
    inspect_shadow_bootstrap_compatibility,
    is_compatible_shadow_app_copy,
    sign_shadow_app_copy,
)
from chatvault_mcp.platform.paths import get_user_home
from chatvault_mcp.privacy import redact_sensitive
from chatvault_mcp.private_files import _make_private_directory, invoking_user_owner

logger = logging.getLogger("chatvault_mcp.platform.macos.shadow_bootstrap")

SHADOW_SKIP_DIRS = frozenset(
    {"msg", "cache", "log", "temp", "Crashpad", "Backup", "Sns", "Thumb"}
)
_WECHAT_BUNDLE_ID = "com.tencent.xinWeChat"
_DEFAULT_SOURCE_APP = Path("/Applications/WeChat.app")

_LLDB_SCRIPT_PATH = Path(__file__).with_name("lldb_shadow_script.py")
_DB_DIR_LINE_TOKEN = 'db_dir = Path("__WECHAT_MCP_DB_DIR__")'
_TARGET_DBS_LINE_TOKEN = '_target_dbs = ["__WECHAT_MCP_TARGET_DBS__"]'
_OUTPUT_PATH_LINE_TOKEN = 'output_path = Path("__WECHAT_MCP_OUTPUT_PATH__")'


def render_lldb_shadow_script(
    db_dir: Path,
    target_dbs: Iterable[str],
    output_path: Path,
) -> str:
    """Render the standalone LLDB shadow capture script with concrete paths and target shards."""
    template = _LLDB_SCRIPT_PATH.read_text(encoding="utf-8")
    replacements = {
        _DB_DIR_LINE_TOKEN: f"db_dir = Path({json.dumps(str(db_dir))})",
        _TARGET_DBS_LINE_TOKEN: f"_target_dbs = {json.dumps(list(target_dbs))}",
        _OUTPUT_PATH_LINE_TOKEN: f"output_path = Path({json.dumps(str(output_path))})",
    }
    for token in replacements:
        if template.count(token) != 1:
            raise RuntimeError(f"Expected exactly one placeholder {token!r} in {_LLDB_SCRIPT_PATH.name}")
    pattern = re.compile("|".join(re.escape(token) for token in replacements))
    return pattern.sub(lambda match: replacements[match.group(0)], template)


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


def inspect_shadow_bootstrap_risks(
    source_app: Path = _DEFAULT_SOURCE_APP,
    *,
    _find_wechat_pid_fn: Callable[[], Optional[int]] = find_wechat_pid,
) -> List[str]:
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

    compat = inspect_shadow_bootstrap_compatibility(source)
    for issue in compat.get("issues") or []:
        warnings.append(f"Shadow copy layout issue [{issue['code']}]: {issue['message']}")
    for compat_warning in compat.get("warnings") or []:
        warnings.append(str(compat_warning))

    live_pid = _find_wechat_pid_fn()
    if live_pid is not None:
        warnings.append(
            f"Desktop WeChat is currently running (pid {live_pid}). "
            "Logging into a shadow copy on the same account may sign out the active desktop session; "
            "consider `--import`, `--discover-external`, saved passphrase, or `--method vm` (with SIP off) first."
        )

    return warnings


def _apfs_clone_path(src: Path, dst: Path) -> None:
    """Clone *src* to *dst* via APFS CoW, falling back to standard copy if unsupported."""
    clone_or_copy(src, dst, preserve_metadata=True)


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
        default_root = get_user_home() / "Library" / "Application Support" / "chatvault-mcp"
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
        wxld_layout = bundle_has_wxld_layout(source)

        if not force_rebuild and dest.is_dir() and not dest.is_symlink() and src_ver is not None:
            try:
                dst_short, dst_build, _ = _validate_wechat_bundle(dest)
                if (
                    (dst_short, dst_build) == src_ver
                    and _is_valid_adhoc_signed_bundle(dest)
                    and (not wxld_layout or is_compatible_shadow_app_copy(dest))
                ):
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
            if wxld_layout:
                sign_shadow_app_copy(dest, source)
                if not (
                    _is_valid_adhoc_signed_bundle(dest)
                    and is_compatible_shadow_app_copy(dest)
                ):
                    raise RuntimeError("Shadow WeChat 4.2 ad-hoc signing verification failed")
            else:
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

            script_code = render_lldb_shadow_script(db_dir, target_dbs.keys(), staged_capture)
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
                diagnostic = _log_lldb_diagnostics(
                    logger,
                    proc,
                    has_output=staged_capture.is_file(),
                    restricted_msg="Shadow debugger reported a permission error",
                    exit_prefix="Shadow LLDB capture exited with code %s",
                )
            except subprocess.TimeoutExpired:
                diagnostic = "timeout"
                logger.warning("Shadow LLDB capture timed out after %ds", timeout_seconds)
                if shadow_binary is not None:
                    self._terminate_shadow_children(shadow_binary)
            except Exception as exc:
                diagnostic = "debugger_failed"
                logger.warning("Shadow LLDB capture ended with condition: %s", type(exc).__name__)

            if not staged_capture.is_file():
                return {"passphrase": None, "keys": {}, "diagnostic_code": diagnostic or "no_output"}

            try:
                raw_data = json.loads(staged_capture.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {"passphrase": None, "keys": {}, "diagnostic_code": "invalid_output"}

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
                "diagnostic_code": "no_databases",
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
            source_path = Path(source_app).expanduser()
            if source_path.is_dir():
                compat = inspect_shadow_bootstrap_compatibility(source_path)
                if not compat.get("supported", True):
                    return {
                        "diagnostic_code": compat.get("diagnostic_code")
                        or "unsupported_shadow_layout",
                        "passphrase_captured": False,
                        "captured_count": 0,
                        "derived_count": 0,
                        "verified_dbs": [],
                        "skipped_count": len(target_dbs),
                    }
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
            **({} if verified_keys else {"diagnostic_code": capture_result.get("diagnostic_code", "unverified")}),
            "passphrase_captured": passphrase_captured,
            "captured_count": captured_count,
            "derived_count": derived_count,
            "verified_dbs": sorted(verified_keys.keys()),
            "skipped_count": max(0, len(target_dbs) - len(verified_keys)),
        }


__all__ = [
    "SHADOW_SKIP_DIRS",
    "ShadowWeChatBootstrap",
    "inspect_shadow_bootstrap_compatibility",
    "inspect_shadow_bootstrap_risks",
    "render_lldb_shadow_script",
]
