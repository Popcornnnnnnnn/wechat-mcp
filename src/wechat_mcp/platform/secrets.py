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

"""Cross-platform passphrase secret storage (macOS Keychain and owner-only 0600 file)."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Callable, Dict, List, Optional, Protocol, Tuple, Union

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]

from wechat_mcp.crypto.decrypt import KEY_SZ
from wechat_mcp.crypto.kdf import parse_passphrase_bytes
from wechat_mcp.platform.paths import get_app_dirs, get_user_home
from wechat_mcp.private_files import invoking_user_owner, open_private_input, private_output

PASSPHRASE_KEYCHAIN_SERVICE = "wechat-mcp-passphrase"
_SAFE_PASSPHRASE_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


class SecretStore(Protocol):
    """Protocol for persisting, checking, loading, and deleting a 32-byte account passphrase."""

    def save(self, secret: Union[bytes, str], *, account: Optional[str] = None) -> bool: ...
    def exists(self, *, account: Optional[str] = None) -> bool: ...
    def load(self, *, account: Optional[str] = None) -> Optional[bytes]: ...
    def delete(self, *, account: Optional[str] = None) -> bool: ...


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
        else get_app_dirs().config_dir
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
            tmp_roots = [
                Path("/tmp").resolve(),
                Path("/private/tmp").resolve(),
                Path(tempfile.gettempdir()).resolve(),
            ]
            if any(resolved_keys == r or resolved_keys.is_relative_to(r) for r in tmp_roots):
                return False
            if real_home is not None and not resolved_keys.is_relative_to(real_home):
                return False
        except OSError:
            return False

    return True


def _build_security_cmd(
    args: List[str],
    *,
    owner_fn: Callable[[], Optional[Tuple[int, int]]] = invoking_user_owner,
) -> Tuple[List[str], Optional[Dict[str, str]]]:
    """Build `/usr/bin/security` invocation targeting the invoking user's session under sudo."""
    owner = owner_fn()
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


def save_passphrase_keychain(
    passphrase: Union[bytes, str],
    *,
    wxid: Optional[str] = None,
    _owner_fn: Callable[[], Optional[Tuple[int, int]]] = invoking_user_owner,
) -> bool:
    """Persist validated 64-hex SQLCipher 4 passphrase to macOS Keychain via stdin pipe (zero argv secret)."""
    if sys.platform != "darwin":
        return False
    pp_hex = parse_passphrase_bytes(passphrase).hex()
    account = _normalize_passphrase_account(wxid)
    cmd, env = _build_security_cmd(["-i"], owner_fn=_owner_fn)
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


def has_passphrase_keychain(
    *,
    wxid: Optional[str] = None,
    _owner_fn: Callable[[], Optional[Tuple[int, int]]] = invoking_user_owner,
) -> bool:
    """Check whether a saved passphrase Keychain item exists without reading secret data (-w)."""
    if sys.platform != "darwin":
        return False
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return False
    cmd, env = _build_security_cmd(
        ["find-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account],
        owner_fn=_owner_fn,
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


def load_passphrase_keychain(
    *,
    wxid: Optional[str] = None,
    _owner_fn: Callable[[], Optional[Tuple[int, int]]] = invoking_user_owner,
) -> Optional[bytes]:
    """Load and validate the 32-byte passphrase from macOS Keychain (returns None when absent)."""
    if sys.platform != "darwin":
        return None
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return None
    cmd, env = _build_security_cmd(
        ["find-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account, "-w"],
        owner_fn=_owner_fn,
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


def delete_passphrase_keychain(
    *,
    wxid: Optional[str] = None,
    _owner_fn: Callable[[], Optional[Tuple[int, int]]] = invoking_user_owner,
) -> bool:
    """Delete a saved passphrase item from macOS Keychain."""
    if sys.platform != "darwin":
        return False
    try:
        account = _normalize_passphrase_account(wxid)
    except ValueError:
        return False
    cmd, env = _build_security_cmd(
        ["delete-generic-password", "-s", PASSPHRASE_KEYCHAIN_SERVICE, "-a", account],
        owner_fn=_owner_fn,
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


class MacOSKeychainSecretStore:
    """macOS Keychain-backed ``SecretStore`` using `/usr/bin/security`."""

    def save(self, secret: Union[bytes, str], *, account: Optional[str] = None) -> bool:
        return save_passphrase_keychain(secret, wxid=account)

    def exists(self, *, account: Optional[str] = None) -> bool:
        return has_passphrase_keychain(wxid=account)

    def load(self, *, account: Optional[str] = None) -> Optional[bytes]:
        return load_passphrase_keychain(wxid=account)

    def delete(self, *, account: Optional[str] = None) -> bool:
        return delete_passphrase_keychain(wxid=account)


class PrivateFileSecretStore:
    """Private 0600 file-backed ``SecretStore`` for cross-platform fallback storage."""

    def __init__(self, path: Optional[Path] = None, *, keys_file: Optional[Path] = None) -> None:
        self._explicit_path = Path(path).expanduser() if path is not None else None
        self._keys_file = keys_file

    @property
    def path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path
        return _default_passphrase_file(self._keys_file)

    def save(self, secret: Union[bytes, str], *, account: Optional[str] = None) -> bool:
        pp_hex = parse_passphrase_bytes(secret).hex()
        _normalize_passphrase_account(account)
        with private_output(self.path, "w", owner=invoking_user_owner()) as out_f:
            out_f.write(f"{pp_hex}\n")
        return True

    def exists(self, *, account: Optional[str] = None) -> bool:
        return _has_valid_passphrase_file(self.path)

    def load(self, *, account: Optional[str] = None) -> Optional[bytes]:
        return _load_passphrase_file(self.path)

    def delete(self, *, account: Optional[str] = None) -> bool:
        target = self.path
        if target.is_symlink():
            raise ValueError(f"Refusing to delete symlink passphrase file: {target}")
        if not target.exists():
            return False
        if not target.is_file():
            raise ValueError(f"Passphrase path is not a regular file: {target}")
        target.unlink()
        return True


def save_saved_passphrase(
    passphrase: Union[bytes, str],
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    store: str = "auto",
    _keychain_allowed_fn: Callable[[Optional[Path]], bool] = _keychain_allowed,
    _save_keychain_fn: Callable[..., bool] = save_passphrase_keychain,
) -> str:
    """Persist validated passphrase to Keychain or private 0600 file. Returns 'keychain' or 'file'."""
    if store not in ("auto", "keychain", "file"):
        raise ValueError(f"Unsupported passphrase store: {store}")

    pp_hex = parse_passphrase_bytes(passphrase).hex()
    _normalize_passphrase_account(wxid)
    explicit_file_env = bool(os.environ.get("WECHAT_PASSPHRASE_FILE", "").strip())

    if store == "keychain":
        if not _keychain_allowed_fn(keys_file):
            raise RuntimeError("macOS Keychain passphrase store is disabled or unavailable in this environment")
        if not _save_keychain_fn(pp_hex, wxid=wxid):
            raise RuntimeError("Failed to save passphrase to macOS Keychain")
        return "keychain"

    if store == "auto" and not explicit_file_env and _keychain_allowed_fn(keys_file):
        if _save_keychain_fn(pp_hex, wxid=wxid):
            return "keychain"

    PrivateFileSecretStore(keys_file=keys_file).save(pp_hex, account=wxid)
    return "file"


def load_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    _keychain_allowed_fn: Callable[[Optional[Path]], bool] = _keychain_allowed,
    _load_keychain_fn: Callable[..., Optional[bytes]] = load_passphrase_keychain,
) -> Optional[bytes]:
    """Load saved passphrase from Keychain or private 0600 file (returns None if missing)."""
    explicit_file_env = bool(os.environ.get("WECHAT_PASSPHRASE_FILE", "").strip())
    file_store = PrivateFileSecretStore(keys_file=keys_file)

    if explicit_file_env:
        pp = file_store.load(account=wxid)
        if pp is not None:
            return pp

    if _keychain_allowed_fn(keys_file):
        pp = _load_keychain_fn(wxid=wxid)
        if pp is not None:
            return pp
        if wxid and wxid.strip():
            # Fallback to account='default' only if per-wxid entry was saved before wxid discovery
            pp_default = _load_keychain_fn(wxid=None)
            if pp_default is not None:
                return pp_default

    if not explicit_file_env:
        return file_store.load(account=wxid)
    return None


def has_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    _keychain_allowed_fn: Callable[[Optional[Path]], bool] = _keychain_allowed,
    _has_keychain_fn: Callable[..., bool] = has_passphrase_keychain,
) -> bool:
    """Check whether a valid saved passphrase exists without mutating permissions or caching secrets."""
    if PrivateFileSecretStore(keys_file=keys_file).exists(account=wxid):
        return True

    if _keychain_allowed_fn(keys_file):
        if _has_keychain_fn(wxid=wxid):
            return True
        if wxid and wxid.strip():
            return _has_keychain_fn(wxid=None)
    return False


def clear_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    _keychain_allowed_fn: Callable[[Optional[Path]], bool] = _keychain_allowed,
    _delete_keychain_fn: Callable[..., bool] = delete_passphrase_keychain,
) -> Dict[str, bool]:
    """Remove saved passphrase from Keychain and local private file (validating file path first)."""
    file_path = _default_passphrase_file(keys_file)
    if file_path.is_symlink():
        raise ValueError(f"Refusing to delete symlink passphrase file: {file_path}")
    file_exists = file_path.exists()
    if file_exists and not file_path.is_file():
        raise ValueError(f"Passphrase path is not a regular file: {file_path}")

    keychain_cleared = False
    if _keychain_allowed_fn(keys_file):
        target_wxid = wxid.strip() if (wxid and wxid.strip()) else None
        if _delete_keychain_fn(wxid=target_wxid):
            keychain_cleared = True

    file_cleared = False
    if file_exists:
        file_path.unlink()
        file_cleared = True

    return {
        "keychain_cleared": keychain_cleared,
        "file_cleared": file_cleared,
    }
