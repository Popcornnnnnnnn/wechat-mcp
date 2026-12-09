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

"""Owner-only storage for decrypted data and credentials."""
from __future__ import annotations

from contextlib import contextmanager
import errno
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import time
from typing import Iterator

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None  # type: ignore[assignment]

_THREAD_LOCK_GUARD = threading.Lock()
_THREAD_FILE_LOCKS: dict[Path, threading.Lock] = {}


def _get_thread_file_lock(lock_path: Path) -> threading.Lock:
    key = lock_path.resolve()
    with _THREAD_LOCK_GUARD:
        lock = _THREAD_FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_FILE_LOCKS[key] = lock
        return lock


def invoking_user_owner() -> tuple[int, int] | None:
    """Keep freshly extracted keys usable by the user who invoked sudo."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or pwd is None or geteuid() != 0:
        return None
    sudo_uid = os.environ.get("SUDO_UID")
    if not sudo_uid:
        return None
    try:
        uid = int(sudo_uid.strip())
    except ValueError:
        return None
    if uid < 0 or uid > 0xFFFFFFFF:
        return None

    sudo_gid = os.environ.get("SUDO_GID")
    gid: int | None = None
    if sudo_gid is not None and sudo_gid != "":
        try:
            gid = int(sudo_gid.strip())
        except ValueError:
            return None
        if gid < 0 or gid > 0xFFFFFFFF:
            return None

    try:
        user = pwd.getpwuid(uid)
    except (KeyError, ValueError, OverflowError):
        return None
    return user.pw_uid, (gid if gid is not None else user.pw_gid)


def _is_system_root_symlink(seg: Path, st: os.stat_result) -> bool:
    if sys.platform == "win32":
        return False
    return (
        len(seg.parts) == 2
        and seg in (Path("/tmp"), Path("/var"), Path("/etc"))
        and st.st_uid == 0
    )


def _shared_system_dirs() -> set[Path]:
    dirs: set[Path] = set()
    if sys.platform != "win32":
        dirs.update({
            Path("/"),
            Path("/tmp"),
            Path("/private"),
            Path("/private/tmp"),
            Path("/var"),
            Path("/private/var"),
            Path("/var/tmp"),
            Path("/private/var/tmp"),
            Path("/Users"),
            Path("/home"),
        })
    else:
        for env_var in ("APPDATA", "LOCALAPPDATA", "SystemRoot", "ProgramData"):
            val = os.environ.get(env_var)
            if val:
                p = Path(val)
                dirs.add(p)
                try:
                    dirs.add(p.resolve())
                except OSError:
                    pass
    try:
        tmp_root = Path(tempfile.gettempdir())
        dirs.add(tmp_root)
        dirs.add(tmp_root.resolve())
    except OSError:
        pass
    try:
        home = Path.home()
        dirs.update({
            home,
            home.resolve(),
            home / ".local",
            home / ".local" / "share",
            home / ".config",
            home / "Library",
            home / "Documents",
        })
        if sys.platform == "win32":
            dirs.update({
                home / "AppData",
                home / "AppData" / "Local",
                home / "AppData" / "Roaming",
            })
    except (OSError, RuntimeError):
        pass
    return dirs


def _reject_path_symlinks(path: Path, *, check_leaf: bool = True) -> Path:
    """Reject symlinks along path segments without following them; return normalized abs path."""
    raw = path if path.is_absolute() else (Path.cwd() / path)
    parts = raw.parts
    curr = Path(parts[0])
    for idx, part in enumerate(parts[1:], start=1):
        is_last = idx == len(parts) - 1
        if part in ("", "."):
            continue
        if part == "..":
            curr = curr.parent
            continue
        curr = curr / part
        if is_last and not check_leaf:
            continue
        try:
            st = os.lstat(curr)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) and not _is_system_root_symlink(curr, st):
            raise OSError(errno.ELOOP, "Symlink not permitted in private path")
    return curr


def _make_private_directory(path: Path, owner: tuple[int, int] | None) -> None:
    abs_dir = _reject_path_symlinks(path, check_leaf=True)
    parts = abs_dir.parts
    curr = Path(parts[0])
    geteuid = getattr(os, "geteuid", None)
    fchown = getattr(os, "fchown", None)
    fchmod = getattr(os, "fchmod", None)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    euid = geteuid() if geteuid is not None else None

    for part in parts[1:]:
        if part in ("", "."):
            continue
        curr = curr / part
        try:
            st = os.lstat(curr)
        except FileNotFoundError:
            try:
                os.mkdir(curr, 0o700)
            except FileExistsError:
                st = os.lstat(curr)
                if stat.S_ISLNK(st.st_mode) and not _is_system_root_symlink(curr, st):
                    raise OSError(errno.ELOOP, "Symlink not permitted in private path")
                if not stat.S_ISDIR(st.st_mode):
                    raise OSError(errno.ENOTDIR, "Expected a directory in private path")
            else:
                if (
                    owner is not None
                    and euid == 0
                    and fchown is not None
                    and fchmod is not None
                    and o_directory
                ):
                    fd = os.open(curr, os.O_RDONLY | o_directory | o_nofollow)
                    try:
                        fchown(fd, *owner)
                        fchmod(fd, 0o700)
                    finally:
                        os.close(fd)
        else:
            if stat.S_ISLNK(st.st_mode):
                if not (_is_system_root_symlink(curr, st) and curr.is_dir()):
                    raise OSError(errno.ELOOP, "Symlink not permitted in private path")
            elif not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, "Expected a directory in private path")

    shared = _shared_system_dirs()
    try:
        resolved_leaf = abs_dir.resolve()
    except OSError:
        resolved_leaf = abs_dir
    if abs_dir in shared or resolved_leaf in shared or abs_dir == abs_dir.parent:
        return

    if sys.platform == "win32" or euid is None or fchmod is None or not o_directory:
        info = os.lstat(abs_dir)
        if stat.S_ISLNK(info.st_mode):
            raise OSError(errno.ELOOP, "Symlink not permitted in private path")
        if not stat.S_ISDIR(info.st_mode):
            raise OSError(errno.ENOTDIR, "Expected a private directory")
        return

    fd = os.open(abs_dir, os.O_RDONLY | o_directory | o_nofollow)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise OSError(errno.ENOTDIR, "Expected a private directory")
        if info.st_uid == euid or euid == 0:
            if owner is not None and euid == 0 and fchown is not None:
                fchown(fd, *owner)
            mode = stat.S_IMODE(info.st_mode)
            target_mode = mode & 0o700
            if mode != target_mode:
                fchmod(fd, target_mode)
    finally:
        os.close(fd)


def _fsync_dir_best_effort(directory: Path) -> None:
    o_directory = getattr(os, "O_DIRECTORY", 0)
    if not o_directory:
        return
    try:
        dir_fd = os.open(directory, os.O_RDONLY | o_directory | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


@contextmanager
def cross_process_file_lock(path: Path, timeout_seconds: float = 15.0) -> Iterator[None]:
    """Serialize read/modify/replace operations on *path* across sibling processes with bounded locking."""
    _make_private_directory(path.parent, invoking_user_owner())
    # Retained intentionally on disk so concurrent waiters never flock unlinked inodes.
    lock_path = path.parent / f".{path.name}.lock"
    if lock_path.is_symlink():
        raise OSError(f"Refusing symlink lock file: {lock_path.name}")
    if fcntl is None:
        thread_lock = _get_thread_file_lock(lock_path)
        budget = max(0.1, float(timeout_seconds))
        deadline = time.monotonic() + budget
        if not thread_lock.acquire(timeout=budget):
            raise TimeoutError(f"Timed out acquiring file lock for {path.name}")
        fd: int | None = None
        locked = False
        try:
            if lock_path.is_symlink():
                raise OSError(f"Refusing symlink lock file: {lock_path.name}")
            fd = os.open(
                lock_path,
                os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
                0o600,
            )
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"Refusing non-regular lock file: {lock_path.name}")
            if msvcrt is not None:
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring file lock for {path.name}")
                        time.sleep(0.05)
            yield
        finally:
            if fd is not None:
                if locked and msvcrt is not None:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                os.close(fd)
            thread_lock.release()
        return
    open_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, open_flags, 0o600)
    acquired = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular lock file: {lock_path.name}")
        owner = invoking_user_owner()
        geteuid = getattr(os, "geteuid", None)
        fchown = getattr(os, "fchown", None)
        fchmod = getattr(os, "fchmod", None)
        if owner is not None and geteuid is not None and geteuid() == 0 and fchown is not None:
            try:
                fchown(fd, *owner)
            except OSError:
                pass
        if fchmod is not None:
            try:
                fchmod(fd, 0o600)
            except OSError:
                pass
        deadline = time.monotonic() + max(0.1, float(timeout_seconds))
        nonblock_flags = fcntl.LOCK_EX | fcntl.LOCK_NB
        while True:
            try:
                fcntl.flock(fd, nonblock_flags)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring file lock for {path.name}")
                time.sleep(0.05)
            except OSError as exc:
                if exc.errno in (getattr(os, "EAGAIN", 11), getattr(os, "EACCES", 13)):
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring file lock for {path.name}")
                    time.sleep(0.05)
                else:
                    raise
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


@contextmanager
def private_output(
    path: Path, mode: str = "wb", *, owner: tuple[int, int] | None = None,
    replace: bool = True,
):
    """Write privately, then publish the completed file atomically."""
    if mode not in ("w", "wb", "wt"):
        raise ValueError(f"Unsupported private output mode: {mode!r}")
    _reject_path_symlinks(path, check_leaf=True)
    _make_private_directory(path.parent, owner)
    options = {"encoding": "utf-8"} if "b" not in mode else {}
    with tempfile.NamedTemporaryFile(mode, dir=path.parent, delete=False, **options) as output:
        temp_path = Path(output.name)
        try:
            yield output
            output.flush()
            fchown = getattr(os, "fchown", None)
            if owner is not None and fchown is not None:
                fchown(output.fileno(), *owner)
            fchmod = getattr(os, "fchmod", None)
            if fchmod is not None:
                fchmod(output.fileno(), 0o600)
            os.fsync(output.fileno())
            output.close()
            if replace:
                from wechat_mcp.platform.fs import safe_replace

                safe_replace(temp_path, path)
            else:
                try:
                    os.link(temp_path, path)
                except FileExistsError:
                    raise
                except (AttributeError, NotImplementedError, OSError) as exc:
                    if getattr(exc, "errno", None) == errno.EEXIST:
                        raise FileExistsError(errno.EEXIST, "File exists", str(path)) from exc
                    if sys.platform != "win32":
                        raise
                    excl_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                    fd = os.open(path, excl_flags, 0o600)
                    try:
                        with os.fdopen(fd, "wb") as dst, temp_path.open("rb") as src:
                            shutil.copyfileobj(src, dst)
                            dst.flush()
                            os.fsync(dst.fileno())
                    except BaseException:
                        path.unlink(missing_ok=True)
                        raise
            _fsync_dir_best_effort(path.parent)
        finally:
            output.close()
            temp_path.unlink(missing_ok=True)


@contextmanager
def open_private_input(path: Path, *, require_owner: bool = False, mode: str = "r"):
    """Open a regular file and tighten existing owner-managed permissions."""
    if mode not in ("r", "rt", "rb"):
        raise ValueError(f"Unsupported private input mode: {mode!r}")
    _reject_path_symlinks(path, check_leaf=True)
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, open_flags)
    try:
        options = {"encoding": "utf-8"} if "b" not in mode else {}
        file_obj = os.fdopen(fd, mode, **options)
    except BaseException:
        os.close(fd)
        raise
    with file_obj as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Expected a regular file for private input")
        geteuid = getattr(os, "geteuid", None)
        fchmod = getattr(os, "fchmod", None)
        if geteuid is not None:
            euid = geteuid()
            allowed_uids = {euid}
            if euid == 0:
                sudo_owner = invoking_user_owner()
                if sudo_owner is not None:
                    allowed_uids.add(sudo_owner[0])
            if info.st_uid in allowed_uids:
                if fchmod is not None:
                    cur_mode = stat.S_IMODE(info.st_mode)
                    target_mode = cur_mode & 0o600
                    if cur_mode != target_mode:
                        fchmod(file.fileno(), target_mode)
            elif require_owner:
                raise PermissionError("Private file must be owned by the current user")
        yield file


def prepare_private_database(path: Path) -> None:
    """Prepare an empty private SQLite file or tighten an existing one."""
    try:
        restrict_existing_database(path)
    except FileNotFoundError:
        try:
            with private_output(path, replace=False):
                pass
        except FileExistsError:
            restrict_existing_database(path)


def restrict_existing_database(path: Path) -> None:
    """Tighten a known database and existing SQLite sidecars."""
    with open_private_input(path, require_owner=True):
        pass
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            with open_private_input(path.with_name(path.name + suffix), require_owner=True):
                pass
        except FileNotFoundError:
            pass
        except PermissionError:
            if sys.platform != "win32":
                raise


reject_path_symlinks = _reject_path_symlinks
make_private_directory = _make_private_directory
fsync_dir_best_effort = _fsync_dir_best_effort
