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

"""Cross-platform private filesystem helpers, APFS clone/copy unification, and safe file replace."""
from __future__ import annotations

from contextlib import AbstractContextManager, ExitStack
import ctypes
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, List, Optional, Protocol, Tuple
import weakref

_CLONEFILE_LOCK = threading.Lock()
_CLONEFILE_FN: Any = None
_CLONEFILE_CHECKED = False

_REPLACE_HOOKS_LOCK = threading.Lock()
_REPLACE_HOOKS: List[Tuple[int, weakref.ReferenceType[Any], Callable[[Any, Path], AbstractContextManager[bool]]]] = []


class PrivateFS(Protocol):
    """Protocol for private directory creation, symlink rejection, CoW copy, and safe replace."""

    def private_dir(self, path: Path, owner: Optional[Tuple[int, int]] = None) -> Path: ...
    def private_tempdir(
        self,
        *,
        prefix: str = "wxmcp_",
        dir: Optional[Path] = None,
        owner: Optional[Tuple[int, int]] = None,
    ) -> Path: ...
    def reject_symlinks(self, path: Path, *, check_leaf: bool = True) -> Path: ...
    def clone_or_copy(self, src: Path, dst: Path, *, preserve_metadata: bool = False) -> bool: ...
    def safe_replace(
        self,
        src: Path,
        dst: Path,
        *,
        max_attempts: int = 8,
        base_delay: float = 0.02,
    ) -> None: ...


def reject_symlinks(path: Path, *, check_leaf: bool = True) -> Path:
    """Reject symlinks along *path* segments without following them; return normalized abs path."""
    from wechat_mcp.private_files import _reject_path_symlinks

    return _reject_path_symlinks(path, check_leaf=check_leaf)


def private_dir(path: Path, owner: Optional[Tuple[int, int]] = None) -> Path:
    """Ensure *path* exists as an owner-only (0700 on POSIX) non-symlink directory."""
    from wechat_mcp.private_files import _make_private_directory

    _make_private_directory(path, owner)
    return path


def private_tempdir(
    *,
    prefix: str = "wxmcp_",
    dir: Optional[Path] = None,
    owner: Optional[Tuple[int, int]] = None,
) -> Path:
    """Create a private (0700 on POSIX) temporary staging directory."""
    if dir is not None:
        try:
            private_dir(dir, owner)
            tmp_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=str(dir)))
        except OSError:
            tmp_dir = Path(tempfile.mkdtemp(prefix=prefix))
    else:
        tmp_dir = Path(tempfile.mkdtemp(prefix=prefix))
    if sys.platform != "win32":
        os.chmod(tmp_dir, 0o700)
    return tmp_dir


def _clonefile_apfs(src: Path, dst: Path) -> bool:
    """Clone file via macOS libSystem clonefile(2) without spawning /bin/cp."""
    global _CLONEFILE_FN, _CLONEFILE_CHECKED
    if sys.platform != "darwin":
        return False
    if not _CLONEFILE_CHECKED:
        with _CLONEFILE_LOCK:
            if not _CLONEFILE_CHECKED:
                try:
                    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
                    fn = libc.clonefile
                    fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
                    fn.restype = ctypes.c_int
                    _CLONEFILE_FN = fn
                except Exception:
                    _CLONEFILE_FN = None
                finally:
                    _CLONEFILE_CHECKED = True
    if _CLONEFILE_FN is None:
        return False
    try:
        return _CLONEFILE_FN(os.fsencode(src), os.fsencode(dst), 0) == 0
    except OSError:
        return False


def _stat_regular_size(path: Path) -> Optional[int]:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def _remove_existing(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path)


def clone_or_copy(src: Path, dst: Path, *, preserve_metadata: bool = False) -> bool:
    """Clone *src* to *dst* via APFS CoW when available, falling back to standard copy.

    Supports both regular files and directories. Returns True if copy-on-write clone
    was used, False when standard copy fallback succeeded.
    """
    src_st = os.lstat(src)
    if stat.S_ISDIR(src_st.st_mode):
        if sys.platform == "darwin":
            try:
                res = subprocess.run(
                    ["cp", "-cR", "--", str(src), str(dst)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                if res.returncode == 0:
                    return True
            except (subprocess.CalledProcessError, OSError):
                pass
        _remove_existing(dst)
        shutil.copytree(src, dst, symlinks=False, ignore_dangling_symlinks=True)
        return False

    expected_size = src_st.st_size
    if sys.platform == "darwin":
        if _clonefile_apfs(src, dst) and _stat_regular_size(dst) == expected_size:
            return True
        _remove_existing(dst)
        try:
            cp_res = subprocess.run(
                ["/bin/cp", "-c", "--", str(src), str(dst)],
                capture_output=True,
                timeout=30,
                check=False,
            )
            if cp_res.returncode == 0 and _stat_regular_size(dst) == expected_size:
                return True
        except (OSError, subprocess.SubprocessError):
            pass

    _remove_existing(dst)
    if preserve_metadata:
        shutil.copy2(src, dst)
    else:
        shutil.copyfile(src, dst)
    return False


def register_replace_suspender(
    owner: Any,
    suspender: Callable[[Any, Path], AbstractContextManager[bool]],
) -> None:
    """Register a weak-referenced in-process reader suspender invoked on Windows replace contention."""
    obj_id = id(owner)

    def _cleanup(_ref: weakref.ReferenceType[Any]) -> None:
        with _REPLACE_HOOKS_LOCK:
            _REPLACE_HOOKS[:] = [entry for entry in _REPLACE_HOOKS if entry[0] != obj_id]

    ref = weakref.ref(owner, _cleanup)
    with _REPLACE_HOOKS_LOCK:
        _REPLACE_HOOKS[:] = [entry for entry in _REPLACE_HOOKS if entry[0] != obj_id]
        _REPLACE_HOOKS.append((obj_id, ref, suspender))


def _live_replace_suspenders() -> List[Tuple[int, Any, Callable[[Any, Path], AbstractContextManager[bool]]]]:
    with _REPLACE_HOOKS_LOCK:
        alive: List[Tuple[int, Any, Callable[[Any, Path], AbstractContextManager[bool]]]] = []
        pruned: List[Tuple[int, weakref.ReferenceType[Any], Callable[[Any, Path], AbstractContextManager[bool]]]] = []
        for obj_id, ref, suspender in _REPLACE_HOOKS:
            target = ref()
            if target is not None:
                alive.append((obj_id, target, suspender))
                pruned.append((obj_id, ref, suspender))
        _REPLACE_HOOKS[:] = pruned
    # Deterministic lock ordering by object id prevents multi-reader deadlocks.
    alive.sort(key=lambda item: item[0])
    return alive


def _is_retryable_replace_error(exc: OSError) -> bool:
    winerror = getattr(exc, "winerror", None)
    if winerror in (5, 32):  # ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION
        return True
    return sys.platform == "win32" and isinstance(exc, PermissionError)


def safe_replace(
    src: Path,
    dst: Path,
    *,
    max_attempts: int = 8,
    base_delay: float = 0.02,
) -> None:
    """Atomically replace *dst* with *src*, coordinating in-process readers on Windows contention."""
    try:
        os.replace(src, dst)
        return
    except PermissionError as first_exc:
        retryable = _is_retryable_replace_error(first_exc)
        last_exc: OSError = first_exc
    except OSError as first_exc:
        if not _is_retryable_replace_error(first_exc):
            raise
        retryable = True
        last_exc = first_exc

    attempts = max(1, int(max_attempts))
    for attempt in range(attempts):
        released_any = False
        with ExitStack() as stack:
            for _, target, suspender in _live_replace_suspenders():
                try:
                    released = stack.enter_context(suspender(target, dst))
                    if released:
                        released_any = True
                except Exception:
                    continue

            if not retryable and not released_any:
                raise last_exc

            try:
                os.replace(src, dst)
                return
            except OSError as exc:
                if not (_is_retryable_replace_error(exc) or released_any):
                    raise
                last_exc = exc

        if attempt + 1 < attempts:
            time.sleep(min(0.25, max(0.0, float(base_delay)) * (2 ** min(attempt, 4))))

    raise last_exc


class DefaultPrivateFS:
    """Default concrete implementation of the ``PrivateFS`` protocol."""

    def private_dir(self, path: Path, owner: Optional[Tuple[int, int]] = None) -> Path:
        return private_dir(path, owner=owner)

    def private_tempdir(
        self,
        *,
        prefix: str = "wxmcp_",
        dir: Optional[Path] = None,
        owner: Optional[Tuple[int, int]] = None,
    ) -> Path:
        return private_tempdir(prefix=prefix, dir=dir, owner=owner)

    def reject_symlinks(self, path: Path, *, check_leaf: bool = True) -> Path:
        return reject_symlinks(path, check_leaf=check_leaf)

    def clone_or_copy(self, src: Path, dst: Path, *, preserve_metadata: bool = False) -> bool:
        return clone_or_copy(src, dst, preserve_metadata=preserve_metadata)

    def safe_replace(
        self,
        src: Path,
        dst: Path,
        *,
        max_attempts: int = 8,
        base_delay: float = 0.02,
    ) -> None:
        safe_replace(src, dst, max_attempts=max_attempts, base_delay=base_delay)
