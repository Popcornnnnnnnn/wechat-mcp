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

"""kqueue vnode file system monitor for macOS WeChat databases."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntFlag
import errno
import logging
import os
from pathlib import Path
import stat
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

logger = logging.getLogger("wechat_mcp.watcher.kqueue")

try:
    import select
    HAS_KQUEUE = hasattr(select, "kqueue")
except ImportError:
    HAS_KQUEUE = False


class VnodeFlags(IntFlag):
    """Vnode event flags modeled after BSD / macOS sys/event.h EVFILT_VNODE."""
    NOTE_DELETE = 0x00000001
    NOTE_WRITE = 0x00000002
    NOTE_EXTEND = 0x00000004
    NOTE_ATTRIB = 0x00000008
    NOTE_LINK = 0x00000010
    NOTE_RENAME = 0x00000020
    NOTE_REVOKE = 0x00000040
    NOTE_TRUNCATE = 0x00000080


@dataclass
class WatcherEvent:
    """Represents a monitored file-system change event."""
    path: Path
    flags: VnodeFlags
    timestamp: float
    seq: int = 0


class VnodeWatch:
    """
    kqueue vnode file system monitor implementing PROJECT.md §F6 contract.

    Features:
    - Target registration with descriptor limit enforcement (simulates EMFILE).
    - Event loop subscription mechanism with callback dispatch.
    - Configurable temporal debouncing and coalescing of rapid writes.
    - Automatic reconnection / re-arming after file rotation/truncation.
    - Directory scanning for candidate WeChat DB & WAL files.
    """

    DB_SUBDIRS = (
        "message",
        "session",
        "contact",
        "favorite",
        "sns",
        "general",
    )

    DB_PATTERNS = (
        "message_[0-9]*.db",
        "message_[0-9]*.db-wal",
        "contact.db",
        "contact.db-wal",
        "session.db",
        "session.db-wal",
        "favorite.db",
        "favorite.db-wal",
        "sns.db",
        "sns.db-wal",
        "general.db",
        "general.db-wal",
    )

    def __init__(
        self,
        base_dir: Optional[Union[str, Path]] = None,
        debounce_interval_ms: float = 50.0,
        max_watches: int = 1024,
        auto_rescan: bool = False,
    ):
        self._lock = threading.RLock()
        self._closed = False
        self._close_event = threading.Event()
        if base_dir is not None:
            raw_base = Path(base_dir)
            if raw_base.is_symlink():
                raise OSError(errno.ELOOP, "Symlink base directory is not permitted")
            self.base_dir: Optional[Path] = raw_base.resolve()
        else:
            self.base_dir = None
        self.path = self.base_dir  # Legacy compatibility alias
        self.debounce_interval_ms = float(debounce_interval_ms)
        self.max_watches = max(1, int(max_watches))
        self.watches: Dict[Path, VnodeFlags] = {}
        self.handles: Dict[Path, int] = {}  # Path -> OS file descriptor
        self._watched_dirs: Set[Path] = set()
        self._cap_warned = False
        self.subscribers: List[Callable[[WatcherEvent], None]] = []
        self._last_event_time: Dict[Path, float] = {}
        self._event_seq = 0
        self._queue = None

        if HAS_KQUEUE:
            try:
                q = select.kqueue()
                try:
                    os.set_inheritable(q.fileno(), False)
                except Exception:
                    pass
                self._queue = q
            except Exception as e:
                logger.debug("kqueue initialization skipped: %s", e)
                self._queue = None
        self.queue = self._queue  # Legacy attribute access

        if self.base_dir and auto_rescan and self.base_dir.is_dir():
            try:
                self.rescan()
            except BaseException:
                self.close()
                raise

    def watch_file(
        self,
        path: Union[str, Path],
        flags: VnodeFlags = (
            VnodeFlags.NOTE_WRITE
            | VnodeFlags.NOTE_EXTEND
            | VnodeFlags.NOTE_TRUNCATE
            | VnodeFlags.NOTE_ATTRIB
        ),
    ) -> None:
        """Register a file path for vnode monitoring."""
        raw_p = Path(path)
        if raw_p.is_symlink():
            raise OSError(errno.ELOOP, "Symlink paths cannot be watched")
        p = raw_p.resolve()
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, "Symlink paths cannot be watched")
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise OSError(errno.EINVAL, "Watch target must be a regular file or directory")

        with self._lock:
            if self._closed:
                raise ValueError("VnodeWatch is closed")
            if p not in self.watches and len(self.watches) >= self.max_watches:
                raise OSError(errno.EMFILE, "Too many open files")
            self.watches[p] = flags

            # If real kqueue is available and file exists on disk, arm OS descriptor
            if self._queue is not None and p.exists() and p not in self.handles:
                self._arm_os_watch(p, flags)

    def add_watch(
        self,
        path: Union[str, Path],
        flags: VnodeFlags = (
            VnodeFlags.NOTE_WRITE
            | VnodeFlags.NOTE_EXTEND
            | VnodeFlags.NOTE_TRUNCATE
            | VnodeFlags.NOTE_ATTRIB
        ),
    ) -> None:
        """Alias for watch_file."""
        self.watch_file(path, flags)

    def unwatch_file(self, path: Union[str, Path]) -> None:
        """Deregister a monitored file path."""
        p = Path(path).resolve()
        with self._lock:
            self.watches.pop(p, None)
            self._last_event_time.pop(p, None)
            self._disarm_os_watch(p)

    def subscribe(self, callback: Callable[[WatcherEvent], None]) -> None:
        """Register an event listener callback."""
        with self._lock:
            if self._closed:
                return
            self.subscribers.append(callback)

    def emit_event(
        self,
        path: Union[str, Path],
        flags: VnodeFlags,
    ) -> Optional[WatcherEvent]:
        """
        Process a file event, apply debouncing/coalescing, and dispatch to subscribers.
        Returns the generated WatcherEvent or None if coalesced.
        """
        p = Path(path).resolve()
        with self._lock:
            if self._closed:
                return None
            now = time.time()
            last_t = self._last_event_time.get(p, 0.0)

            # Handle rapid write coalescing within debounce window
            if (
                (now - last_t) * 1000.0 < self.debounce_interval_ms
                and bool(flags & VnodeFlags.NOTE_WRITE)
                and not bool(flags & (VnodeFlags.NOTE_DELETE | VnodeFlags.NOTE_RENAME))
            ):
                return None

            # Check for file deletion
            if not p.exists() and not (flags & VnodeFlags.NOTE_DELETE):
                flags = flags | VnodeFlags.NOTE_DELETE

            if flags & (VnodeFlags.NOTE_DELETE | VnodeFlags.NOTE_RENAME):
                self._disarm_os_watch(p)
                if p != self.base_dir and p not in self._watched_dirs:
                    self.watches.pop(p, None)
                    self._last_event_time.pop(p, None)
                else:
                    self._last_event_time[p] = now
            else:
                self._last_event_time[p] = now

            self._event_seq += 1
            event = WatcherEvent(path=p, flags=flags, timestamp=now, seq=self._event_seq)
            callbacks = list(self.subscribers)

        for callback in callbacks:
            try:
                callback(event)
            except Exception as e:
                logger.warning("Error in watcher callback: %s", type(e).__name__)

        return event

    def rescan(self) -> None:
        """Scan base directory (plus WeChat 4.x DB subdirs) for candidate DB/WAL files and arm watches."""
        with self._lock:
            if self._closed or not self.base_dir or self.base_dir.is_symlink() or not self.base_dir.is_dir():
                return

            # Purge watched paths that vanished or turned into symlinks
            for watched_p in list(self.watches.keys()):
                if watched_p == self.base_dir:
                    continue
                if watched_p.is_symlink() or not watched_p.exists():
                    self._disarm_os_watch(watched_p)
                    self.watches.pop(watched_p, None)
                    self._last_event_time.pop(watched_p, None)
                    self._watched_dirs.discard(watched_p)

            watch_flags = (
                VnodeFlags.NOTE_WRITE
                | VnodeFlags.NOTE_EXTEND
                | VnodeFlags.NOTE_RENAME
                | VnodeFlags.NOTE_DELETE
                | VnodeFlags.NOTE_TRUNCATE
                | VnodeFlags.NOTE_ATTRIB
            )

            dir_candidates: List[Path] = [self.base_dir]
            for sub in self.DB_SUBDIRS:
                sub_dir = self.base_dir / sub
                try:
                    if not sub_dir.is_symlink() and sub_dir.is_dir():
                        dir_candidates.append(sub_dir.resolve())
                except OSError:
                    continue

            ordered_files: List[Path] = []
            seen_files: Set[Path] = set()
            for scan_dir in dir_candidates:
                dir_matches: List[Path] = []
                for pattern in self.DB_PATTERNS:
                    try:
                        for match in scan_dir.glob(pattern):
                            if not match.is_symlink() and match not in seen_files:
                                seen_files.add(match)
                                dir_matches.append(match)
                    except Exception:
                        pass
                ordered_files.extend(sorted(dir_matches))

            # Arm core directories and files first so auxiliary dirs never crowd out message/session WALs
            for p in dir_candidates + ordered_files:
                if p.is_symlink():
                    continue
                resolved = p.resolve()
                if resolved in self.handles:
                    continue
                active_count = max(len(self.watches), len(self.handles))
                if resolved not in self.watches and active_count >= self.max_watches:
                    if not self._cap_warned:
                        logger.warning(
                            "Watch limit reached (%d/%d); additional files will rely on fallback polling",
                            active_count,
                            self.max_watches,
                        )
                        self._cap_warned = True
                    break
                try:
                    self.watch_file(resolved, watch_flags)
                except OSError as exc:
                    if exc.errno in (errno.EMFILE, getattr(errno, "ENFILE", errno.EMFILE)):
                        if not self._cap_warned:
                            logger.warning("OS file-descriptor watch limit reached; relying on fallback polling")
                            self._cap_warned = True
                        break
                    raise
            else:
                self._cap_warned = False

            dir_set = set(dir_candidates)
            self._watched_dirs = {d for d in dir_set if d in self.watches}

    @property
    def is_event_driven(self) -> bool:
        """Return True when backed by an active OS kqueue descriptor."""
        with self._lock:
            return not self._closed and self._queue is not None

    def wait(self, timeout: float = 30.0) -> bool:
        """
        Poll kqueue for file system changes.
        Returns True if monitored database files changed, False on timeout.
        """
        with self._lock:
            if self._closed:
                return False
            queue = self._queue

        if queue is None:
            sleep_s = max(0.0, float(timeout))
            if sleep_s > 0.0:
                self._close_event.wait(sleep_s)
            return False

        try:
            events = queue.control(None, 64, timeout)
        except (OSError, ValueError, AttributeError):
            return False

        changed = False
        dir_changed = False
        pending_events: List[Tuple[Path, VnodeFlags]] = []

        with self._lock:
            if self._closed or self._queue is None:
                return False

            for e in events:
                path = next((p for p, fd in self.handles.items() if fd == e.ident), None)
                if path is None:
                    continue

                if path != self.base_dir and path not in self._watched_dirs:
                    changed = True
                else:
                    dir_changed = True

                vflags = VnodeFlags(0)
                if e.fflags & getattr(select, "KQ_NOTE_WRITE", 0):
                    vflags |= VnodeFlags.NOTE_WRITE
                if e.fflags & getattr(select, "KQ_NOTE_EXTEND", 0):
                    vflags |= VnodeFlags.NOTE_EXTEND
                if e.fflags & getattr(select, "KQ_NOTE_DELETE", 0):
                    vflags |= VnodeFlags.NOTE_DELETE
                if e.fflags & getattr(select, "KQ_NOTE_RENAME", 0):
                    vflags |= VnodeFlags.NOTE_RENAME
                if e.fflags & getattr(select, "KQ_NOTE_ATTRIB", 0):
                    vflags |= VnodeFlags.NOTE_ATTRIB
                if e.fflags & 0x00000080:  # NOTE_TRUNCATE
                    vflags |= VnodeFlags.NOTE_TRUNCATE

                if e.fflags & (getattr(select, "KQ_NOTE_RENAME", 0) | getattr(select, "KQ_NOTE_DELETE", 0)):
                    self._disarm_os_watch(path)
                    if path != self.base_dir and path not in self._watched_dirs:
                        self.watches.pop(path, None)
                        self._last_event_time.pop(path, None)

                pending_events.append((path, vflags or VnodeFlags.NOTE_WRITE))

        for path, ev_flags in pending_events:
            self.emit_event(path, ev_flags)

        with self._lock:
            if self._closed or self._queue is None:
                return changed
            before = set(self.handles)
            try:
                self.rescan()
            except OSError as exc:
                logger.warning("Watcher rescan error (%s)", type(exc).__name__)
            if dir_changed:
                changed |= bool(set(self.handles) - before)

        return changed

    def _arm_os_watch(self, p: Path, flags: VnodeFlags) -> None:
        """Open OS file descriptor with O_EVTONLY and add kevent to kqueue."""
        with self._lock:
            if self._closed or not HAS_KQUEUE or self._queue is None:
                return
            if p.is_symlink():
                return
            if len(self.handles) >= self.max_watches:
                raise OSError(errno.EMFILE, "Too many open files")

            open_flags = (
                getattr(os, "O_EVTONLY", os.O_RDONLY)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                fd = os.open(p, open_flags)
            except OSError as e:
                if e.errno in (errno.EMFILE, errno.ENFILE):
                    raise OSError(errno.EMFILE, "Too many open files") from e
                return

            try:
                st = os.fstat(fd)
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                    os.close(fd)
                    return
                if not getattr(os, "O_CLOEXEC", 0):
                    os.set_inheritable(fd, False)
            except OSError:
                try:
                    os.close(fd)
                except OSError:
                    pass
                return

            kq_fflags = 0
            if flags & VnodeFlags.NOTE_DELETE and hasattr(select, "KQ_NOTE_DELETE"):
                kq_fflags |= select.KQ_NOTE_DELETE
            if flags & VnodeFlags.NOTE_WRITE and hasattr(select, "KQ_NOTE_WRITE"):
                kq_fflags |= select.KQ_NOTE_WRITE
            if flags & VnodeFlags.NOTE_EXTEND and hasattr(select, "KQ_NOTE_EXTEND"):
                kq_fflags |= select.KQ_NOTE_EXTEND
            if flags & VnodeFlags.NOTE_ATTRIB and hasattr(select, "KQ_NOTE_ATTRIB"):
                kq_fflags |= select.KQ_NOTE_ATTRIB
            if flags & VnodeFlags.NOTE_RENAME and hasattr(select, "KQ_NOTE_RENAME"):
                kq_fflags |= select.KQ_NOTE_RENAME
            if flags & VnodeFlags.NOTE_REVOKE and hasattr(select, "KQ_NOTE_REVOKE"):
                kq_fflags |= select.KQ_NOTE_REVOKE
            if flags & VnodeFlags.NOTE_TRUNCATE:
                kq_fflags |= 0x00000080

            default_fflags = 0
            if hasattr(select, "KQ_NOTE_WRITE"):
                default_fflags |= select.KQ_NOTE_WRITE
            if hasattr(select, "KQ_NOTE_EXTEND"):
                default_fflags |= select.KQ_NOTE_EXTEND

            event = select.kevent(
                fd,
                filter=select.KQ_FILTER_VNODE,
                flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                fflags=kq_fflags or default_fflags,
            )
            try:
                self._queue.control([event], 0, 0)
                self.handles[p] = fd
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _disarm_os_watch(self, p: Path) -> None:
        """Close OS descriptor and remove from active handles."""
        with self._lock:
            fd = self.handles.pop(p, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def close(self) -> None:
        """Shut down the monitor and release all file descriptors and kqueue."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._close_event.set()
            if self._queue is not None:
                try:
                    self._queue.close()
                except (OSError, ValueError):
                    pass
                self._queue = None
            self.queue = None

            for fd in list(self.handles.values()):
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.handles.clear()
            self.watches.clear()
            self._watched_dirs.clear()
            self._last_event_time.clear()
            self.subscribers.clear()

    def __enter__(self) -> VnodeWatch:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


KqueueWatcher = VnodeWatch
ReferenceKqueueWatcher = VnodeWatch
