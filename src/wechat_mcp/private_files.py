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
import os
from pathlib import Path
import pwd
import stat
import tempfile


def invoking_user_owner() -> tuple[int, int] | None:
    """Keep freshly extracted keys usable by the user who invoked sudo."""
    sudo_uid = os.environ.get("SUDO_UID")
    if os.geteuid() != 0 or not sudo_uid:
        return None
    user = pwd.getpwuid(int(sudo_uid))
    return user.pw_uid, user.pw_gid


def _make_private_directory(path: Path, owner: tuple[int, int] | None) -> None:
    if path.is_dir():
        return
    _make_private_directory(path.parent, owner)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        if not path.is_dir():
            raise
    else:
        if owner is not None:
            os.chown(path, *owner)


@contextmanager
def private_output(
    path: Path, mode: str = "wb", *, owner: tuple[int, int] | None = None,
    replace: bool = True,
):
    """Write privately, then publish the completed file atomically."""
    _make_private_directory(path.parent, owner)
    options = {"encoding": "utf-8"} if mode == "w" else {}
    with tempfile.NamedTemporaryFile(mode, dir=path.parent, delete=False, **options) as output:
        temp_path = Path(output.name)
        try:
            yield output
            output.flush()
            if owner is not None:
                os.fchown(output.fileno(), *owner)
            os.fchmod(output.fileno(), 0o600)
            os.fsync(output.fileno())
            output.close()
            if replace:
                os.replace(temp_path, path)
            else:
                os.link(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)


@contextmanager
def open_private_input(path: Path, *, require_owner: bool = False):
    """Open a regular file and tighten existing owner-managed permissions."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"Expected a regular file: {path}")
        if info.st_uid == os.geteuid():
            mode = stat.S_IMODE(info.st_mode)
            if mode & 0o077:
                os.fchmod(file.fileno(), mode & ~0o077)
        elif require_owner:
            raise PermissionError(f"File must be owned by the current user: {path}")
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
    with open_private_input(path):
        pass
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            with open_private_input(path.with_name(path.name + suffix)):
                pass
        except FileNotFoundError:
            pass
