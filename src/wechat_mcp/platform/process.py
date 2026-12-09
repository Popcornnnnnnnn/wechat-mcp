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

"""Cross-platform process inspection helpers."""
from __future__ import annotations

import os
import subprocess
from typing import Optional

from wechat_mcp.private_files import invoking_user_owner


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


__all__ = ["find_wechat_pid"]
