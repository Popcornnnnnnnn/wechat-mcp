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

"""Optional UI-adapter for triggering a Moments (朋友圈) refresh on macOS.

WeChat only refreshes the Moments timeline when the Moments view is opened.
Its URL schemes and background menu actions are ignored, whereas pressing
``Cmd+4`` (``Window > Moments``) while WeChat is frontmost triggers a fetch.
This adapter is opt-in (used only when ``wechat-mcp sync --refresh`` is
explicitly passed) and requires macOS Accessibility permission.
"""
from __future__ import annotations

import subprocess
import sys
import time
from typing import Optional, Protocol, runtime_checkable

_SCRIPT = """
tell application "System Events"
    set prevName to name of first application process whose frontmost is true
    set frontmost of process "WeChat" to true
    delay 0.7
    keystroke "4" using command down
    delay 0.7
    try
        set frontmost of process prevName to true
    end try
end tell
"""


@runtime_checkable
class MomentsRefreshAdapter(Protocol):
    """Interface for optional client UI/automation timeline refreshers."""

    def refresh(self, timeout: float = 15.0, settle: float = 4.0) -> bool: ...


class AppleScriptMomentsRefresher:
    """macOS Accessibility refresher that activates WeChat and presses Cmd+4."""

    def refresh(self, timeout: float = 15.0, settle: float = 4.0) -> bool:
        if sys.platform != "darwin":
            return False
        try:
            completed = subprocess.run(
                ["osascript", "-e", _SCRIPT],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (subprocess.TimeoutExpired, OSError):
            return False
        time.sleep(settle)
        return completed.returncode == 0


def refresh_moments(
    timeout: float = 15.0,
    settle: float = 4.0,
    adapter: Optional[MomentsRefreshAdapter] = None,
) -> bool:
    """Trigger a Moments refresh via the given adapter (default: AppleScript on macOS)."""
    refresher = adapter if adapter is not None else AppleScriptMomentsRefresher()
    return refresher.refresh(timeout=timeout, settle=settle)
