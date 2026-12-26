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

"""Cross-platform desktop notification Protocol with macOS and fallback backends."""
from __future__ import annotations

import shutil
import subprocess
import sys
from typing import Optional, Protocol


class Notifier(Protocol):
    """Protocol for delivering local desktop notifications."""

    def notify(self, *, title: str, message: str, subtitle: str = "") -> str: ...


class MacOSNotifier:
    """macOS notification backend using terminal-notifier with osascript fallback."""

    def notify(self, *, title: str, message: str, subtitle: str = "") -> str:
        tn = shutil.which("terminal-notifier")
        if tn:
            result = subprocess.run(
                [tn, "-title", title, "-subtitle", subtitle, "-message", message],
                check=False,
                capture_output=True,
                timeout=5,
            )
            return "notified_terminal_notifier" if result.returncode == 0 else "notify_error"
        if sys.platform != "darwin":
            return "notify_unsupported"
        script = (
            "on run argv\n"
            "  display notification (item 1 of argv) with title (item 2 of argv) subtitle (item 3 of argv)\n"
            "end run"
        )
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script, message, title, subtitle],
            check=False,
            capture_output=True,
            timeout=5,
        )
        return "notified_osascript" if result.returncode == 0 else "notify_error"


class FallbackNotifier:
    """Non-macOS fallback notifier (uses terminal-notifier if present, else reports unsupported)."""

    def notify(self, *, title: str, message: str, subtitle: str = "") -> str:
        tn = shutil.which("terminal-notifier")
        if tn:
            result = subprocess.run(
                [tn, "-title", title, "-subtitle", subtitle, "-message", message],
                check=False,
                capture_output=True,
                timeout=5,
            )
            return "notified_terminal_notifier" if result.returncode == 0 else "notify_error"
        return "notify_unsupported"


def get_notifier(*, platform: Optional[str] = None) -> Notifier:
    """Select the appropriate ``Notifier`` implementation for *platform*."""
    plat = platform or sys.platform
    if plat == "darwin":
        return MacOSNotifier()
    return FallbackNotifier()


def send_notification(
    *,
    title: str,
    message: str,
    subtitle: str = "",
    platform: Optional[str] = None,
) -> str:
    """Deliver a local desktop notification using the active platform backend."""
    return get_notifier(platform=platform).notify(
        title=title,
        message=message,
        subtitle=subtitle,
    )
