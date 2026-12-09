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

"""macOS-specific shadow WeChat bootstrap and LLDB capture helpers."""
from __future__ import annotations

from wechat_mcp.platform.macos.shadow_bootstrap import (
    SHADOW_SKIP_DIRS,
    ShadowWeChatBootstrap,
    inspect_shadow_bootstrap_risks,
    render_lldb_shadow_script,
)

__all__ = [
    "SHADOW_SKIP_DIRS",
    "ShadowWeChatBootstrap",
    "inspect_shadow_bootstrap_risks",
    "render_lldb_shadow_script",
]
