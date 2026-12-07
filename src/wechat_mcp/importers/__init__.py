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

"""Zero-SIP importers for WeChat 4.1.13+ exported chat archives."""
from __future__ import annotations

from wechat_mcp.importers.forward_zip import (
    MAX_COMPRESSION_RATIO,
    MAX_FILES,
    MAX_TOTAL_UNCOMPRESSED,
    ImportedArchiveReader,
    ZipImportError,
    import_forward_zip,
)

__all__ = [
    "ImportedArchiveReader",
    "MAX_COMPRESSION_RATIO",
    "MAX_FILES",
    "MAX_TOTAL_UNCOMPRESSED",
    "ZipImportError",
    "import_forward_zip",
]
