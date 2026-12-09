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

"""Cross-platform application directories, user home resolution, and WeChat storage discovery."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sys
from typing import List, Optional

try:
    import pwd
except ImportError:  # pragma: no cover
    pwd = None  # type: ignore[assignment]


@dataclass(frozen=True)
class AppDirs:
    """Resolved per-user application directories for wechat-mcp."""

    config_dir: Path
    data_dir: Path
    runtime_dir: Path
    cache_dir: Path

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def keys_file(self) -> Path:
        return self.config_dir / "keys.json"

    @property
    def decrypted_dir(self) -> Path:
        return self.data_dir / "decrypted"

    @property
    def decoded_image_dir(self) -> Path:
        return self.data_dir / "decoded_images"

    @property
    def media_export_dir(self) -> Path:
        return self.data_dir / "media_export"

    @property
    def audio_export_dir(self) -> Path:
        return self.data_dir / "decoded_audio"

    @classmethod
    def resolve(
        cls,
        *,
        home: Optional[Path] = None,
        platform: Optional[str] = None,
    ) -> AppDirs:
        """Resolve standard config, data, runtime, and cache directories for *platform*."""
        base_home = Path(home) if home is not None else get_user_home()
        plat = platform or sys.platform

        config_dir = base_home / ".config" / "wechat-mcp"
        data_dir = base_home / ".local" / "share" / "wechat-mcp"
        runtime_dir = data_dir / "runtime"

        if plat == "darwin":
            cache_dir = base_home / "Library" / "Caches" / "wechat-mcp"
        elif plat == "win32":
            local_app_data = os.environ.get("LOCALAPPDATA") if home is None else None
            if local_app_data:
                cache_dir = Path(local_app_data) / "wechat-mcp" / "cache"
            else:
                cache_dir = base_home / "AppData" / "Local" / "wechat-mcp" / "cache"
        else:
            xdg_cache = os.environ.get("XDG_CACHE_HOME") if home is None else None
            if xdg_cache:
                cache_dir = Path(xdg_cache) / "wechat-mcp"
            else:
                cache_dir = base_home / ".cache" / "wechat-mcp"

        return cls(
            config_dir=config_dir,
            data_dir=data_dir,
            runtime_dir=runtime_dir,
            cache_dir=cache_dir,
        )


def get_user_home() -> Path:
    """Resolve user home directory across darwin, linux, and win32 (respecting SUDO_USER)."""
    if sys.platform != "win32":
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user:
            if sys.platform == "darwin":
                candidate = Path(f"/Users/{sudo_user}")
                if candidate.is_dir():
                    return candidate
            elif sys.platform.startswith("linux"):
                candidate = Path(f"/home/{sudo_user}")
                if candidate.is_dir():
                    return candidate
            if pwd is not None:
                try:
                    entry = pwd.getpwnam(sudo_user)
                    candidate = Path(entry.pw_dir)
                    if candidate.is_dir():
                        return candidate
                except (KeyError, OSError):
                    pass
    return Path.home()


def get_app_dirs(
    *,
    home: Optional[Path] = None,
    platform: Optional[str] = None,
) -> AppDirs:
    """Return resolved ``AppDirs`` for the active or requested platform."""
    return AppDirs.resolve(home=home, platform=platform)


def _probe_windows_wechat_registry_save_path(home: Path) -> Optional[Path]:
    """Safely query HKCU\\Software\\Tencent\\WeChat\\FileSavePath on Windows."""
    if sys.platform != "win32":
        return None
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return None

    for subkey in (r"Software\Tencent\WeChat", r"Software\Tencent\Weixin"):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                raw_val, _ = winreg.QueryValueEx(key, "FileSavePath")
        except OSError:
            continue
        if not isinstance(raw_val, str):
            continue
        cleaned = raw_val.strip()
        if not cleaned:
            continue
        if cleaned.lower() == "mydocument:":
            return home / "Documents" / "xwechat_files"
        base = Path(cleaned)
        if base.name.lower() == "xwechat_files":
            return base
        return base / "xwechat_files"
    return None


def get_wechat_search_roots(
    *,
    home: Optional[Path] = None,
    platform: Optional[str] = None,
    existing_only: bool = True,
) -> List[Path]:
    """Return platform candidate directories containing WeChat 4.x user data."""
    base_home = Path(home) if home is not None else get_user_home()
    plat = platform or sys.platform

    candidates: List[Path] = []
    if plat == "darwin":
        candidates.append(
            base_home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data" / "Documents" / "xwechat_files"
        )
        candidates.append(base_home / "Documents" / "xwechat_files")
    elif plat.startswith("linux"):
        candidates.append(base_home / "Documents" / "xwechat_files")
        candidates.append(base_home / ".local" / "share" / "weixin" / "data")
    else:
        reg_root = _probe_windows_wechat_registry_save_path(base_home)
        if reg_root is not None:
            candidates.append(reg_root)
        candidates.append(base_home / "Documents" / "xwechat_files")
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Tencent" / "xwechat" / "xwechat_files")

    seen: set[Path] = set()
    unique: List[Path] = []
    for root in candidates:
        if root in seen:
            continue
        seen.add(root)
        if not existing_only or root.exists():
            unique.append(root)
    return unique
