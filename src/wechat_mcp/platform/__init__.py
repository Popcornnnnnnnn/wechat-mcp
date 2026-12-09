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

"""Cross-platform abstraction seams for paths, private FS, secrets, and notifications."""
from __future__ import annotations

from wechat_mcp.platform.fs import (
    DefaultPrivateFS,
    PrivateFS,
    clone_or_copy,
    private_dir,
    private_tempdir,
    register_replace_suspender,
    reject_symlinks,
    safe_replace,
)
from wechat_mcp.platform.notifier import (
    FallbackNotifier,
    MacOSNotifier,
    Notifier,
    get_notifier,
    send_notification,
)
from wechat_mcp.platform.paths import (
    AppDirs,
    get_app_dirs,
    get_user_home,
    get_wechat_search_roots,
)
from wechat_mcp.platform.process import find_wechat_pid
from wechat_mcp.platform.secrets import (
    PASSPHRASE_KEYCHAIN_SERVICE,
    MacOSKeychainSecretStore,
    PrivateFileSecretStore,
    SecretStore,
    clear_saved_passphrase,
    delete_passphrase_keychain,
    has_passphrase_keychain,
    has_saved_passphrase,
    load_passphrase_keychain,
    load_saved_passphrase,
    save_passphrase_keychain,
    save_saved_passphrase,
)

__all__ = [
    "AppDirs",
    "DefaultPrivateFS",
    "FallbackNotifier",
    "MacOSKeychainSecretStore",
    "MacOSNotifier",
    "Notifier",
    "PASSPHRASE_KEYCHAIN_SERVICE",
    "PrivateFS",
    "PrivateFileSecretStore",
    "SecretStore",
    "clear_saved_passphrase",
    "clone_or_copy",
    "delete_passphrase_keychain",
    "find_wechat_pid",
    "get_app_dirs",
    "get_notifier",
    "get_user_home",
    "get_wechat_search_roots",
    "has_passphrase_keychain",
    "has_saved_passphrase",
    "load_passphrase_keychain",
    "load_saved_passphrase",
    "private_dir",
    "private_tempdir",
    "register_replace_suspender",
    "reject_symlinks",
    "safe_replace",
    "save_passphrase_keychain",
    "save_saved_passphrase",
    "send_notification",
]
