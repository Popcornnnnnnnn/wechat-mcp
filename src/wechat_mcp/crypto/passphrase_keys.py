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

"""Backwards-compatible facade for SQLCipher 4 KDF, BYOK import, shadow bootstrap, and secrets."""
from __future__ import annotations

import logging
from pathlib import Path
import subprocess as subprocess
import sys as sys
from typing import Dict, List, Optional, Tuple, Union

from wechat_mcp.crypto.byok_import import (
    ExternalKeySource as ExternalKeySource,
    _DEFAULT_EXTERNAL_SOURCES as _DEFAULT_EXTERNAL_SOURCES,
    _HEX_32_RE as _HEX_32_RE,
    _HEX_64_RE as _HEX_64_RE,
    _IGNORED_DB_SUFFIXES as _IGNORED_DB_SUFFIXES,
    _MAX_KEY_SOURCE_BYTES as _MAX_KEY_SOURCE_BYTES,
    _collect_real_db_pages as _collect_real_db_pages,
    _count_source_entries as _count_source_entries,
    _detect_external_format as _detect_external_format,
    _extract_greenbubbles_passphrase as _extract_greenbubbles_passphrase,
    _extract_wcdb_tool_passphrases as _extract_wcdb_tool_passphrases,
    _extract_wxkey_map as _extract_wxkey_map,
    _load_existing_keys_json as _load_existing_keys_json,
    _merge_and_write_keys_json as _merge_and_write_keys_json,
    _normalize_hex_key as _normalize_hex_key,
    _normalize_rel_db_path as _normalize_rel_db_path,
    _read_regular_text as _read_regular_text,
    _verify_salt_or_path_entries as _verify_salt_or_path_entries,
    derive_all_db_keys_from_passphrase as derive_all_db_keys_from_passphrase,
    discover_external_key_sources as discover_external_key_sources,
    import_external_keys as import_external_keys,
)
from wechat_mcp.crypto.kdf import (
    SQLCIPHER4_PBKDF2_ITERATIONS as SQLCIPHER4_PBKDF2_ITERATIONS,
    derive_db_key_from_passphrase as derive_db_key_from_passphrase,
    parse_passphrase_bytes as parse_passphrase_bytes,
)
from wechat_mcp.platform.process import find_wechat_pid as find_wechat_pid
from wechat_mcp.platform import secrets as _platform_secrets
from wechat_mcp.platform.macos import shadow_bootstrap as _shadow_bootstrap
from wechat_mcp.platform.macos.shadow_bootstrap import (
    SHADOW_SKIP_DIRS as SHADOW_SKIP_DIRS,
    ShadowWeChatBootstrap as ShadowWeChatBootstrap,
    _DEFAULT_SOURCE_APP as _DEFAULT_SOURCE_APP,
    _WECHAT_BUNDLE_ID as _WECHAT_BUNDLE_ID,
    _apfs_clone_path as _apfs_clone_path,
    _clear_immutable_flags as _clear_immutable_flags,
    _clone_filtered_tree as _clone_filtered_tree,
    _is_valid_adhoc_signed_bundle as _is_valid_adhoc_signed_bundle,
    _subtree_has_skips_or_symlinks as _subtree_has_skips_or_symlinks,
    _tighten_tree_permissions as _tighten_tree_permissions,
    _validate_wechat_bundle as _validate_wechat_bundle,
    render_lldb_shadow_script as render_lldb_shadow_script,
)
from wechat_mcp.platform.secrets import (
    PASSPHRASE_KEYCHAIN_SERVICE as PASSPHRASE_KEYCHAIN_SERVICE,
    _SAFE_PASSPHRASE_ACCOUNT_RE as _SAFE_PASSPHRASE_ACCOUNT_RE,
    _default_passphrase_file as _default_passphrase_file,
    _has_valid_passphrase_file as _has_valid_passphrase_file,
    _keychain_allowed as _keychain_allowed,
    _load_passphrase_file as _load_passphrase_file,
    _normalize_passphrase_account as _normalize_passphrase_account,
)
from wechat_mcp.private_files import invoking_user_owner

logger = logging.getLogger("wechat_mcp.crypto.passphrase_keys")


def inspect_shadow_bootstrap_risks(source_app: Path = _DEFAULT_SOURCE_APP) -> List[str]:
    """Return read-only preflight warnings before launching a shadow WeChat capture."""
    return _shadow_bootstrap.inspect_shadow_bootstrap_risks(
        source_app, _find_wechat_pid_fn=find_wechat_pid
    )


def _build_security_cmd(args: List[str]) -> Tuple[List[str], Optional[Dict[str, str]]]:
    """Build `/usr/bin/security` invocation targeting the invoking user's session under sudo."""
    return _platform_secrets._build_security_cmd(args, owner_fn=invoking_user_owner)


def save_passphrase_keychain(passphrase: Union[bytes, str], *, wxid: Optional[str] = None) -> bool:
    """Persist validated 64-hex SQLCipher 4 passphrase to macOS Keychain via stdin pipe (zero argv secret)."""
    return _platform_secrets.save_passphrase_keychain(
        passphrase, wxid=wxid, _owner_fn=invoking_user_owner
    )


def has_passphrase_keychain(*, wxid: Optional[str] = None) -> bool:
    """Check whether a saved passphrase Keychain item exists without reading secret data (-w)."""
    return _platform_secrets.has_passphrase_keychain(wxid=wxid, _owner_fn=invoking_user_owner)


def load_passphrase_keychain(*, wxid: Optional[str] = None) -> Optional[bytes]:
    """Load and validate the 32-byte passphrase from macOS Keychain (returns None when absent)."""
    return _platform_secrets.load_passphrase_keychain(wxid=wxid, _owner_fn=invoking_user_owner)


def delete_passphrase_keychain(*, wxid: Optional[str] = None) -> bool:
    """Delete a saved passphrase item from macOS Keychain."""
    return _platform_secrets.delete_passphrase_keychain(wxid=wxid, _owner_fn=invoking_user_owner)


def save_saved_passphrase(
    passphrase: Union[bytes, str],
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
    store: str = "auto",
) -> str:
    """Persist validated passphrase to Keychain or private 0600 file. Returns 'keychain' or 'file'."""
    return _platform_secrets.save_saved_passphrase(
        passphrase,
        wxid=wxid,
        keys_file=keys_file,
        store=store,
        _keychain_allowed_fn=_keychain_allowed,
        _save_keychain_fn=save_passphrase_keychain,
    )


def load_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> Optional[bytes]:
    """Load saved passphrase from Keychain or private 0600 file (returns None if missing)."""
    return _platform_secrets.load_saved_passphrase(
        wxid=wxid,
        keys_file=keys_file,
        _keychain_allowed_fn=_keychain_allowed,
        _load_keychain_fn=load_passphrase_keychain,
    )


def has_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> bool:
    """Check whether a valid saved passphrase exists without mutating permissions or caching secrets."""
    return _platform_secrets.has_saved_passphrase(
        wxid=wxid,
        keys_file=keys_file,
        _keychain_allowed_fn=_keychain_allowed,
        _has_keychain_fn=has_passphrase_keychain,
    )


def clear_saved_passphrase(
    *,
    wxid: Optional[str] = None,
    keys_file: Optional[Path] = None,
) -> Dict[str, bool]:
    """Remove saved passphrase from Keychain and local private file (validating file path first)."""
    return _platform_secrets.clear_saved_passphrase(
        wxid=wxid,
        keys_file=keys_file,
        _keychain_allowed_fn=_keychain_allowed,
        _delete_keychain_fn=delete_passphrase_keychain,
    )


__all__ = [
    "ExternalKeySource",
    "PASSPHRASE_KEYCHAIN_SERVICE",
    "SHADOW_SKIP_DIRS",
    "SQLCIPHER4_PBKDF2_ITERATIONS",
    "ShadowWeChatBootstrap",
    "clear_saved_passphrase",
    "delete_passphrase_keychain",
    "derive_all_db_keys_from_passphrase",
    "derive_db_key_from_passphrase",
    "discover_external_key_sources",
    "find_wechat_pid",
    "has_passphrase_keychain",
    "has_saved_passphrase",
    "import_external_keys",
    "inspect_shadow_bootstrap_risks",
    "load_passphrase_keychain",
    "load_saved_passphrase",
    "parse_passphrase_bytes",
    "render_lldb_shadow_script",
    "save_passphrase_keychain",
    "save_saved_passphrase",
]
