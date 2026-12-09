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

"""Tests for PR 4 decomposition of passphrase_keys into BYOK and macOS shadow modules."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys

from wechat_mcp.crypto import byok_import, kdf, lldb_keys, passphrase_keys
from wechat_mcp import platform as platform_pkg
from wechat_mcp.platform import macos as macos_platform
from wechat_mcp.platform import process as platform_process
from wechat_mcp.platform.macos import shadow_bootstrap

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "wechat_mcp"


def _run_import_probe(module_name: str) -> set[str]:
    env = dict(os.environ)
    src_dir = str((REPO_ROOT / "src").resolve())
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    probe = (
        f"import json, sys, {module_name}; "
        "loaded = sorted(m for m in sys.modules if m.startswith('wechat_mcp.')); "
        "print(json.dumps(loaded))"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return set(json.loads(res.stdout))


def test_decomposed_module_line_budgets() -> None:
    """Each decomposed module stays under 1,000 lines and the facade stays under 350 lines."""
    facade_lines = len((SRC_ROOT / "crypto" / "passphrase_keys.py").read_text(encoding="utf-8").splitlines())
    assert facade_lines < 350, f"passphrase_keys.py has {facade_lines} lines (expected < 350)"

    for rel in (
        "crypto/byok_import.py",
        "platform/macos/__init__.py",
        "platform/macos/shadow_bootstrap.py",
        "platform/macos/lldb_shadow_script.py",
    ):
        line_count = len((SRC_ROOT / rel).read_text(encoding="utf-8").splitlines())
        assert line_count < 1000, f"{rel} has {line_count} lines (expected < 1000)"


def test_byok_import_isolates_lldb_and_shadow_bootstrap() -> None:
    """Importing crypto.byok_import never loads lldb_keys or macOS shadow_bootstrap."""
    loaded = _run_import_probe("wechat_mcp.crypto.byok_import")
    assert "wechat_mcp.crypto.byok_import" in loaded
    assert "wechat_mcp.crypto.kdf" in loaded
    assert "wechat_mcp.crypto.lldb_keys" not in loaded
    assert "wechat_mcp.platform.macos" not in loaded
    assert "wechat_mcp.platform.macos.shadow_bootstrap" not in loaded


def test_doctor_imports_without_shadow_bootstrap_or_lldb_keys() -> None:
    """Importing wechat_mcp.doctor uses platform.process + byok_import without shadow_bootstrap or lldb_keys."""
    loaded = _run_import_probe("wechat_mcp.doctor")
    assert "wechat_mcp.crypto.byok_import" in loaded
    assert "wechat_mcp.platform.process" in loaded
    assert "wechat_mcp.crypto.lldb_keys" not in loaded
    assert "wechat_mcp.platform.macos" not in loaded
    assert "wechat_mcp.platform.macos.shadow_bootstrap" not in loaded


def test_lldb_shadow_script_parses_and_renders_all_hooks(tmp_path: Path) -> None:
    """Standalone lldb_shadow_script.py parses via ast.parse and renders concrete hook code."""
    script_file = SRC_ROOT / "platform" / "macos" / "lldb_shadow_script.py"
    raw_template = script_file.read_text(encoding="utf-8")
    tree = ast.parse(raw_template, filename=str(script_file))

    defined_funcs = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    expected_hooks = {
        "derive_mac_key",
        "verify_page1",
        "bp_pbkdf_callback",
        "bp_openssl_pbkdf_callback",
        "bp_evp_cipher_callback",
        "bp_sqlite3_key_callback",
        "bp_sqlite3_key_v2_callback",
        "bp_crypt_callback",
        "bp_mode_callback",
        "run_until",
    }
    assert expected_hooks.issubset(defined_funcs)

    db_dir = tmp_path / "db storage"
    output_file = tmp_path / "capture output.json"
    rendered = shadow_bootstrap.render_lldb_shadow_script(
        db_dir,
        ["contact/contact.db", "message/message_0.db"],
        output_file,
    )
    compile(rendered, "lldb_shadow_hook.py", "exec")

    assert "__WECHAT_MCP_TARGET_DBS__" not in rendered
    assert "__WECHAT_MCP_OUTPUT_PATH__" not in rendered
    assert f"db_dir = Path({json.dumps(str(db_dir))})" in rendered
    assert '_target_dbs = ["contact/contact.db", "message/message_0.db"]' in rendered
    capture_line = next(ln for ln in rendered.splitlines() if ln.startswith("output_path = Path("))
    assert Path(json.loads(capture_line.removeprefix("output_path = Path(")[:-1])) == output_file


def test_facade_reexports_match_decomposed_modules() -> None:
    """passphrase_keys re-exports canonical symbols from kdf, byok_import, and shadow_bootstrap."""
    assert passphrase_keys.derive_db_key_from_passphrase is kdf.derive_db_key_from_passphrase
    assert passphrase_keys.parse_passphrase_bytes is kdf.parse_passphrase_bytes
    assert passphrase_keys.ExternalKeySource is byok_import.ExternalKeySource
    assert passphrase_keys.discover_external_key_sources is byok_import.discover_external_key_sources
    assert passphrase_keys.import_external_keys is byok_import.import_external_keys
    assert passphrase_keys.derive_all_db_keys_from_passphrase is byok_import.derive_all_db_keys_from_passphrase
    assert passphrase_keys.ShadowWeChatBootstrap is shadow_bootstrap.ShadowWeChatBootstrap
    assert passphrase_keys.SHADOW_SKIP_DIRS is shadow_bootstrap.SHADOW_SKIP_DIRS
    assert macos_platform.ShadowWeChatBootstrap is shadow_bootstrap.ShadowWeChatBootstrap
    assert macos_platform.render_lldb_shadow_script is shadow_bootstrap.render_lldb_shadow_script
    assert platform_pkg.find_wechat_pid is platform_process.find_wechat_pid
    assert lldb_keys.find_wechat_pid is platform_process.find_wechat_pid
    assert passphrase_keys.find_wechat_pid is platform_process.find_wechat_pid
