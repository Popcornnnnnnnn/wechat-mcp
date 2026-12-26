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
"""Tests for ChatVault MCP rename metadata, import shim, CLI aliases, and CHATVAULT_*/WECHAT_* env fallback."""
from __future__ import annotations

import importlib
import json
from pathlib import Path
import re
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from click.testing import CliRunner

import chatvault_mcp
from chatvault_mcp import __version__
from chatvault_mcp.cli import main
from chatvault_mcp.config import load_config
from chatvault_mcp.env import click_envvars, env_names, get_env, get_env_raw, get_env_with_source
from chatvault_mcp.platform.paths import get_app_dirs
from chatvault_mcp.privacy import PrivacyPolicy
from chatvault_mcp.send_policy import SendSafetyPolicy

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_wechat_mcp_import_shim_aliases_chatvault_mcp() -> None:
    import wechat_mcp
    import wechat_mcp.cli
    import wechat_mcp.mcp.server
    from wechat_mcp.config import load_config as shim_load_config

    assert chatvault_mcp.__version__ == "0.9.2"
    assert wechat_mcp.__version__ == chatvault_mcp.__version__
    assert wechat_mcp.cli is importlib.import_module("chatvault_mcp.cli")
    assert wechat_mcp.mcp.server is importlib.import_module("chatvault_mcp.mcp.server")
    assert shim_load_config is load_config


def test_pyproject_and_server_json_metadata_parity() -> None:
    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["name"] == "popcornnn-chatvault-mcp"
    assert project["version"] == __version__ == "0.9.2"
    assert project["urls"]["Repository"] == "https://github.com/Popcornnnnnnnn/chatvault-mcp"

    scripts = project["scripts"]
    assert scripts["chatvault-mcp"] == "chatvault_mcp.cli:main"
    assert scripts["popcornnn-chatvault-mcp"] == "chatvault_mcp.cli:main"
    assert scripts["wechat-mcp"] == "chatvault_mcp.cli:main"
    assert scripts["popcornnn-wechat-mcp"] == "chatvault_mcp.cli:main"

    server_json = json.loads((PROJECT_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_json["name"] == "io.github.Popcornnnnnnnn/chatvault-mcp"
    assert server_json["title"] == "ChatVault MCP"
    assert server_json["version"] == __version__
    assert server_json["websiteUrl"] == "https://github.com/Popcornnnnnnnn/chatvault-mcp"
    assert server_json["repository"]["url"] == "https://github.com/Popcornnnnnnnn/chatvault-mcp"
    assert server_json["packages"][0]["identifier"] == "popcornnn-chatvault-mcp"
    assert server_json["packages"][0]["version"] == __version__


def test_env_helper_precedence_and_legacy_fallback() -> None:
    assert env_names("CHATVAULT_DB_DIR") == ("CHATVAULT_DB_DIR", "WECHAT_DB_DIR")
    assert click_envvars("CHATVAULT_MCP_CORE_ONLY") == [
        "CHATVAULT_MCP_CORE_ONLY",
        "WECHAT_MCP_CORE_ONLY",
    ]
    assert click_envvars("CHATVAULT_MCP_TOOLSETS") == [
        "CHATVAULT_MCP_TOOLSETS",
        "WECHAT_MCP_TOOLSETS",
    ]
    assert click_envvars("CHATVAULT_MCP_READ_ONLY") == [
        "CHATVAULT_MCP_READ_ONLY",
        "WECHAT_MCP_READ_ONLY",
    ]

    # Legacy fallback when only WECHAT_* is set
    assert get_env("CHATVAULT_DB_DIR", env={"WECHAT_DB_DIR": "/legacy/db"}) == "/legacy/db"
    assert get_env_with_source("CHATVAULT_DB_DIR", env={"WECHAT_DB_DIR": "/legacy/db"}) == (
        "/legacy/db",
        "WECHAT_DB_DIR",
    )

    # New CHATVAULT_* takes precedence over WECHAT_*
    both = {"CHATVAULT_DB_DIR": "/new/db", "WECHAT_DB_DIR": "/legacy/db"}
    assert get_env("CHATVAULT_DB_DIR", env=both) == "/new/db"
    assert get_env_with_source("CHATVAULT_DB_DIR", env=both) == ("/new/db", "CHATVAULT_DB_DIR")

    # Explicit empty CHATVAULT_* preserved by get_env_raw
    empty_override = {"CHATVAULT_SEND_QUIET_HOURS": "", "WECHAT_SEND_QUIET_HOURS": "22:00-08:00"}
    assert get_env_raw("CHATVAULT_SEND_QUIET_HOURS", env=empty_override) == ""


def test_config_and_policies_accept_chatvault_and_legacy_wechat_env(tmp_path: Path, monkeypatch) -> None:
    new_db = tmp_path / "new_db"
    old_db = tmp_path / "old_db"
    new_db.mkdir()
    old_db.mkdir()

    # Legacy WECHAT_* fallback
    monkeypatch.delenv("CHATVAULT_DB_DIR", raising=False)
    monkeypatch.setenv("WECHAT_DB_DIR", str(old_db))
    monkeypatch.delenv("CHATVAULT_API_PORT", raising=False)
    monkeypatch.setenv("WECHAT_API_PORT", "8401")
    cfg_old = load_config()
    assert cfg_old.db_dir == old_db.resolve()
    assert cfg_old.api_port == 8401

    # CHATVAULT_* overrides WECHAT_*
    monkeypatch.setenv("CHATVAULT_DB_DIR", str(new_db))
    monkeypatch.setenv("CHATVAULT_API_PORT", "8402")
    cfg_new = load_config()
    assert cfg_new.db_dir == new_db.resolve()
    assert cfg_new.api_port == 8402

    # PrivacyPolicy accepts both prefixes with CHATVAULT_* precedence
    p_old = PrivacyPolicy.from_env_and_config(env={"WECHAT_EXCLUDED_CONTACTS": "wxid_old"})
    assert p_old.excluded_contacts == ("wxid_old",)
    p_new = PrivacyPolicy.from_env_and_config(
        env={"CHATVAULT_EXCLUDED_CONTACTS": "wxid_new", "WECHAT_EXCLUDED_CONTACTS": "wxid_old"}
    )
    assert p_new.excluded_contacts == ("wxid_new",)

    # SendSafetyPolicy accepts both prefixes with CHATVAULT_* precedence
    monkeypatch.delenv("CHATVAULT_SEND_MAX_PER_MINUTE", raising=False)
    monkeypatch.setenv("WECHAT_SEND_MAX_PER_MINUTE", "7")
    assert SendSafetyPolicy.from_env_and_config().max_per_minute == 7
    monkeypatch.setenv("CHATVAULT_SEND_MAX_PER_MINUTE", "9")
    assert SendSafetyPolicy.from_env_and_config().max_per_minute == 9


def test_cli_version_reports_chatvault_mcp() -> None:
    runner = CliRunner()
    res = runner.invoke(main, ["--version"])
    assert res.exit_code == 0
    assert f"chatvault-mcp, version {__version__}" in res.output


def test_app_dirs_use_legacy_directories_only_when_new_missing(tmp_path: Path) -> None:
    legacy_cfg = tmp_path / ".config" / "wechat-mcp"
    legacy_cfg.mkdir(parents=True)
    dirs = get_app_dirs(home=tmp_path, platform="darwin")
    assert dirs.config_dir == legacy_cfg

    new_cfg = tmp_path / ".config" / "chatvault-mcp"
    new_cfg.mkdir(parents=True)
    dirs_new = get_app_dirs(home=tmp_path, platform="darwin")
    assert dirs_new.config_dir == new_cfg


def test_public_surfaces_keep_neutral_brand_wording() -> None:
    strict_pattern = re.compile(r"(wechat|weixin|local-first|微信)", re.IGNORECASE)
    strict_files = [
        PROJECT_ROOT / "README.md",
        PROJECT_ROOT / "README_EN.md",
        PROJECT_ROOT / "server.json",
        PROJECT_ROOT / "mcpb" / "manifest.json",
        PROJECT_ROOT / ".claude-plugin" / "marketplace.json",
        PROJECT_ROOT / "plugins" / "chatvault-mcp" / "plugin.json",
        PROJECT_ROOT / "plugins" / "chatvault-mcp" / ".claude-plugin" / "plugin.json",
        *sorted((PROJECT_ROOT / "docs" / "assets").glob("*.svg")),
    ]
    for path in strict_files:
        text = path.read_text(encoding="utf-8")
        hits = strict_pattern.findall(text)
        assert not hits, f"Unexpected brand wording in {path.relative_to(PROJECT_ROOT)}: {hits}"

    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert not strict_pattern.search(project["description"])
    for keyword in project.get("keywords", []):
        assert not strict_pattern.search(keyword), f"Unexpected keyword in pyproject.toml: {keyword}"

    skill_prose_pattern = re.compile(r"(weixin|local-first|微信)", re.IGNORECASE)
    for skill_path in sorted((PROJECT_ROOT / "skills").rglob("*.md")):
        text = skill_path.read_text(encoding="utf-8")
        hits = skill_prose_pattern.findall(text)
        assert not hits, f"Unexpected brand wording in {skill_path.relative_to(PROJECT_ROOT)}: {hits}"

    plugin_readme = (PROJECT_ROOT / "plugins" / "chatvault-mcp" / "README.md").read_text(encoding="utf-8")
    assert not skill_prose_pattern.search(plugin_readme)


def test_legacy_pypi_shim_tracks_version_without_exact_pin() -> None:
    legacy = tomllib.loads(
        (PROJECT_ROOT / "legacy" / "popcornnn-wechat-mcp" / "pyproject.toml").read_text(encoding="utf-8")
    )
    project = legacy["project"]
    assert project["name"] == "popcornnn-wechat-mcp"
    assert project["version"] == __version__
    assert project["dependencies"] == [f"popcornnn-chatvault-mcp>={__version__}"]
