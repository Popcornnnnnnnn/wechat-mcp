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

"""Unit tests for `wechat-mcp setup` config generation, safe merge, and checklist."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from click.testing import CliRunner
import pytest

from wechat_mcp.cli import main
from wechat_mcp.setup_wizard import (
    SUPPORTED_CLIENTS,
    build_client_snippet,
    build_onboarding_steps,
    write_client_config,
)


def test_build_client_snippet_for_all_supported_clients():
    """Snippets generate valid JSON, TOML, or CLI commands across all 5 clients."""
    for client in SUPPORTED_CLIENTS:
        live = build_client_snippet(client, command="/opt/homebrew/bin/wechat-mcp")
        demo = build_client_snippet(client, command="/opt/homebrew/bin/wechat-mcp", demo=True, core_only=True)

        assert live["server_name"] == "wechat"
        assert demo["server_name"] == "wechat-demo"
        assert "--demo" in demo["entry"]["args"]
        assert "--core-only" in demo["entry"]["args"]

        if live["format"] == "json":
            parsed = json.loads(live["snippet"])
            assert "wechat" in parsed["mcpServers"]
        elif live["format"] == "toml":
            assert "[mcp_servers.wechat]" in live["snippet"]
            assert "[mcp_servers.wechat-demo]" in demo["snippet"]
        else:
            assert "claude mcp add wechat --" in live["snippet"]


def test_write_client_config_preserves_existing_servers_and_creates_backup(tmp_path: Path):
    """--write safely merges mcpServers with .bak backup and refuses corrupt JSON."""
    cfg_file = tmp_path / "claude_desktop_config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "globalShortcut": "Option+Space",
                "mcpServers": {
                    "other-tool": {"command": "other", "args": []},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    res = write_client_config(
        "claude-desktop",
        config_path=cfg_file,
        command="/opt/homebrew/bin/wechat-mcp",
        demo=True,
    )
    assert Path(res["backup_path"]).is_file()
    merged = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert merged["globalShortcut"] == "Option+Space"
    assert "other-tool" in merged["mcpServers"]
    assert merged["mcpServers"]["wechat-demo"]["args"] == ["mcp", "--transport", "stdio", "--demo"]
    if sys.platform != "win32":
        assert (cfg_file.stat().st_mode & 0o777) == 0o600

    # Refuses corrupt JSON without overwriting
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError):
        write_client_config("cursor", config_path=corrupt, command="/opt/homebrew/bin/wechat-mcp")
    assert corrupt.read_text(encoding="utf-8") == "{broken"

    # Rejects non-JSON clients for --write
    with pytest.raises(ValueError):
        write_client_config("codex")


def test_setup_cli_print_write_and_overview(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """CLI `setup --print`, `--write`, and `--json` overview behave cleanly without mutating user home."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("WECHAT_MCP_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(
        "wechat_mcp.doctor.run_doctor",
        lambda config_file=None, db_dir=None: {
            "schema": "wechat.core.doctor.v1",
            "version": "0.2.1",
            "overall": "warn",
            "counts": {"ok": 4, "warn": 3, "fail": 0, "info": 1},
            "checks": [
                {"id": "full_disk_access", "status": "warn"},
                {"id": "keys_file", "status": "warn"},
                {"id": "sip_and_lldb", "status": "info"},
                {"id": "decrypted_snapshots", "status": "warn"},
            ],
        },
    )

    runner = CliRunner()
    res_print = runner.invoke(main, ["setup", "--client", "cursor", "--demo", "--print"])
    assert res_print.exit_code == 0
    parsed = json.loads(res_print.output)
    assert "wechat-demo" in parsed["mcpServers"]

    target = tmp_path / "custom_cursor.json"
    res_write = runner.invoke(
        main,
        ["setup", "--client", "cursor", "--demo", "--write", "--config-path", str(target), "--json"],
    )
    assert res_write.exit_code == 0
    assert json.loads(target.read_text(encoding="utf-8"))["mcpServers"]["wechat-demo"]

    res_overview = runner.invoke(main, ["setup", "--json"])
    assert res_overview.exit_code == 0
    overview = json.loads(res_overview.output)
    assert overview["schema"] == "wechat.core.setup.v1"
    assert any("--demo" in s for s in overview["steps"])

    steps = build_onboarding_steps(
        {
            "checks": [
                {"id": "full_disk_access", "status": "ok"},
                {"id": "keys_file", "status": "ok"},
                {"id": "decrypted_snapshots", "status": "ok"},
            ]
        }
    )
    assert len(steps) == 1
    assert "ready" in steps[0].lower()

    # Partial failure numbers steps sequentially starting at 1
    partial_steps = build_onboarding_steps(
        {
            "checks": [
                {"id": "full_disk_access", "status": "ok"},
                {"id": "keys_file", "status": "ok"},
                {"id": "decrypted_snapshots", "status": "warn"},
            ]
        }
    )
    assert partial_steps[0].startswith("1. ")

    # Antigravity resolves to ~/.gemini/config/mcp_config.json
    from wechat_mcp.setup_wizard import default_client_config_path

    assert default_client_config_path("antigravity", home=tmp_path) == tmp_path / ".gemini/config/mcp_config.json"

    # Refusing invalid mcpServers type does not create a stray .bak file
    bad_servers = tmp_path / "bad_servers.json"
    bad_servers.write_text(json.dumps({"mcpServers": ["not-a-dict"]}), encoding="utf-8")
    with pytest.raises(ValueError):
        write_client_config("cursor", config_path=bad_servers, command="/opt/homebrew/bin/wechat-mcp")
    assert not (tmp_path / "bad_servers.json.bak").exists()


def test_version_classification_recommendation_and_zero_sip_steps() -> None:
    from wechat_mcp.setup_wizard import (
        classify_wechat_series,
        parse_wechat_version,
        recommend_onboarding_path,
    )

    assert parse_wechat_version("4.2.1.12") == (4, 2, 1)
    assert parse_wechat_version("4.1.12") == (4, 1, 12)
    assert parse_wechat_version("") is None
    assert classify_wechat_series("4.2.1.12") == "4.2+"
    assert classify_wechat_series("4.1.12") == "4.1"
    assert classify_wechat_series("4.0.6") == "4.0"
    assert classify_wechat_series(None) == "unknown"

    # SIP enabled + WeChat 4.2+ + BYOK detected -> byok_import + ilink_bot
    rec_byok = recommend_onboarding_path(
        {
            "checks": [
                {"id": "wechat_app", "status": "ok", "details": {"version": "4.2.1.12"}},
                {"id": "full_disk_access", "status": "ok"},
                {"id": "sip_and_lldb", "status": "warn"},
                {"id": "keys_file", "status": "fail"},
                {"id": "decrypted_snapshots", "status": "fail"},
                {"id": "external_byok_sources", "status": "ok", "details": {"available_count": 1}},
            ]
        }
    )
    assert rec_byok["key_strategy"] == "byok_import"
    assert rec_byok["outbound_strategy"] == "ilink_bot"
    assert "NSWindowSharingNone" in rec_byok["outbound_reason"]

    # SIP enabled + FDA ok + no BYOK -> shadow_bootstrap
    rec_shadow = recommend_onboarding_path(
        {
            "checks": [
                {"id": "wechat_app", "status": "ok", "details": {"version": "4.1.12"}},
                {"id": "full_disk_access", "status": "ok"},
                {"id": "sip_and_lldb", "status": "warn"},
                {"id": "keys_file", "status": "fail"},
                {"id": "decrypted_snapshots", "status": "fail"},
            ]
        }
    )
    assert rec_shadow["key_strategy"] == "shadow_bootstrap"
    assert rec_shadow["outbound_strategy"] == "ilink_or_wxsend_stage"

    # Zero-SIP onboarding steps mention --shadow-bootstrap and import-zip instead of requiring SIP disable
    steps_sip = build_onboarding_steps(
        {
            "checks": [
                {"id": "full_disk_access", "status": "ok"},
                {"id": "sip_and_lldb", "status": "warn"},
                {"id": "keys_file", "status": "fail"},
                {"id": "decrypted_snapshots", "status": "fail"},
            ]
        }
    )
    assert any("--shadow-bootstrap" in s and "import-zip" in s for s in steps_sip)


def test_verify_setup_query_demo_archive_and_cold_start_zero_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from wechat_mcp.demo import create_demo_workspace
    from wechat_mcp.importers.forward_zip import import_forward_zip
    from wechat_mcp.setup_wizard import verify_setup_query

    blank_home = tmp_path / "blank_home"
    blank_home.mkdir()
    monkeypatch.setenv("HOME", str(blank_home))
    for k in (
        "WECHAT_CONFIG_FILE",
        "WECHAT_DB_DIR",
        "WECHAT_DECRYPTED_DIR",
        "WECHAT_RUNTIME_DIR",
        "WECHAT_IMPORTED_ARCHIVE_PATH",
    ):
        monkeypatch.delenv(k, raising=False)

    # Read-only demo verify without existing demo workspace fails cleanly & creates nothing
    res_missing = verify_setup_query(demo=True, demo_dir=str(tmp_path / "missing_demo"))
    assert res_missing["ok"] is False
    assert res_missing["source"] == "demo"
    assert list(blank_home.iterdir()) == []

    # Non-demo cold-start verify also fails cleanly and writes zero files to blank HOME
    res_nondemo = verify_setup_query()
    assert res_nondemo["ok"] is False
    assert res_nondemo["source"] == "none"
    assert list(blank_home.iterdir()) == []

    # Malformed / non-numeric doctor reports degrade gracefully without raising
    from wechat_mcp.setup_wizard import recommend_onboarding_path

    rec_empty = recommend_onboarding_path({})
    assert rec_empty["outbound_strategy"] == "ilink_bot"
    rec_bad = recommend_onboarding_path(
        {
            "checks": [
                "not-a-dict",
                {"id": "external_byok_sources", "status": "info", "details": {"available_count": "NaN"}},
            ]
        }
    )
    assert rec_bad["key_strategy"] in ("forward_zip", "shadow_bootstrap")

    # Populated demo workspace verifies read-only cleanly
    demo_dir = tmp_path / "demo_ws"
    create_demo_workspace(demo_dir)
    runner = CliRunner()
    cli_ok = runner.invoke(
        main,
        ["setup", "--demo", "--demo-dir", str(demo_dir), "--verify", "--json"],
    )
    assert cli_ok.exit_code == 0, cli_ok.output
    payload_ok = json.loads(cli_ok.output)
    assert payload_ok["schema"] == "wechat.core.setup-verify.v1"
    assert payload_ok["verify"]["ok"] is True
    assert payload_ok["verify"]["source"] == "demo"
    assert payload_ok["verify"]["sessions_found"] > 0

    # Forward-ZIP archive fallback works cleanly
    import zipfile

    zip_path = tmp_path / "chat.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "Alice/chat.txt",
            "Alice 2026-03-01 10:00:00\nhello setup verify\n",
        )
    arch_db = blank_home / ".local/share/wechat-mcp/runtime/imported/imported.sqlite"
    import_forward_zip(zip_path, archive_db_path=arch_db)
    res_arch = verify_setup_query()
    assert res_arch["ok"] is True
    assert res_arch["source"] == "imported_archive"
    assert res_arch["sessions_found"] >= 1


def test_write_outbound_config_cli_and_interactive_wizard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    from wechat_mcp.setup_wizard import write_outbound_config

    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    cfg_file = fake_home / ".config/wechat-mcp/config.json"
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.write_text(json.dumps({"send_allowed_targets": ["filehelper", "wxid_alice"]}), encoding="utf-8")

    # Non-loopback http:// rejected cleanly
    with pytest.raises(ValueError, match="https://"):
        write_outbound_config(api_url="http://example.com/send", config_path=cfg_file)

    runner = CliRunner()
    res_out = runner.invoke(
        main,
        [
            "setup",
            "--config",
            str(cfg_file),
            "--outbound",
            "--outbound-url",
            "http://127.0.0.1:36060/send",
            "--outbound-mode",
            "ilink",
            "--approval-mode",
            "non_allowlist",
            "--json",
        ],
    )
    assert res_out.exit_code == 0, res_out.output
    saved = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert saved["send_api_url"] == "http://127.0.0.1:36060/send"
    assert saved["send_outbound_mode"] == "ilink"
    assert saved["send_require_allowlist"] is True
    assert saved["send_approval_mode"] == "non_allowlist"
    assert saved["send_allowed_targets"] == ["filehelper", "wxid_alice"]
    if sys.platform != "win32":
        assert (os.stat(cfg_file).st_mode & 0o777) == 0o600
    assert (cfg_file.parent / "config.json.bak").is_file()

    # P0 CWE-59 regression: refuse existing symlink, symlink parent, dangling symlink, binary & corrupt JSON
    victim = tmp_path / "victim.json"
    victim.write_text('{"keep": true}\n', encoding="utf-8")
    link_cfg = tmp_path / "link_cfg.json"
    link_cfg.symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        write_outbound_config(api_url="http://127.0.0.1:36060/send", config_path=link_cfg)
    assert json.loads(victim.read_text(encoding="utf-8")) == {"keep": True}

    dangling = tmp_path / "dangling_link.json"
    dangling.symlink_to(tmp_path / "should_not_create" / "target.json")
    with pytest.raises(ValueError, match="symlink"):
        write_outbound_config(api_url="http://127.0.0.1:36060/send", config_path=dangling)
    assert not (tmp_path / "should_not_create").exists()

    symlink_parent = tmp_path / "dir_link"
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    symlink_parent.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        write_outbound_config(
            api_url="http://127.0.0.1:36060/send",
            config_path=symlink_parent / "config.json",
        )
    assert not (real_dir / "config.json").exists()

    bin_cfg = tmp_path / "bin_cfg.json"
    bin_cfg.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(ValueError):
        write_outbound_config(api_url="http://127.0.0.1:36060/send", config_path=bin_cfg)
    assert not (tmp_path / "bin_cfg.json.bak").exists()

    list_cfg = tmp_path / "list_cfg.json"
    list_cfg.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError):
        write_outbound_config(api_url="http://127.0.0.1:36060/send", config_path=list_cfg)
    assert not (tmp_path / "list_cfg.json.bak").exists()

    # Interactive wizard validates invalid bridge URL before saving, and works without mutating keys/snapshots
    client_cfg = tmp_path / "cursor_mcp.json"
    monkeypatch.setattr(
        "wechat_mcp.doctor.run_doctor",
        lambda config_file=None: {
            "schema": "wechat.core.doctor.v1",
            "overall": "warn",
            "checks": [
                {"id": "wechat_app", "status": "ok", "details": {"version": "4.2.1.12"}},
                {"id": "full_disk_access", "status": "ok"},
                {"id": "sip_and_lldb", "status": "warn"},
                {"id": "keys_file", "status": "fail"},
                {"id": "decrypted_snapshots", "status": "fail"},
            ],
        },
    )
    cfg_before = json.loads(cfg_file.read_text(encoding="utf-8"))
    cfg_before.pop("send_outbound_mode", None)
    cfg_file.write_text(json.dumps(cfg_before), encoding="utf-8")
    wizard_input = "\n".join(
        [
            "cursor",  # choose MCP client
            "y",  # core-only
            "y",  # write config
            "y",  # configure outbound bridge
            "stage",  # blocked/warned GUI mode on 4.2+
            "n",  # decline forced re-login risk -> re-prompt mode
            "ilink",  # outbound mode
            "http://example.com/send",  # invalid remote http -> retry loop
            "http://127.0.0.1:36060/send",  # valid bridge URL
            "non_allowlist",  # approval mode
        ]
    ) + "\n"
    res_wizard = runner.invoke(
        main,
        ["setup", "--interactive", "--config", str(cfg_file), "--config-path", str(client_cfg)],
        input=wizard_input,
    )
    assert res_wizard.exit_code == 0, res_wizard.output
    assert "NSWindowSharingNone" in res_wizard.output
    assert "Invalid URL:" in res_wizard.output
    assert "ilink_bot" in res_wizard.output
    assert json.loads(cfg_file.read_text(encoding="utf-8"))["send_outbound_mode"] == "ilink"
    assert "--core-only" in json.loads(client_cfg.read_text(encoding="utf-8"))["mcpServers"]["wechat"]["args"]

