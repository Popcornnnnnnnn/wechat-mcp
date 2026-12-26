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

"""Comprehensive unit tests for the unified Click CLI router and all subcommands."""
from __future__ import annotations

import contextlib
import json
import sys
import logging
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

from click.testing import CliRunner
import pytest

from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from chatvault_mcp import __version__
from chatvault_mcp.cli import main
from chatvault_mcp.config import AccountInfo, Config, WeChatConfigError


@pytest.fixture
def cli_runner() -> CliRunner:
    return CliRunner()


def test_cli_help_lists_all_subcommands(cli_runner: CliRunner):
    """wechat-mcp --help displays description and all 8 expected subcommands."""
    result = cli_runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "Unified macOS WeChat MCP server" in result.output

    expected_commands = [
        "api",
        "decrypt",
        "doctor",
        "dossier",
        "favorites",
        "find",
        "index",
        "info",
        "keys",
        "mcp",
        "recall",
        "serve",
        "sync",
        "timeline",
    ]
    for cmd in expected_commands:
        assert cmd in result.output, f"Missing subcommand in help: {cmd}"


def test_cli_version_flag(cli_runner: CliRunner):
    """wechat-mcp --version outputs the package version."""
    result = cli_runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_cli_invalid_command_exit_code(cli_runner: CliRunner):
    """Non-existent subcommand exits with code 2 and helpful error."""
    result = cli_runner.invoke(main, ["non_existent_command"])
    assert result.exit_code != 0
    assert "No such command" in result.output


def test_cli_unknown_option_exit_code(cli_runner: CliRunner):
    """Unknown global option exits with non-zero exit code."""
    result = cli_runner.invoke(main, ["--unknown-flag"])
    assert result.exit_code != 0
    assert "No such option" in result.output


def test_cli_verbose_flag(cli_runner: CliRunner):
    """Passing -v or --verbose sets loggers to DEBUG level."""
    with patch("logging.getLogger") as mock_get_logger:
        mock_root = MagicMock()
        mock_get_logger.return_value = mock_root
        result = cli_runner.invoke(main, ["-v", "info"])
        assert mock_root.setLevel.called


def test_cli_info_command_with_accounts(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp info renders resolved configuration and accounts."""
    db_storage = tmp_path / "wxid_dummy" / "db_storage"
    db_storage.mkdir(parents=True)
    cfg = Config(
        db_dir=db_storage,
        wechat_base_dir=tmp_path / "wxid_dummy",
        keys_file=tmp_path / "keys.json",
        decrypted_dir=tmp_path / "decrypted",
        decoded_image_dir=tmp_path / "images",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_dummy",
        api_host="127.0.0.1",
        api_port=8300,
    )
    acc = AccountInfo(
        wxid="wxid_dummy",
        account_dir=tmp_path / "wxid_dummy",
        db_storage_dir=db_storage,
        last_active_time=123456.0,
        is_active=True,
    )

    with patch("chatvault_mcp.cli.load_config", return_value=cfg):
        with patch("chatvault_mcp.cli.discover_accounts", return_value=[acc]):
            result = cli_runner.invoke(main, ["info"])
            assert result.exit_code == 0
            assert "chatvault-mcp Configuration & Discovery" in result.output
            assert "wxid_dummy" in result.output
            assert "[1]* wxid_dummy" in result.output


def test_cli_info_command_no_accounts(cli_runner: CliRunner):
    """wechat-mcp info cleanly informs when no accounts are found."""
    with patch("chatvault_mcp.cli.load_config", side_effect=Exception("No accounts found")):
        with patch("chatvault_mcp.cli.discover_accounts", return_value=[]):
            result = cli_runner.invoke(main, ["info"])
            assert result.exit_code == 0
            assert "No WeChat accounts discovered." in result.output


def test_cli_decrypt_command_success(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp decrypt successfully decrypts an encrypted SQLite database."""
    key = b"0123456789abcdef0123456789abcdef"
    enc_db = tmp_path / "enc.db"
    out_db = tmp_path / "out.db"
    generate_synthetic_encrypted_db(key, sql_script="CREATE TABLE t(x INT); INSERT INTO t VALUES(42);", output_path=enc_db)

    result = cli_runner.invoke(main, ["decrypt", str(enc_db), str(out_db), "--key", key.hex()])
    assert result.exit_code == 0
    assert "Decryption successful!" in result.output
    assert out_db.is_file()


def test_cli_decrypt_command_invalid_key_fails(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp decrypt with incorrect key fails with exit code 1."""
    key = b"0123456789abcdef0123456789abcdef"
    wrong_key = b"badbadbadbadbadbadbadbadbadbadba"
    enc_db = tmp_path / "enc.db"
    out_db = tmp_path / "out.db"
    generate_synthetic_encrypted_db(key, sql_script="CREATE TABLE t(x INT);", output_path=enc_db)

    result = cli_runner.invoke(main, ["decrypt", str(enc_db), str(out_db), "--key", wrong_key.hex()])
    assert result.exit_code == 1
    assert "Decryption failed" in result.output


def test_cli_decrypt_command_missing_key_flag(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp decrypt without --key flag fails with error."""
    enc_db = tmp_path / "enc.db"
    enc_db.touch()
    out_db = tmp_path / "out.db"

    result = cli_runner.invoke(main, ["decrypt", str(enc_db), str(out_db)])
    assert result.exit_code != 0
    assert "Missing option" in result.output


def test_cli_sync_command_success(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp sync executes SyncManager and outputs summary table."""
    mock_summary = MagicMock()
    mock_summary.total = 10
    mock_summary.synced = 8
    mock_summary.up_to_date = 2
    mock_summary.skipped = 0
    mock_summary.failed = 0
    mock_summary.results = []

    with patch("chatvault_mcp.cli.load_config") as mock_load:
        mock_cfg = MagicMock()
        mock_cfg.wxid = "wxid_sync_user"
        mock_load.return_value = mock_cfg

        with patch("chatvault_mcp.cli.SyncManager") as mock_sync_mgr:
            instance = mock_sync_mgr.return_value
            instance.sync_all.return_value = mock_summary

            result = cli_runner.invoke(main, ["sync", "--force"])
            assert result.exit_code == 0
            assert "Starting database sync for wxid_sync_user" in result.output
            assert "Synced:     8" in result.output


def test_cli_sync_command_config_failure(cli_runner: CliRunner):
    """wechat-mcp sync exits with status 1 on configuration failure."""
    with patch("chatvault_mcp.cli.load_config", side_effect=RuntimeError("Cannot locate storage")):
        result = cli_runner.invoke(main, ["sync"])
        assert result.exit_code == 1
        assert "Error loading configuration" in result.output


def test_cli_mcp_stdio_dispatch(cli_runner: CliRunner):
    """wechat-mcp mcp --transport stdio invokes server.run(transport='stdio')."""
    with patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp:
        mock_server = MagicMock()
        mock_create_mcp.return_value = mock_server

        result = cli_runner.invoke(main, ["mcp", "--transport", "stdio"])
        assert result.exit_code == 0
        mock_server.run.assert_called_once_with(transport="stdio")


def test_cli_mcp_demo_envvar_and_blank_config_file(
    cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CHATVAULT_MCP_DEMO enables isolated demo mode, and blank CHATVAULT_CONFIG_FILE does not crash."""
    demo_dir = tmp_path / "env_demo"
    monkeypatch.setenv("CHATVAULT_MCP_DEMO", "true")
    monkeypatch.setenv("CHATVAULT_CONFIG_FILE", "")
    with patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp:
        mock_server = MagicMock()
        mock_create_mcp.return_value = mock_server

        result = cli_runner.invoke(main, ["mcp", "--transport", "stdio", "--demo-dir", str(demo_dir)])
        assert result.exit_code == 0, result.output
        assert mock_create_mcp.call_args.kwargs.get("demo_mode") is True
        mock_server.run.assert_called_once_with(transport="stdio")

    # CHATVAULT_MCP_DEMO=false + blank CHATVAULT_CONFIG_FILE falls back to default config cleanly
    monkeypatch.setenv("CHATVAULT_MCP_DEMO", "false")
    with patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp:
        mock_server = MagicMock()
        mock_create_mcp.return_value = mock_server

        result = cli_runner.invoke(main, ["mcp", "--transport", "stdio"])
        assert result.exit_code == 0, result.output
        assert mock_create_mcp.call_args.kwargs.get("demo_mode") is not True
        mock_server.run.assert_called_once_with(transport="stdio")


@pytest.mark.parametrize("command", ["mcp", "serve", "setup"])
def test_read_only_help_names_local_history_writes(cli_runner, command):
    result = cli_runner.invoke(main, [command, "--help"])
    assert result.exit_code == 0
    help_text = " ".join(result.output.split())
    for phrase in ("decrypted snapshot", "sync state", "recall archive", "read-only demo"):
        assert phrase in help_text


def test_cli_mcp_and_serve_toolsets_read_only_forwarding_and_validation(
    cli_runner: CliRunner,
) -> None:
    """mcp and serve validate --toolsets fail-fast and forward --toolsets/--read-only + env vars."""
    # Invalid toolset fails fast before starting server
    bad_mcp = cli_runner.invoke(main, ["mcp", "--toolsets", "not_a_real_toolset"])
    assert bad_mcp.exit_code == 2
    assert "Unknown toolset(s): not_a_real_toolset" in bad_mcp.output

    bad_serve = cli_runner.invoke(main, ["serve", "--mode", "mcp", "--toolsets", "bogus"])
    assert bad_serve.exit_code == 2
    assert "Unknown toolset(s): bogus" in bad_serve.output

    # Explicit flags forwarded on mcp
    with patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp:
        mock_create_mcp.return_value = MagicMock()
        res = cli_runner.invoke(main, ["mcp", "--toolsets", "read,search", "--read-only"])
        assert res.exit_code == 0, res.output
        assert mock_create_mcp.call_args.kwargs["toolsets"] == "read,search"
        assert mock_create_mcp.call_args.kwargs["read_only"] is True

    # Env precedence on mcp: CHATVAULT_MCP_* overrides WECHAT_MCP_*
    with patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp:
        mock_create_mcp.return_value = MagicMock()
        res_env = cli_runner.invoke(
            main,
            ["mcp"],
            env={
                "WECHAT_MCP_TOOLSETS": "minimal",
                "CHATVAULT_MCP_TOOLSETS": "triage",
                "WECHAT_MCP_READ_ONLY": "0",
                "CHATVAULT_MCP_READ_ONLY": "1",
            },
        )
        assert res_env.exit_code == 0, res_env.output
        assert mock_create_mcp.call_args.kwargs["toolsets"] == "triage"
        assert mock_create_mcp.call_args.kwargs["read_only"] is True

    # Forwarding through serve --mode mcp and --mode all
    with (
        patch("chatvault_mcp.api.create_api_app", return_value=MagicMock()),
        patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp,
        patch("threading.Thread"),
        patch("uvicorn.run"),
    ):
        mock_create_mcp.return_value = MagicMock()
        res_serve_mcp = cli_runner.invoke(
            main, ["serve", "--mode", "mcp", "--toolsets", "triage", "--read-only"]
        )
        assert res_serve_mcp.exit_code == 0, res_serve_mcp.output
        assert mock_create_mcp.call_args.kwargs["toolsets"] == "triage"
        assert mock_create_mcp.call_args.kwargs["read_only"] is True

        res_serve_all = cli_runner.invoke(
            main, ["serve", "--mode", "all", "--toolsets", "read,search", "--read-only"]
        )
        assert res_serve_all.exit_code == 0, res_serve_all.output
        assert mock_create_mcp.call_args.kwargs["toolsets"] == "read,search"
        assert mock_create_mcp.call_args.kwargs["read_only"] is True



def test_mcp_stdio_uses_configured_snapshot_when_source_is_unavailable(
    cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WECHAT_DECRYPTED_DIR", raising=False)
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"decrypted_dir": str(snapshot)}))

    with (
        patch("chatvault_mcp.cli.load_config", side_effect=WeChatConfigError("no source")),
        patch("chatvault_mcp.mcp.create_mcp_server") as server,
    ):
        result = cli_runner.invoke(main, ["mcp", "--config", str(config)])

    assert result.exit_code == 0
    assert server.call_args.kwargs["reader"].db_dir == snapshot.resolve()
    server.return_value.run.assert_called_once_with(transport="stdio")


def test_cli_mcp_sse_dispatch(cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """chatvault-mcp mcp --transport sse binds custom loopback host/port with LocalSSE auth and deprecation notice."""
    from chatvault_mcp.mcp.http import LocalSSE

    runtime_dir = tmp_path / "runtime"
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.delenv("CHATVAULT_MCP_HTTP_TOKEN_FILE", raising=False)
    monkeypatch.delenv("WECHAT_MCP_HTTP_TOKEN_FILE", raising=False)

    with (
        patch("chatvault_mcp.cli._load_cli_config_strict", return_value=(None, None)),
        patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp,
        patch("uvicorn.run") as run,
    ):
        mock_server = MagicMock()
        mock_create_mcp.return_value = mock_server

        result = cli_runner.invoke(main, ["mcp", "--transport", "sse", "--host", "127.0.0.1", "--port", "8355"])
        assert result.exit_code == 0, result.output
        assert (mock_server.settings.host, mock_server.settings.port) == ("127.0.0.1", 8355)
        assert mock_server.settings.transport_security.enable_dns_rebinding_protection is True
        assert mock_server.settings.transport_security.allowed_hosts == ["127.0.0.1:8355", "localhost:8355"]
        assert mock_server.settings.transport_security.allowed_origins == [
            "http://127.0.0.1:8355",
            "http://localhost:8355",
        ]
        mock_server.sse_app.assert_called_once_with()
        app = run.call_args.args[0]
        assert isinstance(app, LocalSSE)
        assert app.app is mock_server.sse_app.return_value
        assert app.authority == "127.0.0.1:8355"
        assert app.token_file == runtime_dir / "mcp-http-token"
        assert app.token_file.is_file()
        assert run.call_args.kwargs["port"] == 8355 and not run.call_args.kwargs["access_log"]
        assert "deprecated" in result.output.lower()
        assert "streamable-http" in result.output


def test_cli_mcp_streamable_http_single_account_dispatch(
    cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """chatvault-mcp mcp --transport streamable-http works in single-account mode with auto-managed token."""
    from chatvault_mcp.mcp.http import LocalHTTP

    runtime_dir = tmp_path / "runtime"
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.delenv("CHATVAULT_MCP_HTTP_TOKEN_FILE", raising=False)
    monkeypatch.delenv("WECHAT_MCP_HTTP_TOKEN_FILE", raising=False)

    with (
        patch("chatvault_mcp.cli._load_cli_config_strict", return_value=(None, None)),
        patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp,
        patch("uvicorn.run") as run,
    ):
        mock_server = MagicMock()
        mock_create_mcp.return_value = mock_server

        result = cli_runner.invoke(main, ["mcp", "--transport", "streamable-http", "--port", "8356"])
        assert result.exit_code == 0, result.output
        app = run.call_args.args[0]
        assert isinstance(app, LocalHTTP)
        assert app.authority == "127.0.0.1:8356"
        assert app.token_file == runtime_dir / "mcp-http-token"
        assert app.token_file.is_file()
        if sys.platform != "win32":
            assert app.token_file.stat().st_mode & 0o777 == 0o600
        assert mock_server.settings.transport_security.enable_dns_rebinding_protection is True
        assert run.call_args.kwargs["port"] == 8356 and not run.call_args.kwargs["access_log"]


def test_cli_api_dispatch(cli_runner: CliRunner):
    """wechat-mcp api starts uvicorn server with specified host and port."""
    with patch("uvicorn.run") as mock_uvicorn_run:
        with patch("chatvault_mcp.api.create_api_app") as mock_create_app:
            mock_create_app.return_value = MagicMock()
            result = cli_runner.invoke(main, ["api", "--host", "127.0.0.1", "--port", "8300"])
            assert result.exit_code == 0
            assert mock_uvicorn_run.called
            args, kwargs = mock_uvicorn_run.call_args
            assert kwargs["host"] == "127.0.0.1"
            assert kwargs["port"] == 8300


def test_cli_recall_once_mode(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp recall --once executes single scan and prints stats."""
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir()

    with patch("chatvault_mcp.watcher.recall.RecallArchive.scan", return_value=[]):
        with patch("chatvault_mcp.watcher.recall.RecallArchive.get_recall_stats", return_value={"total": 0, "tip": 0, "diff": 0}):
            result = cli_runner.invoke(main, ["recall", "--once", "--archive-dir", str(archive_dir), "--db-dir", str(tmp_path)])
            assert result.exit_code == 0
            assert "RecallArchive initialized" in result.output
            assert "Scan complete. Detected 0 recalled messages." in result.output


@pytest.mark.parametrize("existing_directory", [False, True])
def test_cli_recall_without_config(cli_runner, tmp_path, monkeypatch, existing_directory):
    monkeypatch.chdir(tmp_path)
    decrypted_dir = tmp_path / "decrypted"
    if existing_directory:
        decrypted_dir.mkdir()

    with patch("chatvault_mcp.cli.load_config", side_effect=ValueError("No local configuration")):
        result = cli_runner.invoke(main, ["recall", "--once"])

    if existing_directory:
        assert result.exit_code == 0
        assert (decrypted_dir / "recall-archive.sqlite").is_file()
    else:
        assert not decrypted_dir.exists()
        assert result.exit_code == 1
        assert "--db-dir" in result.output


def test_cli_recall_init_failure(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp recall exits with code 1 if archive fails to initialize."""
    with patch("chatvault_mcp.watcher.recall.RecallArchive", side_effect=Exception("Database locked")):
        result = cli_runner.invoke(main, ["recall", "--once", "--db-dir", str(tmp_path)])
        assert result.exit_code == 1
        assert "Failed to initialize RecallArchive" in result.output


def test_cli_keys_wechat_not_running(cli_runner: CliRunner):
    """wechat-mcp keys exits with code 1 when WeChat process is not found."""
    with (
        patch("chatvault_mcp.crypto.lldb_keys.find_wechat_pid", return_value=None),
        patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=None),
    ):
        result = cli_runner.invoke(main, ["keys"])
        assert result.exit_code == 1
        assert "WeChat process is not running" in result.output


@pytest.mark.skipif(
    sys.platform.startswith("linux"),
    reason="LLDB key extraction is macOS-only; Linux rejects --method lldb with a clear error",
)
def test_cli_keys_lldb_success(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp keys extracts keys via LLDB and prints database names without key material."""
    fake_keys = {
        "message/message_0.db": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "contact/contact.db": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    }
    keys_out = tmp_path / "out_keys.json"

    with patch("chatvault_mcp.crypto.lldb_keys.find_wechat_pid", return_value=1234):
        with patch("chatvault_mcp.crypto.lldb_keys.run_lldb_extraction", return_value=fake_keys):
            result = cli_runner.invoke(main, ["keys", "--method", "lldb", "--output", str(keys_out), "--db-dir", str(tmp_path)])
            assert result.exit_code == 0
            assert "Successfully extracted 2 keys" in result.output
            assert "message/message_0.db" in result.output
            assert "01234567" not in result.output
            assert "89abcdef" not in result.output


def test_cli_keys_vm_fallback(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp keys routes auto extraction to the Linux scanner or VM scan fallback."""
    fake_keys = {
        "message/message_1.db": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    }
    keys_out = tmp_path / "vm_keys.json"

    if sys.platform.startswith("linux"):
        patches = [
            patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=5678),
            patch("chatvault_mcp.crypto.linux_scan.extract_linux_keys", return_value=fake_keys),
            patch(
                "chatvault_mcp.crypto.lldb_keys.run_lldb_extraction",
                side_effect=AssertionError("lldb must not run on Linux"),
            ),
            patch(
                "chatvault_mcp.crypto.vm_scan.scan_process_keys",
                side_effect=AssertionError("vm_scan must not run on Linux"),
            ),
        ]
    else:
        patches = [
            patch("chatvault_mcp.crypto.lldb_keys.find_wechat_pid", return_value=5678),
            patch("chatvault_mcp.crypto.lldb_keys.run_lldb_extraction", side_effect=Exception("LLDB attach disallowed")),
            patch("chatvault_mcp.crypto.vm_scan.scan_process_keys", return_value=fake_keys),
        ]

    with contextlib.ExitStack() as stack:
        for key_patch in patches:
            stack.enter_context(key_patch)
        result = cli_runner.invoke(
            main, ["keys", "--method", "auto", "--output", str(keys_out), "--db-dir", str(tmp_path)]
        )
    assert result.exit_code == 0
    assert "Successfully extracted 1 keys" in result.output
    if sys.platform != "win32":
        assert keys_out.stat().st_mode & 0o777 == 0o600
    assert "abcdef01" not in result.output
    content = json.loads(keys_out.read_text(encoding="utf-8"))
    assert "message/message_1.db" in content


def test_cli_keys_no_keys_found(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp keys warns when scan finishes with zero matches."""
    if sys.platform.startswith("linux"):
        patches = [
            patch("chatvault_mcp.crypto.linux_scan.discover_wechat_pid", return_value=9999),
            patch("chatvault_mcp.crypto.linux_scan.extract_linux_keys", return_value={}),
            patch(
                "chatvault_mcp.crypto.lldb_keys.run_lldb_extraction",
                side_effect=AssertionError("lldb must not run on Linux"),
            ),
            patch(
                "chatvault_mcp.crypto.vm_scan.scan_process_keys",
                side_effect=AssertionError("vm_scan must not run on Linux"),
            ),
        ]
    else:
        patches = [
            patch("chatvault_mcp.crypto.lldb_keys.find_wechat_pid", return_value=9999),
            patch("chatvault_mcp.crypto.lldb_keys.run_lldb_extraction", return_value={}),
            patch("chatvault_mcp.crypto.vm_scan.scan_process_keys", return_value={}),
        ]

    with contextlib.ExitStack() as stack:
        for key_patch in patches:
            stack.enter_context(key_patch)
        result = cli_runner.invoke(main, ["keys", "--db-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "no matching database keys were found" in result.output


def test_cli_serve_modes(cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """chatvault-mcp serve delegates properly to mcp, api, and composite modes."""
    from chatvault_mcp.mcp.http import LocalHTTP, LocalSSE

    runtime_dir = tmp_path / "runtime"
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(runtime_dir))
    monkeypatch.delenv("CHATVAULT_MCP_HTTP_TOKEN_FILE", raising=False)
    monkeypatch.delenv("WECHAT_MCP_HTTP_TOKEN_FILE", raising=False)

    # Test mode=mcp
    with patch("chatvault_mcp.cli.mcp") as mock_mcp:
        result = cli_runner.invoke(main, ["serve", "--mode", "mcp"])
        assert result.exit_code == 0

    # Test mode=api
    with patch("chatvault_mcp.cli.api") as mock_api:
        result = cli_runner.invoke(main, ["serve", "--mode", "api"])
        assert result.exit_code == 0

    # Test mode=all composite runner (default secured SSE)
    with (
        patch("chatvault_mcp.cli.load_config", side_effect=WeChatConfigError("no local account")),
        patch("chatvault_mcp.api.create_api_app", return_value=MagicMock()),
        patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp,
        patch("threading.Thread") as mock_thread_cls,
        patch("uvicorn.run") as run,
    ):
        mock_srv = MagicMock()
        mock_create_mcp.return_value = mock_srv
        mock_thread = MagicMock()
        mock_thread_cls.return_value = mock_thread

        result = cli_runner.invoke(main, ["serve", "--mode", "all", "--port", "8300", "--mcp-port", "8301"])
        assert result.exit_code == 0, result.output
        assert "Starting unified chatvault-mcp services" in result.output
        assert "REST API:    http://127.0.0.1:8300" in result.output
        assert "FastMCP SSE: http://127.0.0.1:8301/sse" in result.output
        assert "deprecated" in result.output.lower()
        assert mock_thread.start.called
        assert mock_srv.sse_app.called and run.call_args.kwargs["port"] == 8301
        app = run.call_args.args[0]
        assert isinstance(app, LocalSSE)
        assert app.token_file == runtime_dir / "mcp-http-token"

    # Test mode=all composite runner with Streamable HTTP (/mcp)
    with (
        patch("chatvault_mcp.cli.load_config", side_effect=WeChatConfigError("no local account")),
        patch("chatvault_mcp.api.create_api_app", return_value=MagicMock()),
        patch("chatvault_mcp.mcp.create_mcp_server") as mock_create_mcp,
        patch("threading.Thread") as mock_thread_cls,
        patch("uvicorn.run") as run,
    ):
        mock_srv = MagicMock()
        mock_create_mcp.return_value = mock_srv
        mock_thread = MagicMock()
        mock_thread_cls.return_value = mock_thread

        result = cli_runner.invoke(
            main,
            ["serve", "--mode", "all", "--mcp-transport", "streamable-http", "--port", "8300", "--mcp-port", "8302"],
        )
        assert result.exit_code == 0, result.output
        assert "FastMCP HTTP: http://127.0.0.1:8302/mcp" in result.output
        assert mock_thread.start.called
        app = run.call_args.args[0]
        assert isinstance(app, LocalHTTP)
        assert app.authority == "127.0.0.1:8302"
        assert app.token_file == runtime_dir / "mcp-http-token"
        assert run.call_args.kwargs["port"] == 8302


@pytest.mark.parametrize("command", ["api", "serve"])
def test_rest_rejects_non_loopback_bind(cli_runner: CliRunner, command: str) -> None:
    with patch("uvicorn.run") as run:
        result = cli_runner.invoke(main, [command, "--host", "0.0.0.0"])
    assert result.exit_code == 1
    assert "only binds to loopback" in result.output
    run.assert_not_called()


def test_cli_dossier_favorites_index_and_find(cli_runner: CliRunner, tmp_path: Path):
    """CLI dossier, favorites, index, and find run cleanly offline against decrypted dir."""
    import sqlite3

    db_dir = tmp_path / "decrypted"
    fav_dir = db_dir / "favorite"
    contact_dir = db_dir / "contact"
    fav_dir.mkdir(parents=True)
    contact_dir.mkdir(parents=True)

    with contextlib.closing(sqlite3.connect(contact_dir / "contact.db")) as cdb, cdb:
        cdb.execute("CREATE TABLE contact(id INT PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Lead', 'Alice');")
        cdb.commit()

    with contextlib.closing(sqlite3.connect(fav_dir / "favorite.db")) as fdb, fdb:
        fdb.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(1, 500, 5, 1710000000, '<favitem><title>Deployment Checklist</title><link>https://example.com/chk</link><fromusr>wxid_alice</fromusr></favitem>', 's1', 'wxid_alice', '', 0);"
        )
        fdb.commit()

    r_dos = cli_runner.invoke(main, ["dossier", "Alice", "--days", "0", "--db-dir", str(db_dir), "--json"])
    assert r_dos.exit_code == 0
    assert json.loads(r_dos.output)["contact"]["username"] == "wxid_alice"

    r_fav = cli_runner.invoke(main, ["favorites", "-q", "Checklist", "--db-dir", str(db_dir), "--json"])
    assert r_fav.exit_code == 0
    assert json.loads(r_fav.output)["total"] == 1

    r_idx = cli_runner.invoke(main, ["index", "--db-dir", str(db_dir), "--json"])
    assert r_idx.exit_code == 0
    assert json.loads(r_idx.output)["favorites"]["indexed"] == 1

    r_find = cli_runner.invoke(main, ["find", "Checklist", "--db-dir", str(db_dir), "--json"])
    assert r_find.exit_code == 0
    found = json.loads(r_find.output)
    assert len(found["index"]) == 1
    assert len(found["favorites"]) == 1


def test_cli_keys_image_keys_only_preserves_db_keys_and_redacts_output(cli_runner: CliRunner, tmp_path: Path):
    """wechat-mcp keys --image-keys-only merges verified V2 keys without echoing secrets."""
    import hashlib
    import struct
    from Crypto.Cipher import AES
    from chatvault_mcp.db import media_crypto

    docs_root = tmp_path / "Documents"
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    kv_dir.mkdir(parents=True)
    uin = "987654321"
    base_wxid = "wxid_cliuser"
    acct_dir = docs_root / "xwechat_files" / base_wxid
    db_dir = acct_dir / "db_storage"
    (acct_dir / "msg" / "attach").mkdir(parents=True)
    db_dir.mkdir(parents=True)
    (kv_dir / f"key_{uin}_0.statistic").write_bytes(b"\x00")

    expected_hex16 = hashlib.md5(f"{uin}{base_wxid}".encode("utf-8")).hexdigest()[:16]
    plain_head = b"\xff\xd8\xff\xe0\x00\x10JFIF" + (b"\x11" * 1014)
    padded = plain_head + (b"\x10" * 16)
    enc_head = AES.new(expected_hex16.encode("latin-1"), AES.MODE_ECB).encrypt(padded)
    dat_bytes = media_crypto.V2_MAGIC + struct.pack("<II", 1024, 0) + b"\x01" + enc_head + b"\xff\xd9"
    (acct_dir / "msg" / "attach" / "img.dat").write_bytes(dat_bytes)

    keys_out = tmp_path / "keys.json"
    keys_out.write_text(json.dumps({"message/message_0.db": {"enc_key": "aa" * 32}}), encoding="utf-8")

    result = cli_runner.invoke(
        main,
        ["keys", "--image-keys-only", "--db-dir", str(db_dir), "--output", str(keys_out)],
    )
    assert result.exit_code == 0
    assert "Derived and verified V2 image keys" in result.output
    assert expected_hex16 not in result.output

    stored = json.loads(keys_out.read_text(encoding="utf-8"))
    assert stored["message/message_0.db"]["enc_key"] == "aa" * 32
    assert stored["_image_aes_key"] == expected_hex16
    assert stored["_image_xor_key"] == (int(uin) & 0xFF)
    if sys.platform != "win32":
        assert keys_out.stat().st_mode & 0o777 == 0o600

    # Refusing to overwrite a corrupt keys.json
    corrupt_keys = tmp_path / "corrupt_keys.json"
    corrupt_keys.write_text("{broken json", encoding="utf-8")
    res_corrupt = cli_runner.invoke(
        main,
        ["keys", "--image-keys-only", "--db-dir", str(db_dir), "--output", str(corrupt_keys)],
    )
    assert res_corrupt.exit_code != 0
    assert corrupt_keys.read_text(encoding="utf-8") == "{broken json"

    # Exiting non-zero when no V2 samples exist
    empty_db = tmp_path / "empty_acct" / "db_storage"
    empty_db.mkdir(parents=True)
    res_missing = cli_runner.invoke(
        main,
        ["keys", "--image-keys-only", "--db-dir", str(empty_db), "--output", str(tmp_path / "unused.json")],
    )
    assert res_missing.exit_code == 1
    assert not (tmp_path / "unused.json").exists()


def test_cli_index_chats_and_find_kind_chat(cli_runner: CliRunner, tmp_path: Path):
    """CLI index --chats incrementally indexes chat tables and find --kind chat filters results."""
    import sqlite3
    from chatvault_mcp.db.shards import md5_table

    db_dir = tmp_path / "decrypted"
    msg_dir = db_dir / "message"
    contact_dir = db_dir / "contact"
    sess_dir = db_dir / "session"
    for d in (msg_dir, contact_dir, sess_dir):
        d.mkdir(parents=True)

    with contextlib.closing(sqlite3.connect(contact_dir / "contact.db")) as cdb, cdb:
        cdb.execute("CREATE TABLE contact(id INT PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Lead', 'Alice');")
        cdb.commit()

    with contextlib.closing(sqlite3.connect(sess_dir / "session.db")) as sdb, sdb:
        sdb.execute("CREATE TABLE SessionTable(username TEXT PRIMARY KEY);")
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_alice');")
        sdb.commit()

    t_alice = md5_table("wxid_alice")
    with contextlib.closing(sqlite3.connect(msg_dir / "message_0.db")) as mdb, mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 0);")
        mdb.execute(
            f"""
            CREATE TABLE "{t_alice}"(
                local_id INT, server_id INT, local_type INT, sort_seq INT,
                real_sender_id INT, create_time INT, status INT, source TEXT,
                message_content TEXT, compress_content TEXT,
                WCDB_CT_message_content INT, WCDB_CT_source INT
            );
            """
        )
        mdb.executemany(
            f'INSERT INTO "{t_alice}" VALUES(?, ?, 1, ?, 1, ?, 3, "", ?, NULL, 0, 0);',
            [
                (
                    i,
                    100 + i,
                    i,
                    1710000000 + i,
                    "Beta budget signoff" if i == 65 else f"Alpha project planning message {i:02d}",
                )
                for i in range(1, 66)
            ],
        )
        mdb.commit()

    # Explicit --limit 10 caps chat indexing at 10 rows
    r_lim = cli_runner.invoke(main, ["index", "--chats", "--no-favorites", "--limit", "10", "--db-dir", str(db_dir), "--json"])
    assert r_lim.exit_code == 0, r_lim.output
    data_lim = json.loads(r_lim.output)
    assert "favorites" not in data_lim
    assert data_lim["chats"]["status"] == "ok"
    assert data_lim["chats"]["indexed"] == 10
    assert data_lim["stats"]["by_kind"]["chat"] == 10

    # Omitting --limit passes limit=None (indexes all remaining 55 > default 50)
    r_idx1 = cli_runner.invoke(main, ["index", "--chats", "--no-favorites", "--db-dir", str(db_dir), "--json"])
    assert r_idx1.exit_code == 0, r_idx1.output
    data1 = json.loads(r_idx1.output)
    assert data1["chats"]["status"] == "ok"
    assert data1["chats"]["indexed"] == 55
    assert data1["stats"]["by_kind"]["chat"] == 65

    # Third run is incremental (0 new messages)
    r_idx2 = cli_runner.invoke(main, ["index", "--chats", "--no-favorites", "--db-dir", str(db_dir), "--json"])
    assert r_idx2.exit_code == 0
    assert json.loads(r_idx2.output)["chats"]["indexed"] == 0

    # Filter index results by --kind chat
    r_find = cli_runner.invoke(
        main,
        ["find", "budget", "--kind", "chat", "--index-only", "--db-dir", str(db_dir), "--json"],
    )
    assert r_find.exit_code == 0
    found = json.loads(r_find.output)
    assert found["chats"] == []
    assert len(found["index"]) == 1
    assert found["index"][0]["source_kind"] == "chat"
    assert "Beta budget signoff" in found["index"][0]["text"]


def test_cli_index_files_and_find_kind_file(cli_runner: CliRunner, tmp_path: Path):
    """CLI index --files extracts local file attachments and find --kind file searches them."""
    import sqlite3
    import zipfile
    from chatvault_mcp.db.shards import md5_table

    db_dir = tmp_path / "decrypted"
    msg_dir = db_dir / "message"
    contact_dir = db_dir / "contact"
    sess_dir = db_dir / "session"
    for d in (msg_dir, contact_dir, sess_dir):
        d.mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(contact_dir / "contact.db")) as cdb, cdb:
        cdb.execute("CREATE TABLE contact(id INT PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_bob', '', 'Bob', 'Bob');")
        cdb.commit()
    with contextlib.closing(sqlite3.connect(sess_dir / "session.db")) as sdb, sdb:
        sdb.execute("CREATE TABLE SessionTable(username TEXT PRIMARY KEY, unread_count INT, summary TEXT, is_hidden INT, sort_timestamp INT, last_timestamp INT);")
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_bob', 0, '', 0, 1796700000, 1796700000);")
        sdb.commit()
    file_dir = tmp_path / "msg" / "file" / "2026-12"
    file_dir.mkdir(parents=True)
    import hashlib

    xlsx_path = file_dir / "VendorMatrix.xlsx"
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Quarterly Cloud Invoice</t></si></sst>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>',
        )

    t_bob = md5_table("wxid_bob")
    xml_msg = (
        "<msg><appmsg><title>VendorMatrix.xlsx</title><type>6</type>"
        f"<appattach><totallen>{xlsx_path.stat().st_size}</totallen><fileext>xlsx</fileext>"
        f"<md5>{hashlib.md5(xlsx_path.read_bytes()).hexdigest()}</md5></appattach></appmsg></msg>"
    )
    with contextlib.closing(sqlite3.connect(msg_dir / "message_0.db")) as mdb, mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_bob', 0);")
        mdb.execute(
            f"""
            CREATE TABLE "{t_bob}"(
                local_id INT, server_id INT, local_type INT, sort_seq INT,
                real_sender_id INT, create_time INT, status INT, source TEXT,
                message_content TEXT, compress_content TEXT,
                WCDB_CT_message_content INT, WCDB_CT_source INT
            );
            """
        )
        mdb.execute(
            f'INSERT INTO "{t_bob}" VALUES(1, 700, 49, 1, 1, 1796700000, 3, "", ?, NULL, 0, 0);',
            (xml_msg,),
        )
        mdb.commit()

    r_idx = cli_runner.invoke(
        main,
        ["index", "--files", "--no-favorites", "--db-dir", str(db_dir), "--json"],
    )
    assert r_idx.exit_code == 0, r_idx.output
    data = json.loads(r_idx.output)
    assert data["files"]["indexed"] == 1
    assert data["stats"]["by_kind"]["file"] == 1

    r_find = cli_runner.invoke(
        main,
        ["find", "Invoice", "--kind", "file", "--index-only", "--db-dir", str(db_dir), "--json"],
    )
    assert r_find.exit_code == 0, r_find.output
    found = json.loads(r_find.output)
    assert len(found["index"]) == 1
    assert found["index"][0]["source_kind"] == "file"
    assert found["index"][0]["title"] == "VendorMatrix.xlsx"
