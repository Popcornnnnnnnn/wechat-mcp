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

"""Tests for optional Keychain/file passphrase storage, salt-rotation auto-heal, and `daemon` CLI."""
from __future__ import annotations

import json
import sys
import os
from pathlib import Path
import plistlib
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from click.testing import CliRunner
import pytest

from tests.conftest import create_empty_sqlite_db_with_reserve
from wechat_mcp.cli import main
from wechat_mcp.config import Config
from wechat_mcp import daemon as daemon_mod
from wechat_mcp.crypto import lldb_keys, passphrase_keys
from wechat_mcp.crypto.decrypt import PAGE_SZ, derive_mac_key, encrypt_page
from wechat_mcp.crypto.sync import SyncManager, SyncStatus


def _write_encrypted_shard(db_path: Path, passphrase: bytes, salt: bytes, sql_script: str) -> bytes:
    plain_path = db_path.with_suffix(".plain.tmp")
    create_empty_sqlite_db_with_reserve(plain_path)
    conn = sqlite3.connect(plain_path)
    try:
        conn.executescript(sql_script)
        conn.commit()
    finally:
        conn.close()

    enc_key = passphrase_keys.derive_db_key_from_passphrase(passphrase, salt)
    mac_key = derive_mac_key(enc_key, salt)
    plain_bytes = plain_path.read_bytes()
    plain_path.unlink()

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with db_path.open("wb") as fout:
        for pgno in range(1, (len(plain_bytes) // PAGE_SZ) + 1):
            page = plain_bytes[(pgno - 1) * PAGE_SZ : pgno * PAGE_SZ]
            fout.write(encrypt_page(enc_key, mac_key, page, pgno, salt=salt if pgno == 1 else None))
    return enc_key


def test_keychain_passphrase_uses_stdin_pipe_never_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS Keychain writes pass the passphrase strictly via stdin (-i), never in process argv."""
    monkeypatch.setattr("wechat_mcp.crypto.passphrase_keys.sys.platform", "darwin")
    monkeypatch.setattr("wechat_mcp.crypto.passphrase_keys.invoking_user_owner", lambda: None)
    pp = bytes(range(1, 33))
    seen_calls: list[dict[str, object]] = []

    def fake_run(cmd, **kwargs):
        seen_calls.append({"cmd": list(cmd), "input": kwargs.get("input")})
        if "-w" in cmd:
            return SimpleNamespace(returncode=0, stdout=f"{pp.hex()}\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("wechat_mcp.crypto.passphrase_keys.subprocess.run", side_effect=fake_run):
        assert passphrase_keys.save_passphrase_keychain(pp, wxid="wxid_test_kc") is True
        assert passphrase_keys.has_passphrase_keychain(wxid="wxid_test_kc") is True
        loaded = passphrase_keys.load_passphrase_keychain(wxid="wxid_test_kc")
        assert loaded == pp
        assert passphrase_keys.delete_passphrase_keychain(wxid="wxid_test_kc") is True

    save_call, has_call, load_call, del_call = seen_calls
    assert save_call["cmd"] == ["/usr/bin/security", "-i"]
    assert pp.hex() not in " ".join(save_call["cmd"])
    assert pp.hex() in str(save_call["input"])
    assert "add-generic-password -U" in str(save_call["input"])
    assert "-w" not in has_call["cmd"]
    assert "-w" in load_call["cmd"]
    assert "delete-generic-password" in del_call["cmd"]


def test_private_file_passphrase_save_load_clear_and_symlink_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Private 0600 file fallback stores, reads, clears, and refuses symlink paths safely."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("WECHAT_MCP_DISABLE_KEYCHAIN", "1")
    keys_file = tmp_path / "home" / ".config" / "wechat-mcp" / "keys.json"
    pp = bytes(range(32, 64))

    store = passphrase_keys.save_saved_passphrase(pp, wxid="wxid_test_file", keys_file=keys_file)
    assert store == "file"
    pp_file = keys_file.parent / "passphrase.key"
    if sys.platform != "win32":
        assert (pp_file.stat().st_mode & 0o777) == 0o600
    assert passphrase_keys.has_saved_passphrase(wxid="wxid_test_file", keys_file=keys_file) is True
    assert passphrase_keys.load_saved_passphrase(wxid="wxid_test_file", keys_file=keys_file) == pp

    cleared = passphrase_keys.clear_saved_passphrase(wxid="wxid_test_file", keys_file=keys_file)
    assert cleared == {"keychain_cleared": False, "file_cleared": True}
    assert not pp_file.exists()

    target = tmp_path / "target.txt"
    target.write_text(pp.hex(), encoding="utf-8")
    pp_file.symlink_to(target)
    assert passphrase_keys.load_saved_passphrase(wxid="wxid_test_file", keys_file=keys_file) is None
    with pytest.raises(ValueError, match="symlink"):
        passphrase_keys.clear_saved_passphrase(wxid="wxid_test_file", keys_file=keys_file)


def test_sync_manager_auto_heals_rotated_salt_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When WeChat rotates a DB salt, SyncManager derives the new key from saved passphrase and decrypts."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("WECHAT_MCP_DISABLE_KEYCHAIN", "1")

    db_dir = tmp_path / "db_storage"
    dec_dir = tmp_path / "decrypted"
    cfg_dir = tmp_path / "home" / ".config" / "wechat-mcp"
    keys_file = cfg_dir / "keys.json"
    cfg_dir.mkdir(parents=True)

    passphrase = bytes(range(5, 37))
    key_v1 = _write_encrypted_shard(
        db_dir / "message" / "message_0.db",
        passphrase,
        b"A" * 16,
        "CREATE TABLE MSG(localId INTEGER PRIMARY KEY, messageContent TEXT);"
        "INSERT INTO MSG VALUES (1, 'before rotation');",
    )
    keys_file.write_text(
        json.dumps({"message/message_0.db": {"enc_key": key_v1.hex(), "source": "lldb"}}),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)
    passphrase_keys.save_saved_passphrase(
        passphrase, wxid="wxid_test_heal", keys_file=keys_file, store="file"
    )

    cfg = Config(
        db_dir=db_dir,
        wechat_base_dir=tmp_path,
        keys_file=keys_file,
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_test_heal",
    )
    mgr = SyncManager(cfg)
    first = mgr.sync_all()
    assert first.synced == 1
    assert first.failed == 0

    # Simulate WCDB VACUUM rotating the page-1 salt while keys.json still holds key_v1
    key_v2 = _write_encrypted_shard(
        db_dir / "message" / "message_0.db",
        passphrase,
        b"B" * 16,
        "CREATE TABLE MSG(localId INTEGER PRIMARY KEY, messageContent TEXT);"
        "INSERT INTO MSG VALUES (2, 'after vacuum salt rotation');",
    )
    assert key_v2 != key_v1
    msg_src = db_dir / "message" / "message_0.db"
    st_now = msg_src.stat()
    os.utime(msg_src, ns=(st_now.st_atime_ns, st_now.st_mtime_ns + 1_000_000))

    healed = mgr.sync_all()
    assert healed.failed == 0
    assert healed.synced == 1
    assert healed.results[0].status == SyncStatus.SYNCED

    updated_keys = json.loads(keys_file.read_text(encoding="utf-8"))
    assert updated_keys["message/message_0.db"]["enc_key"] == key_v2.hex()
    assert updated_keys["message/message_0.db"]["source"] == "lldb"
    if sys.platform != "win32":
        assert (keys_file.stat().st_mode & 0o777) == 0o600

    conn = sqlite3.connect(dec_dir / "message" / "message_0.db")
    try:
        rows = conn.execute("SELECT messageContent FROM MSG ORDER BY localId").fetchall()
    finally:
        conn.close()
    assert rows == [("after vacuum salt rotation",)]


def test_cli_keys_save_and_clear_passphrase_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI --save-passphrase and --clear-passphrase work across file, import, shadow, and LLDB."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("WECHAT_MCP_DISABLE_KEYCHAIN", "1")

    db_dir = tmp_path / "acct" / "db_storage"
    passphrase = bytes(range(20, 52))
    _write_encrypted_shard(
        db_dir / "contact" / "contact.db",
        passphrase,
        b"C" * 16,
        "CREATE TABLE Contact(username TEXT);",
    )
    pp_in = tmp_path / "pp_input.key"
    pp_in.write_text(f"{passphrase.hex()}\n", encoding="utf-8")
    pp_in.chmod(0o600)
    keys_out = home / ".config" / "wechat-mcp" / "keys.json"

    runner = CliRunner()
    res_save = runner.invoke(
        main,
        [
            "keys",
            "--passphrase-file",
            str(pp_in),
            "--db-dir",
            str(db_dir),
            "--output",
            str(keys_out),
            "--save-passphrase",
            "--passphrase-store",
            "file",
            "--json",
        ],
    )
    assert res_save.exit_code == 0, res_save.output
    data_save = json.loads(res_save.output)
    assert data_save["passphrase_saved"] is True
    assert data_save["passphrase_store"] == "file"
    assert passphrase.hex() not in res_save.output
    assert passphrase_keys.load_saved_passphrase(keys_file=keys_out) == passphrase

    res_clear = runner.invoke(
        main,
        ["keys", "--clear-passphrase", "--output", str(keys_out), "--json"],
    )
    assert res_clear.exit_code == 0, res_clear.output
    assert json.loads(res_clear.output)["file_cleared"] is True
    assert passphrase_keys.load_saved_passphrase(keys_file=keys_out) is None

    # Conflict guard
    res_conflict = runner.invoke(main, ["keys", "--clear-passphrase", "--save-passphrase"])
    assert res_conflict.exit_code != 0

    # LLDB staged passphrase propagation via run_lldb_extraction(on_passphrase=...)
    captured_cb: list[bytes] = []

    def fake_capture(_pid, _db_dir, _targets, staged_keys, _timeout, *, staged_passphrase=None):
        assert staged_passphrase is not None
        staged_keys.write_text(
            json.dumps(
                {
                    "contact/contact.db": {
                        "enc_key": passphrase_keys.derive_db_key_from_passphrase(passphrase, b"C" * 16).hex()
                    }
                }
            ),
            encoding="utf-8",
        )
        staged_passphrase.write_text(passphrase.hex(), encoding="utf-8")
        staged_passphrase.chmod(0o600)

    with patch("wechat_mcp.crypto.lldb_keys._capture_lldb_keys", side_effect=fake_capture):
        extracted = lldb_keys.run_lldb_extraction(
            db_dir,
            keys_out,
            pid=1234,
            on_passphrase=captured_cb.append,
        )
    assert list(extracted.keys()) == ["contact/contact.db"]
    assert captured_cb == [passphrase]


def test_daemon_install_status_uninstall_and_security_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`wechat-mcp daemon` generates valid 0600 plists, inspects status safely, and blocks bad paths."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    plist_dir = home / "Library" / "LaunchAgents"
    status_file = home / ".local" / "share" / "wechat-mcp" / "scheduled-sync.status"
    runner = CliRunner()

    # 1. --print-only produces valid XML without touching filesystem
    res_print = runner.invoke(
        main,
        [
            "daemon",
            "install",
            "--print-only",
            "--core-only",
            "--debounce-ms",
            "250",
            "--status-file",
            str(status_file),
        ],
    )
    assert res_print.exit_code == 0, res_print.output
    parsed_xml = plistlib.loads(res_print.output.encode("utf-8"))
    assert parsed_xml["KeepAlive"] is True
    assert parsed_xml["RunAtLoad"] is True
    assert parsed_xml["ProcessType"] == "Background"
    assert "--watch" in parsed_xml["ProgramArguments"]
    assert "--core-only" in parsed_xml["ProgramArguments"]
    assert "250" in parsed_xml["ProgramArguments"]
    assert not plist_dir.exists()

    # 2. --no-load writes atomic 0600 plist
    res_install = runner.invoke(
        main,
        [
            "daemon",
            "install",
            "--no-load",
            "--plist-dir",
            str(plist_dir),
            "--status-file",
            str(status_file),
            "--json",
        ],
    )
    assert res_install.exit_code == 0, res_install.output
    inst = json.loads(res_install.output)
    assert inst["written"] is True
    assert inst["loaded"] is False
    plist_path = Path(inst["plist_path"])
    assert plist_path.is_file()
    if sys.platform != "win32":
        assert (plist_path.stat().st_mode & 0o777) == 0o600

    # 3. status parses launchctl output + aggregate status snapshot
    status_file.parent.mkdir(parents=True, exist_ok=True)
    status_file.write_text(
        "2026-12-08T08:00:00Z ok (CLI exit 0)\n"
        "  Total:      7\n"
        "  Synced:     1\n"
        "  Up-to-date: 6\n"
        "  Skipped:    0\n"
        "  Failed:     0\n",
        encoding="utf-8",
    )
    fake_launchctl = SimpleNamespace(
        returncode=0,
        stdout='{\n\t"Label" = "io.github.popcornnnnnnnn.wechat-mcp.sync";\n\t"PID" = 4242;\n\t"LastExitStatus" = 0;\n};\n',
        stderr="",
    )
    monkeypatch.setattr("wechat_mcp.daemon.sys.platform", "darwin")
    with patch("wechat_mcp.daemon._run_launchctl", return_value=fake_launchctl):
        res_status = runner.invoke(
            main,
            [
                "daemon",
                "status",
                "--plist-dir",
                str(plist_dir),
                "--status-file",
                str(status_file),
                "--json",
            ],
        )
    assert res_status.exit_code == 0, res_status.output
    st = json.loads(res_status.output)
    assert st["loaded"] is True
    assert st["pid"] == 4242
    assert st["plist_exists"] is True
    assert st["last_sync"]["state"] == "ok"
    assert st["last_sync"]["total"] == 7
    assert st["last_sync"]["failed"] == 0

    # 4. uninstall --no-unload removes plist
    res_un = runner.invoke(
        main,
        ["daemon", "uninstall", "--no-unload", "--plist-dir", str(plist_dir), "--json"],
    )
    assert res_un.exit_code == 0, res_un.output
    assert json.loads(res_un.output)["removed"] is True
    assert not plist_path.exists()

    # 5. Security guards: invalid labels and symlinks rejected cleanly
    assert runner.invoke(main, ["daemon", "status", "--label", "../evil"]).exit_code != 0
    decoy = tmp_path / "decoy.plist"
    decoy.write_text("keep", encoding="utf-8")
    plist_path.symlink_to(decoy)
    assert (
        runner.invoke(main, ["daemon", "uninstall", "--no-unload", "--plist-dir", str(plist_dir)]).exit_code
        != 0
    )
    assert decoy.read_text(encoding="utf-8") == "keep"


def test_review_regressions_guards_and_sudo_launchctl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify P1/P2 review fixes: keychain guard, non-fatal passphrase save, file validation, symlink order, sudo launchctl."""
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("WECHAT_MCP_DISABLE_KEYCHAIN", "1")
    keys_out = home / ".config" / "wechat-mcp" / "keys.json"
    pp = bytes(range(10, 42))

    # P1-3: store='keychain' must fail closed when _keychain_allowed is False (never hit real keychain)
    with pytest.raises(RuntimeError, match="Keychain"):
        passphrase_keys.save_saved_passphrase(pp, wxid="wxid_test_guard", keys_file=keys_out, store="keychain")

    # P1-1 / P1-5: Keychain failure during --save-passphrase must NOT discard extracted keys
    db_dir = tmp_path / "acct" / "db_storage"
    _write_encrypted_shard(
        db_dir / "session" / "session.db",
        pp,
        b"Z" * 16,
        "CREATE TABLE SessionTable(id INT);",
    )
    pp_file = tmp_path / "good_pp.key"
    pp_file.write_text(f"{pp.hex()}\n", encoding="utf-8")
    pp_file.chmod(0o600)
    runner = CliRunner()
    res_warn = runner.invoke(
        main,
        [
            "keys",
            "--passphrase-file",
            str(pp_file),
            "--db-dir",
            str(db_dir),
            "--output",
            str(keys_out),
            "--save-passphrase",
            "--passphrase-store",
            "keychain",
            "--json",
        ],
    )
    assert res_warn.exit_code == 0, res_warn.output
    data_warn = json.loads(res_warn.output)
    assert data_warn["verified_dbs"] == ["session/session.db"]
    assert data_warn["passphrase_saved"] is False
    assert "passphrase_warning" in data_warn
    assert keys_out.is_file()

    # P2-1: has_saved_passphrase must validate content read-only without mutating permissions
    bad_pp = keys_out.parent / "passphrase.key"
    bad_pp.write_text("not-a-valid-passphrase", encoding="utf-8")
    bad_pp.chmod(0o644)
    assert passphrase_keys.has_saved_passphrase(wxid="wxid_test_guard", keys_file=keys_out) is False
    if sys.platform != "win32":
        assert (bad_pp.stat().st_mode & 0o777) == 0o644
    bad_pp.unlink()

    # P2-2: clear_saved_passphrase validates symlink BEFORE attempting Keychain deletion
    decoy = tmp_path / "secret.txt"
    decoy.write_text("preserve", encoding="utf-8")
    bad_pp.symlink_to(decoy)
    kc_called: list[str] = []
    monkeypatch.setattr("wechat_mcp.crypto.passphrase_keys._keychain_allowed", lambda _kf=None: True)
    monkeypatch.setattr(
        "wechat_mcp.crypto.passphrase_keys.delete_passphrase_keychain",
        lambda *, wxid=None: kc_called.append(str(wxid)) or True,
    )
    with pytest.raises(ValueError, match="symlink"):
        passphrase_keys.clear_saved_passphrase(wxid="wxid_test_guard", keys_file=keys_out)
    assert kc_called == []

    # P1-4: daemon._run_launchctl targets invoking user's domain via launchctl asuser + sudo under root
    seen_cmds: list[list[str]] = []
    monkeypatch.setattr("wechat_mcp.daemon.invoking_user_owner", lambda: (501, 20))
    monkeypatch.setattr(
        "wechat_mcp.daemon.subprocess.run",
        lambda cmd, **_kw: seen_cmds.append(list(cmd)) or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    daemon_mod._run_launchctl(["list", daemon_mod.DEFAULT_DAEMON_LABEL])
    assert seen_cmds[0][:10] == [
        "/bin/launchctl",
        "asuser",
        "501",
        "/usr/bin/sudo",
        "-n",
        "-u",
        "#501",
        "-g",
        "#20",
        "-H",
    ]
