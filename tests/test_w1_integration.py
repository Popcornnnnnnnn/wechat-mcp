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

"""W1 integration tests for Config, CLI keys/timeline, MCP timeline/privacy, and doctor."""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import plistlib
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from tests.conftest import create_empty_sqlite_db_with_reserve
from wechat_mcp.cli import main
from wechat_mcp.config import Config, WeChatConfigError, load_config, load_send_config_fallback
from wechat_mcp.crypto.decrypt import PAGE_SZ, derive_mac_key, encrypt_page
from wechat_mcp.crypto.passphrase_keys import derive_db_key_from_passphrase
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.doctor import format_doctor_report, run_doctor
from wechat_mcp.mcp.server import TOOL_REQUIRED, create_mcp_server
from wechat_mcp.watcher.recall import RecallArchive


def _make_sample_token() -> str:
    return "sk-" + "proj-" + "W1IntegrationMockToken123456"


def _write_passphrase_shard(db_path: Path, passphrase: bytes, salt: bytes, sql_script: str) -> bytes:
    plain_path = db_path.with_suffix(".plain.tmp")
    create_empty_sqlite_db_with_reserve(plain_path)
    conn = sqlite3.connect(plain_path)
    try:
        conn.executescript(sql_script)
        conn.commit()
    finally:
        conn.close()

    enc_key = derive_db_key_from_passphrase(passphrase, salt)
    mac_key = derive_mac_key(enc_key, salt)
    plain_bytes = plain_path.read_bytes()
    plain_path.unlink()

    total_pages = len(plain_bytes) // PAGE_SZ
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with db_path.open("wb") as fout:
        for pgno in range(1, total_pages + 1):
            page = plain_bytes[(pgno - 1) * PAGE_SZ : pgno * PAGE_SZ]
            fout.write(
                encrypt_page(
                    enc_key,
                    mac_key,
                    page,
                    pgno,
                    salt=salt if pgno == 1 else None,
                )
            )
    return enc_key


def _make_fake_wechat_app(app_dir: Path) -> Path:
    contents = app_dir / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    binary = macos / "WeChat"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump(
            {
                "CFBundleIdentifier": "com.tencent.xinWeChat",
                "CFBundleShortVersionString": "4.1.12",
                "CFBundleVersion": "200",
                "CFBundleExecutable": "WeChat",
            },
            fh,
        )
    return app_dir


def _build_rich_decrypted_db(root: Path) -> Path:
    msg_dir = root / "message"
    contact_dir = root / "contact"
    session_dir = root / "session"
    fav_dir = root / "favorite"
    for d in (msg_dir, contact_dir, session_dir, fav_dir):
        d.mkdir(parents=True, exist_ok=True)

    token = _make_sample_token()

    with sqlite3.connect(contact_dir / "contact.db") as db:
        db.execute(
            """
            CREATE TABLE contact(
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                alias TEXT,
                remark TEXT,
                nick_name TEXT,
                tags TEXT
            );
            """
        )
        db.execute("CREATE TABLE name2id(username TEXT PRIMARY KEY);")
        db.execute("CREATE TABLE chat_room(id INTEGER PRIMARY KEY, username TEXT, owner TEXT);")
        db.execute("CREATE TABLE chatroom_member(room_id INT, member_id INT);")
        db.execute(
            "INSERT INTO contact VALUES(1, 'wxid_alice', 'alice_a', 'Alice Lead', 'Alice', 'work');"
        )
        db.execute(
            "INSERT INTO contact VALUES(2, 'wxid_bob', 'bob_a', 'Bob Engineer', 'Bob', 'eng');"
        )
        db.execute(
            "INSERT INTO contact VALUES(3, 'wxid_remark_hide', 'rem_a', 'Secret Remark', 'Hidden Nick', 'work');"
        )
        db.execute(
            "INSERT INTO contact VALUES(4, 'wxid_test_hidden', 'med_a', 'Clinic', 'Dr Lee', 'private,medical');"
        )
        db.execute(
            "INSERT INTO contact VALUES(5, 'team_work@chatroom', '', '', 'Engineering Team', 'work');"
        )
        db.execute(
            "INSERT INTO contact VALUES(6, 'secret_ops@chatroom', '', '', 'Confidential Ops', 'ops');"
        )
        db.execute("INSERT INTO name2id(rowid, username) VALUES(1, 'wxid_alice'), (2, 'wxid_bob');")
        db.execute("INSERT INTO chat_room VALUES(10, 'secret_ops@chatroom', 'wxid_alice');")
        db.execute("INSERT INTO chatroom_member VALUES(10, 1), (10, 2);")
        db.commit()

    with sqlite3.connect(session_dir / "session.db") as db:
        db.execute(
            """
            CREATE TABLE SessionTable(
                username TEXT PRIMARY KEY,
                type INTEGER,
                unread_count INTEGER,
                summary TEXT,
                last_timestamp INTEGER,
                last_msg_sender TEXT
            );
            """
        )
        db.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'Budget', 1780000500, 'wxid_alice');")
        db.execute("INSERT INTO SessionTable VALUES('wxid_bob', 1, 0, 'Ping', 1780000450, 'wxid_bob');")
        db.execute("INSERT INTO SessionTable VALUES('wxid_remark_hide', 1, 0, 'Hush', 1780000400, 'wxid_remark_hide');")
        db.execute("INSERT INTO SessionTable VALUES('wxid_test_hidden', 1, 0, 'Clinic', 1780000350, 'wxid_test_hidden');")
        db.execute("INSERT INTO SessionTable VALUES('team_work@chatroom', 2, 0, 'Deploy', 1780000300, 'wxid_alice');")
        db.execute("INSERT INTO SessionTable VALUES('secret_ops@chatroom', 2, 0, 'Ops', 1780000250, 'wxid_alice');")
        db.commit()

    def _create_tbl(db: sqlite3.Connection, chat: str) -> str:
        tname = md5_table(chat)
        db.execute(
            f"""
            CREATE TABLE IF NOT EXISTS "{tname}"(
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                local_type INTEGER,
                sort_seq INTEGER,
                real_sender_id INTEGER,
                create_time INTEGER,
                status INTEGER,
                source TEXT,
                message_content TEXT,
                compress_content BLOB,
                WCDB_CT_message_content INTEGER DEFAULT 0,
                WCDB_CT_source INTEGER DEFAULT 0
            );
            """
        )
        return tname

    with sqlite3.connect(msg_dir / "message_0.db") as db:
        db.execute("CREATE TABLE TimeStamp(timestamp INTEGER);")
        db.execute("INSERT INTO TimeStamp VALUES(1780000500);")
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        users = ["wxid_alice", "wxid_bob", "wxid_remark_hide", "wxid_test_hidden"]
        for idx, uname in enumerate(users, start=1):
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(?, ?, 1);", (idx, uname))

        t_alice = _create_tbl(db, "wxid_alice")
        t_bob = _create_tbl(db, "wxid_bob")
        t_rem = _create_tbl(db, "wxid_remark_hide")
        t_tag = _create_tbl(db, "wxid_test_hidden")
        t_team = _create_tbl(db, "team_work@chatroom")
        t_secret = _create_tbl(db, "secret_ops@chatroom")

        db.execute(
            f'INSERT INTO "{t_alice}" VALUES(1, 101, 1, 1, 1, 1780000500, 2, "", ?, NULL, 0, 0);',
            (f"Budget call 13812345678 and alice@example.com token {token}",),
        )
        db.execute(
            f'INSERT INTO "{t_alice}" VALUES(2, 102, 1, 2, 1, 1780000200, 2, "", "Earlier budget review", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_bob}" VALUES(3, 201, 1, 3, 2, 1780000450, 2, "", "Bob private budget note", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_rem}" VALUES(4, 301, 1, 4, 3, 1780000400, 2, "", "Remark-excluded secret note", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_tag}" VALUES(5, 401, 1, 5, 4, 1780000350, 2, "", "Medical tag private note", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_team}" VALUES(6, 501, 1, 6, 1, 1780000300, 2, "", "Team deploy checklist ready", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_secret}" VALUES(7, 601, 1, 7, 1, 1780000250, 2, "", "Secret ops deploy note", NULL, 0, 0);'
        )
        db.commit()

    with sqlite3.connect(fav_dir / "favorite.db") as fdb:
        fdb.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(1, 901, 5, 1780000500, '<favitem><title>Public Budget Plan</title><fromusr>wxid_alice</fromusr></favitem>', 's1', 'wxid_alice', '', 0);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(2, 902, 5, 1780000501, '<favitem><title>Hidden Budget Note</title><fromusr>wxid_bob</fromusr></favitem>', 's2', 'wxid_bob', '', 0);"
        )
        fdb.commit()

    return root


def test_config_privacy_and_live_sqlcipher_json_env_and_to_dict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_storage = tmp_path / "wxid_cfg" / "db_storage"
    db_storage.mkdir(parents=True)
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "db_dir": str(db_storage),
                "excluded_contacts": ["wxid_bob", "  Alice  Remark "],
                "excluded_groups": "ops@chatroom, Private Group",
                "excluded_tags": ["medical", "personal"],
                "live_sqlcipher_enabled": True,
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)
    monkeypatch.delenv("WECHAT_LIVE_SQLCIPHER", raising=False)

    cfg = load_config(config_file=cfg_file)
    assert cfg.excluded_contacts == ["wxid_bob", "Alice Remark"]
    assert cfg.excluded_groups == ["ops@chatroom", "Private Group"]
    assert cfg.excluded_tags == ["medical", "personal"]
    assert cfg.live_sqlcipher_enabled is True

    d = cfg.to_dict()
    assert d["excluded_contacts"] == ["wxid_bob", "Alice Remark"]
    assert d["excluded_groups"] == ["ops@chatroom", "Private Group"]
    assert d["excluded_tags"] == ["medical", "personal"]
    assert d["live_sqlcipher_enabled"] is True
    assert json.loads(json.dumps(d))["live_sqlcipher_enabled"] is True

    # Env overrides JSON cleanly (including empty string clearing a list)
    monkeypatch.setenv("WECHAT_EXCLUDED_CONTACTS", "wxid_env1, Env Two")
    monkeypatch.setenv("WECHAT_EXCLUDED_GROUPS", "")
    monkeypatch.setenv("WECHAT_EXCLUDED_TAGS", "vip")
    monkeypatch.setenv("WECHAT_LIVE_SQLCIPHER", "0")

    cfg_env = load_config(config_file=cfg_file)
    assert cfg_env.excluded_contacts == ["wxid_env1", "Env Two"]
    assert cfg_env.excluded_groups == []
    assert cfg_env.excluded_tags == ["vip"]
    assert cfg_env.live_sqlcipher_enabled is False

    # Fallback loader preserves the same settings when WeChat accounts are absent
    fb = load_send_config_fallback(config_file=cfg_file, require_explicit=True)
    assert fb.excluded_contacts == ["wxid_env1", "Env Two"]
    assert fb.excluded_groups == []
    assert fb.excluded_tags == ["vip"]
    assert fb.live_sqlcipher_enabled is False

    # Invalid types raise WeChatConfigError
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    bad_cfg = tmp_path / "bad_privacy.json"
    bad_cfg.write_text(json.dumps({"db_dir": str(db_storage), "excluded_contacts": 123}), encoding="utf-8")
    with pytest.raises(WeChatConfigError):
        load_config(config_file=bad_cfg)


def test_cli_keys_discover_external_import_and_passphrase_hex(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SUDO_USER", raising=False)

    acct_dir = tmp_path / "xwechat_files" / "wxid_test_user"
    db_dir = acct_dir / "db_storage"
    passphrase = b"W1PassphraseBytes0123456789abcde"
    assert len(passphrase) == 32
    salt_msg = b"0123456789abcdef"
    salt_cnt = b"fedcba9876543210"
    k_msg = _write_passphrase_shard(
        db_dir / "message" / "message_0.db", passphrase, salt_msg, "CREATE TABLE t(x INT);"
    )
    k_cnt = _write_passphrase_shard(
        db_dir / "contact" / "contact.db", passphrase, salt_cnt, "CREATE TABLE c(id INT);"
    )

    # Seed an external BYOK source in home
    ext_dir = home / ".wechat-cli"
    ext_dir.mkdir(parents=True)
    ext_all = ext_dir / "all_keys.json"
    ext_all.write_text(
        json.dumps({"message/message_0.db": k_msg.hex(), "contact/contact.db": k_cnt.hex()}),
        encoding="utf-8",
    )

    runner = CliRunner()

    # 1. --discover-external (JSON + formatted)
    r_disc_json = runner.invoke(main, ["keys", "--discover-external", "--json"])
    assert r_disc_json.exit_code == 0, r_disc_json.output
    disc_data = json.loads(r_disc_json.output)
    assert k_msg.hex() not in r_disc_json.output
    by_fmt = {s["source_format"]: s for s in disc_data["sources"]}
    assert by_fmt["wechat-cli"]["valid_format"] is True
    assert by_fmt["wechat-cli"]["entry_count"] == 2
    assert by_fmt["wechat-cli"]["path"] == str(ext_all)

    r_disc_txt = runner.invoke(main, ["keys", "--discover-external"])
    assert r_disc_txt.exit_code == 0
    assert "wechat-cli" in r_disc_txt.output
    assert k_msg.hex() not in r_disc_txt.output

    # 2. --passphrase-hex
    keys_out = tmp_path / "keys_derived.json"
    keys_out.write_text(json.dumps({"_existing": "keep"}), encoding="utf-8")
    r_pp = runner.invoke(
        main,
        [
            "keys",
            "--passphrase-hex",
            passphrase.hex(),
            "--db-dir",
            str(db_dir),
            "--output",
            str(keys_out),
            "--json",
        ],
    )
    assert r_pp.exit_code == 0, r_pp.output
    assert passphrase.hex() not in r_pp.output
    assert k_msg.hex() not in r_pp.output
    pp_data = json.loads(r_pp.output)
    assert pp_data["derived_count"] == 2
    assert set(pp_data["verified_dbs"]) == {"contact/contact.db", "message/message_0.db"}
    written = json.loads(keys_out.read_text(encoding="utf-8"))
    assert written["_existing"] == "keep"
    assert written["message/message_0.db"]["enc_key"] == k_msg.hex()
    assert (keys_out.stat().st_mode & 0o777) == 0o600

    # Invalid passphrase rejected without echoing input
    r_bad_pp = runner.invoke(
        main,
        ["keys", "--passphrase-hex", "badsecretinput", "--db-dir", str(db_dir)],
    )
    assert r_bad_pp.exit_code == 1
    assert "badsecretinput" not in r_bad_pp.output

    # 3. --import / --import-path + --import-format
    wxkey_file = tmp_path / "wxkey_cfg.json"
    wxkey_file.write_text(
        json.dumps({"keys": {salt_msg.hex(): k_msg.hex(), salt_cnt.hex(): k_cnt.hex()}}),
        encoding="utf-8",
    )
    keys_imp = tmp_path / "keys_imported.json"
    r_imp = runner.invoke(
        main,
        [
            "keys",
            "--import",
            str(wxkey_file),
            "--import-format",
            "wxkey",
            "--db-dir",
            str(db_dir),
            "--output",
            str(keys_imp),
            "--json",
        ],
    )
    assert r_imp.exit_code == 0, r_imp.output
    assert k_msg.hex() not in r_imp.output
    imp_data = json.loads(r_imp.output)
    assert imp_data["source_format"] == "wxkey"
    assert imp_data["imported_count"] == 2
    assert (keys_imp.stat().st_mode & 0o777) == 0o600
    assert json.loads(keys_imp.read_text(encoding="utf-8"))["contact/contact.db"]["enc_key"] == k_cnt.hex()

    # --import-path auto with greenbubbles passphrase.txt
    gb_file = tmp_path / "passphrase.txt"
    gb_file.write_text(f"PASSPHRASE={passphrase.hex()}\n", encoding="utf-8")
    keys_gb = tmp_path / "keys_gb.json"
    r_gb = runner.invoke(
        main,
        [
            "keys",
            "--import-path",
            str(gb_file),
            "--import-format",
            "auto",
            "--db-dir",
            str(db_dir),
            "--output",
            str(keys_gb),
        ],
    )
    assert r_gb.exit_code == 0, r_gb.output
    assert passphrase.hex() not in r_gb.output
    assert json.loads(keys_gb.read_text(encoding="utf-8"))["message/message_0.db"]["enc_key"] == k_msg.hex()


def test_cli_keys_shadow_bootstrap_mocked_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SUDO_USER", raising=False)

    acct_dir = tmp_path / "xwechat_files" / "wxid_shadow_user"
    db_dir = acct_dir / "db_storage"
    passphrase = b"ShadowPassphraseBytes0123456789a"
    k_msg = _write_passphrase_shard(
        db_dir / "message" / "message_0.db", passphrase, b"saltsaltsalt0001", "CREATE TABLE t(x INT);"
    )
    source_app = _make_fake_wechat_app(tmp_path / "WeChat.app")
    keys_out = tmp_path / "shadow_keys.json"

    def fake_subprocess_run(cmd, **_kwargs):
        exe = str(cmd[0])
        if exe == "ditto":
            src = Path(cmd[-2])
            dst = Path(cmd[-1])
            _make_fake_wechat_app(dst)
            assert src == source_app
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if exe in ("xattr", "codesign", "cp"):
            if exe == "codesign" and "-v" in cmd:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if exe == "lldb":
            imp = next(a for a in cmd if a.startswith("command script import "))
            script_path = Path(json.loads(imp.removeprefix("command script import ")))
            capture_file = script_path.parent / "capture.json"
            capture_file.write_text(
                json.dumps({"passphrase_hex": passphrase.hex(), "keys": {}}),
                encoding="utf-8",
            )
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    runner = CliRunner()
    with patch("wechat_mcp.crypto.passphrase_keys.subprocess.run", side_effect=fake_subprocess_run):
        res = runner.invoke(
            main,
            [
                "keys",
                "--shadow-bootstrap",
                "--wechat-app",
                str(source_app),
                "--timeout",
                "30",
                "--db-dir",
                str(db_dir),
                "--output",
                str(keys_out),
                "--json",
            ],
        )
    assert res.exit_code == 0, res.output
    assert passphrase.hex() not in res.output
    assert k_msg.hex() not in res.output
    payload = json.loads(res.output)
    assert payload["passphrase_captured"] is True
    assert payload["verified_dbs"] == ["message/message_0.db"]
    assert (keys_out.stat().st_mode & 0o777) == 0o600
    assert json.loads(keys_out.read_text(encoding="utf-8"))["message/message_0.db"]["enc_key"] == k_msg.hex()

    # Error path must never leak hex secrets
    with patch(
        "wechat_mcp.crypto.passphrase_keys.ShadowWeChatBootstrap.run_shadow_passphrase_capture",
        side_effect=RuntimeError(f"boom {passphrase.hex()} {k_msg.hex()}"),
    ):
        res_err = runner.invoke(
            main,
            ["keys", "--shadow-bootstrap", "--db-dir", str(db_dir), "--pid", "1234"],
        )
    assert res_err.exit_code == 1
    assert passphrase.hex() not in res_err.output
    assert k_msg.hex() not in res_err.output


def test_cli_timeline_json_redact_pagination_and_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dec_dir = _build_rich_decrypted_db(tmp_path / "decrypted")
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "decrypted_dir": str(dec_dir),
                "excluded_contacts": ["wxid_bob", "Secret Remark"],
                "excluded_groups": ["Confidential Ops"],
                "excluded_tags": ["medical"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("wechat_mcp.config.discover_accounts", lambda: [])
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)

    runner = CliRunner()

    # Snapshot fallback via --config (without --db-dir) + --limit 2 + --redact + --json
    r_p1 = runner.invoke(
        main,
        ["timeline", "--config", str(cfg_file), "--limit", "2", "--order", "desc", "--redact", "--json"],
    )
    assert r_p1.exit_code == 0, r_p1.output
    p1 = json.loads(r_p1.output)
    assert p1["schema"] == "wechat.core.v1"
    assert p1["count"] == 2
    assert p1["has_more"] is True
    assert p1["meta"]["redacted"] is True
    assert p1["meta"]["excluded_count"] == 4
    joined_p1 = json.dumps(p1)
    assert "13812345678" not in joined_p1
    assert "alice@example.com" not in joined_p1
    assert _make_sample_token() not in joined_p1
    assert "[REDACTED_PHONE]" in joined_p1
    assert "[REDACTED_EMAIL]" in joined_p1
    assert "[REDACTED_TOKEN]" in joined_p1
    assert "Bob private" not in joined_p1

    # Page 2 via --cursor
    r_p2 = runner.invoke(
        main,
        [
            "timeline",
            "--config",
            str(cfg_file),
            "--limit",
            "2",
            "--order",
            "desc",
            "--cursor",
            p1["next_cursor"],
            "--json",
        ],
    )
    assert r_p2.exit_code == 0, r_p2.output
    p2 = json.loads(r_p2.output)
    assert p2["count"] == 1
    assert p2["has_more"] is False
    assert p2["messages"][0]["content"] == "Earlier budget review"

    # --query + --session-type + ISO --since + human-readable text output
    iso_since = datetime.datetime.fromtimestamp(1780000250).isoformat()
    r_txt = runner.invoke(
        main,
        [
            "timeline",
            "--config",
            str(cfg_file),
            "--db-dir",
            str(dec_dir),
            "--session-type",
            "group",
            "--since",
            iso_since,
            "--query",
            "deploy",
            "--order",
            "asc",
        ],
    )
    assert r_txt.exit_code == 0, r_txt.output
    assert "Team deploy checklist ready" in r_txt.output
    assert "Secret ops deploy note" not in r_txt.output


def test_mcp_timeline_and_privacy_policy_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dec_dir = _build_rich_decrypted_db(tmp_path / "decrypted")
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)

    cfg = Config(
        db_dir=dec_dir,
        wechat_base_dir=tmp_path,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        runtime_dir=tmp_path / "runtime",
        wxid="wxid_self",
        excluded_contacts=["wxid_bob", "Secret Remark"],
        excluded_groups=["Confidential Ops"],
        excluded_tags=["medical"],
    )
    reader = HistoryReader(dec_dir)
    idx = MultimodalIndex(dec_dir)
    idx.index_favorites(FavoritesReader(dec_dir))
    idx.index_chats(reader)

    recall_archive = RecallArchive(dec_dir, reader=reader)
    recall_archive._persist_recall(
        {
            "server_id": 101,
            "session": "wxid_alice",
            "sender": "Alice",
            "sender_wxid": "wxid_alice",
            "content": "Visible recalled budget line",
            "recalled_at": 1780000510,
            "source": "tip",
        }
    )
    recall_archive._persist_recall(
        {
            "server_id": 201,
            "session": "wxid_bob",
            "sender": "Bob",
            "sender_wxid": "wxid_bob",
            "content": "Hidden Bob recalled line",
            "recalled_at": 1780000520,
            "source": "tip",
        }
    )
    recall_archive._persist_recall(
        {
            "server_id": 601,
            "session": "secret_ops@chatroom",
            "chatroom_id": "secret_ops@chatroom",
            "sender": "Alice",
            "sender_wxid": "wxid_alice",
            "content": "Hidden Ops recalled line",
            "recalled_at": 1780000530,
            "source": "tip",
        }
    )

    server = create_mcp_server(config=cfg, reader=reader, recall_archive=recall_archive)
    assert len(TOOL_REQUIRED) == 41
    assert TOOL_REQUIRED["wechat_core_timeline"] == []
    tools = asyncio.run(server.list_tools())
    assert len(tools) == 41
    core_server = create_mcp_server(config=cfg, reader=reader, core_only=True)
    assert len(asyncio.run(core_server.list_tools())) == 31

    # 1. Health reports privacy counts ONLY — zero excluded names/values
    health = server.call_tool_sync("wechat_core_health")
    assert health["privacy"] == {
        "active": True,
        "excluded_contacts_count": 2,
        "excluded_groups_count": 1,
        "excluded_tags_count": 1,
        "total_rules": 4,
    }
    health_dump = json.dumps(health)
    for forbidden in ("wxid_bob", "Secret Remark", "Confidential Ops", "medical"):
        assert forbidden not in health_dump

    # 2. wechat_core_timeline pagination + query + redact + validation error envelope
    tl1 = server.call_tool_sync(
        "wechat_core_timeline",
        {"limit": 2, "order": "desc", "redact": True},
    )
    assert tl1["schema"] == "wechat.core.v1"
    assert tl1["count"] == 2
    assert tl1["has_more"] is True
    assert tl1["meta"]["excluded_count"] == 4
    assert "13812345678" not in json.dumps(tl1)
    assert "Bob private" not in json.dumps(tl1)

    tl_q = server.call_tool_sync(
        "wechat_core_timeline",
        {"session_type": "group", "query": "deploy"},
    )
    assert [m["content"] for m in tl_q["messages"]] == ["Team deploy checklist ready"]

    tl_err = server.call_tool_sync("wechat_core_timeline", {"order": "sideways"})
    assert tl_err["schema"] == "wechat.core.error.v1"

    # 3. wechat_core_sessions & legacy wechat_chats filtering + accurate paging
    sess_p1 = server.call_tool_sync("wechat_core_sessions", {"limit": 1, "offset": 0})
    assert [s["username"] for s in sess_p1["sessions"]] == ["wxid_alice"]
    assert sess_p1["has_more"] is True
    sess_p2 = server.call_tool_sync("wechat_core_sessions", {"limit": 1, "offset": 1})
    assert [s["username"] for s in sess_p2["sessions"]] == ["team_work@chatroom"]
    assert sess_p2["has_more"] is False
    assert server.call_tool_sync("wechat_chats", {"limit": 10})["total"] == 2

    # 4. wechat_core_messages blocks excluded username, remark, tag, and group
    for hidden_sess in ("wxid_bob", "wxid_remark_hide", "wxid_test_hidden", "secret_ops@chatroom"):
        blocked = server.call_tool_sync("wechat_core_messages", {"session": hidden_sess})
        assert blocked["session"] == hidden_sess
        assert blocked["messages"] == []
        assert blocked["excluded"] is True
        assert blocked["meta"]["excluded"] is True
        blocked_legacy = server.call_tool_sync("wechat_messages", {"username": hidden_sess})
        assert blocked_legacy["messages"] == []
        assert blocked_legacy["excluded"] is True

    # 5. wechat_core_search & wechat_core_search_all (including include_index=True)
    srch_hidden = server.call_tool_sync(
        "wechat_core_search", {"query": "note", "session": "wxid_remark_hide"}
    )
    assert srch_hidden["matches"] == 0
    assert srch_hidden["excluded"] is True

    srch_all = server.call_tool_sync(
        "wechat_core_search_all", {"query": "budget", "include_index": True}
    )
    assert all(m["table"] == md5_table("wxid_alice") for m in srch_all["results"])
    assert srch_all["matches"] == 2
    assert all(h["session"] == "wxid_alice" for h in srch_all["index_results"])
    assert [f["from_user"] for f in srch_all["favorite_results"]] == ["wxid_alice"]

    # 6. wechat_core_contacts & wechat_core_group_members
    contacts = server.call_tool_sync("wechat_core_contacts", {"limit": 50})
    assert [c["username"] for c in contacts["contacts"]] == ["team_work@chatroom", "wxid_alice"]
    grp = server.call_tool_sync("wechat_core_group_members", {"group": "secret_ops@chatroom"})
    assert grp["excluded"] is True
    assert grp["members"] == []

    # 7. wechat_core_recalls
    recalls_all = server.call_tool_sync("wechat_core_recalls", {"refresh": False})
    assert [r["session"] for r in recalls_all["recalls"]] == ["wxid_alice"]
    recalls_hidden = server.call_tool_sync(
        "wechat_core_recalls", {"session": "secret_ops@chatroom", "refresh": False}
    )
    assert recalls_hidden["recalls"] == []
    assert recalls_hidden["excluded"] is True

    # 8. Dynamic env update reloads _get_privacy_policy() cleanly
    monkeypatch.setenv("WECHAT_EXCLUDED_CONTACTS", "wxid_alice")
    alice_blocked = server.call_tool_sync("wechat_core_messages", {"session": "wxid_alice"})
    assert alice_blocked["excluded"] is True
    assert alice_blocked["messages"] == []

    reader.shards.close()


def test_doctor_w1_diagnostics_keep_overall_ready_and_redact_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    cfg_dir = home / ".config" / "wechat-mcp"
    dec_dir = home / ".local" / "share" / "wechat-mcp" / "decrypted"
    cfg_dir.mkdir(parents=True)
    (dec_dir / "message").mkdir(parents=True)
    (dec_dir / "contact").mkdir(parents=True)
    (dec_dir / "message" / "message_0.db").write_bytes(b"SQLite format 3\x00")
    (dec_dir / "contact" / "contact.db").write_bytes(b"SQLite format 3\x00")

    # External BYOK source in home
    ext_dir = home / ".greenbubbles-acquire"
    ext_dir.mkdir(parents=True)
    secret_pp = "ab" * 32
    (ext_dir / "passphrase.txt").write_text(f"{secret_pp}\n", encoding="utf-8")

    # Valid 0600 keys.json with V2 image key
    secret_db_key = "cd" * 32
    secret_img_key = "ef" * 8
    keys_file = cfg_dir / "keys.json"
    keys_file.write_text(
        json.dumps({"message/message_0.db": {"enc_key": secret_db_key}, "_image_aes_key": secret_img_key}),
        encoding="utf-8",
    )
    keys_file.chmod(0o600)

    # Config with privacy hide-list rules
    excluded_secret_name = "SecretContactAliasXYZ"
    cfg_file = cfg_dir / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "db_dir": str(dec_dir),
                "decrypted_dir": str(dec_dir),
                "keys_file": str(keys_file),
                "excluded_contacts": [excluded_secret_name],
                "excluded_groups": ["HiddenGroupABC@chatroom"],
                "excluded_tags": ["confidential_tag"],
            }
        ),
        encoding="utf-8",
    )

    # Fake healthy WeChat.app + FDA + SIP/LLDB + media decoders so overall == "ok"
    app_dir = _make_fake_wechat_app(tmp_path / "WeChat.app")
    acct_container = home / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_demo"
    (acct_container / "db_storage").mkdir(parents=True)
    fake_acc = SimpleNamespace(
        wxid="wxid_demo",
        account_dir=acct_container,
        db_storage_dir=acct_container / "db_storage",
        last_active_time=100.0,
        is_active=True,
    )

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)
    monkeypatch.setattr("wechat_mcp.doctor.discover_accounts", lambda: [fake_acc])
    monkeypatch.setattr(
        "wechat_mcp.doctor._check_sip_and_lldb",
        lambda: {"id": "sip_and_lldb", "title": "SIP & LLDB", "status": "ok", "summary": "ready"},
    )
    monkeypatch.setattr(
        "wechat_mcp.doctor._check_media_decoders",
        lambda _cfg: {"id": "media_decoders", "title": "Media Decoders", "status": "ok", "summary": "ready"},
    )

    report = run_doctor(config_file=str(cfg_file), wechat_app_path=app_dir)
    serialized = json.dumps(report) + "\n" + format_doctor_report(report)

    assert report["overall"] == "ok"
    assert report["counts"]["warn"] == 0
    assert report["counts"]["fail"] == 0

    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["external_byok_sources"]["status"] == "ok"
    assert by_id["external_byok_sources"]["details"]["available_count"] == 1
    assert by_id["privacy_policy"]["status"] == "ok"
    assert by_id["privacy_policy"]["details"] == {
        "active": True,
        "excluded_contacts_count": 1,
        "excluded_groups_count": 1,
        "excluded_tags_count": 1,
        "total_rules": 3,
    }
    assert by_id["agent_skill"]["status"] == "ok"
    assert by_id["agent_skill"]["details"]["repo_skill"] is True

    # Never leak raw keys, passphrases, or excluded names/values
    for secret in (secret_pp, secret_db_key, secret_img_key, excluded_secret_name, "HiddenGroupABC", "confidential_tag"):
        assert secret not in serialized
