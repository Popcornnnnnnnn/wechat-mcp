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

"""Integration tests for W2 wiring: config, OPUS_RAW_V1 media, CLI import-zip/report/export, MCP tools, and doctor."""
from __future__ import annotations

import asyncio
import csv
import ctypes
import hashlib
import io
import json
import math
from pathlib import Path
import sqlite3
import stat
import struct
import wave
import zipfile

from click.testing import CliRunner
import pytest

from wechat_mcp.cli import main
from wechat_mcp.config import (
    Config,
    WeChatConfigError,
    load_config,
    load_send_config_fallback,
    resolve_imported_archive_path,
)
from wechat_mcp.db import (
    EmoticonResolver,
    HistoryReader,
    extract_document_text,
    parse_rich_message,
)
from wechat_mcp.db import media_crypto, opus_audio
from wechat_mcp.db.media import MediaManager
from wechat_mcp.db.shards import md5_table
from wechat_mcp.doctor import run_doctor
from wechat_mcp.mcp.errors import ERROR_SCHEMA
from wechat_mcp.mcp.server import TOOL_REQUIRED, create_mcp_server


def _build_opus_raw(frames: list[bytes], *, width: int = 2) -> bytes:
    fmt = "<H" if width == 2 else "<I"
    chunks = [opus_audio.OPUS_RAW_V1_MAGIC]
    for pkt in frames:
        chunks.append(struct.pack(fmt, len(pkt)) + pkt)
    return b"".join(chunks)


class _FakeLibOpus:
    def __init__(self, *, samples_per_frame: int = 320) -> None:
        self.samples_per_frame = samples_per_frame
        self.destroyed = False

    def opus_decoder_create(self, sample_rate: int, channels: int, err_ptr) -> int:
        ctypes.cast(err_ptr, ctypes.POINTER(ctypes.c_int))[0] = 0
        return 0xCAFE01

    def opus_decode(self, dec: int, pkt_buf, pkt_len: int, pcm_buf, frame_size: int, fec: int) -> int:
        assert dec == 0xCAFE01
        n = min(self.samples_per_frame, frame_size)
        for i in range(n):
            pcm_buf[i] = int(6000 * math.sin(2 * math.pi * 440 * i / 16000))
        return n

    def opus_decoder_destroy(self, dec: int) -> None:
        assert dec == 0xCAFE01
        self.destroyed = True


def _make_forward_zip(
    zip_path: Path,
    *,
    session_title: str = "Alice Project",
    messages: list[tuple[str, str, str]] | None = None,
    attachments: dict[str, bytes] | None = None,
) -> Path:
    rows = messages or [
        ("2026-12-01 10:00:00", "Alice", "Release milestone plan attached [文件: plan.txt]"),
        ("2026-12-01 10:02:00", "Bob", "Call 13812345678 or use sk-live-secret99999999"),
    ]
    lines = [f"与 {session_title} 的聊天记录", "=" * 24]
    for ts, sender, body in rows:
        lines.append(f"{ts} {sender}: {body}")

    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("chat.txt", "\n".join(lines).encode("utf-8"))
        for name, raw in (attachments or {"attachments/plan.txt": b"Q4 plan\n"}).items():
            zf.writestr(name, raw)
    return zip_path


def _build_w2_decrypted_db(dec_dir: Path) -> Path:
    msg_dir = dec_dir / "message"
    contact_dir = dec_dir / "contact"
    session_dir = dec_dir / "session"
    fav_dir = dec_dir / "favorite"
    for d in (msg_dir, contact_dir, session_dir, fav_dir):
        d.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute(
            "CREATE TABLE contact(id INT PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT, tags TEXT);"
        )
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_self', 'me', 'Me', 'Owner', '');")
        cdb.execute("INSERT INTO contact VALUES(2, 'wxid_alice', 'alice_a', 'Alice Boss', 'Alice', 'work');")
        cdb.execute("INSERT INTO contact VALUES(3, 'wxid_bob', 'bob_b', 'Bob Secret', 'Bob', 'personal');")
        cdb.execute("INSERT INTO contact VALUES(4, 'team_work@chatroom', '', 'Engineering Team', 'Engineering Team', 'work');")
        cdb.execute("INSERT INTO contact VALUES(5, 'hidden_ops@chatroom', '', 'Confidential Ops', 'Confidential Ops', 'secret');")
        cdb.commit()

    base_ts = 1790000000
    with sqlite3.connect(session_dir / "session.db") as sdb:
        sdb.execute(
            "CREATE TABLE SessionTable(username TEXT PRIMARY KEY, type INT, unread_count INT, summary TEXT, last_timestamp INT, sort_timestamp INT);"
        )
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'Ship tomorrow?', ?, ?);", (base_ts + 300, base_ts + 300))
        sdb.execute("INSERT INTO SessionTable VALUES('wxid_bob', 1, 0, 'Hidden bob msg', ?, ?);", (base_ts + 250, base_ts + 250))
        sdb.execute("INSERT INTO SessionTable VALUES('team_work@chatroom', 2, 0, 'Checklist ready', ?, ?);", (base_ts + 200, base_ts + 200))
        sdb.execute("INSERT INTO SessionTable VALUES('hidden_ops@chatroom', 2, 0, 'Hidden ops msg', ?, ?);", (base_ts + 150, base_ts + 150))
        sdb.commit()

    with sqlite3.connect(msg_dir / "message_0.db") as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INT);")
        mdb.execute("INSERT INTO TimeStamp VALUES(?);", (base_ts + 400,))
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_self', 0);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(2, 'wxid_alice', 0);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(3, 'wxid_bob', 0);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(4, 'team_work@chatroom', 0);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(5, 'hidden_ops@chatroom', 0);")

        for uname in ("wxid_alice", "wxid_bob", "team_work@chatroom", "hidden_ops@chatroom"):
            tname = md5_table(uname)
            mdb.execute(
                f"""
                CREATE TABLE "{tname}"(
                    local_id INT, server_id INT, local_type INT, sort_seq INT,
                    real_sender_id INT, create_time INT, status INT, source TEXT,
                    message_content TEXT, compress_content TEXT,
                    WCDB_CT_message_content INT, WCDB_CT_source INT
                );
                """
            )

        t_alice = md5_table("wxid_alice")
        mdb.execute(
            f'INSERT INTO "{t_alice}" VALUES(1, 1001, 1, 1, 2, ?, 3, "", "Call 13812345678 or mail alice@example.com about release?", NULL, 0, 0);',
            (base_ts + 100,),
        )
        mdb.execute(
            f'INSERT INTO "{t_alice}" VALUES(2, 1002, 1, 2, 1, ?, 2, "", "=CMD() Confirmed release freeze with token sk-live-secret12345678.", NULL, 0, 0);',
            (base_ts + 200,),
        )
        mdb.execute(
            f'INSERT INTO "{t_alice}" VALUES(3, 1003, 1, 3, 2, ?, 3, "", "Great, ship tomorrow?", NULL, 0, 0);',
            (base_ts + 300,),
        )

        t_bob = md5_table("wxid_bob")
        mdb.execute(
            f'INSERT INTO "{t_bob}" VALUES(1, 2001, 1, 1, 3, ?, 3, "", "TOPSECRET_BOB_PRIVATE_NOTE", NULL, 0, 0);',
            (base_ts + 250,),
        )

        t_team = md5_table("team_work@chatroom")
        mdb.execute(
            f'INSERT INTO "{t_team}" VALUES(1, 3001, 1, 1, 2, ?, 3, "", "Team checklist ready", NULL, 0, 0);',
            (base_ts + 200,),
        )

        t_ops = md5_table("hidden_ops@chatroom")
        mdb.execute(
            f'INSERT INTO "{t_ops}" VALUES(1, 4001, 1, 1, 3, ?, 3, "", "TOPSECRET_OPS_CHANNEL", NULL, 0, 0);',
            (base_ts + 150,),
        )
        mdb.commit()

    with sqlite3.connect(fav_dir / "favorite.db") as fdb:
        fdb.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(1, 501, 5, ?, '<favitem><title>Visible Architecture Note (13812345678)</title><link>https://example.com/arch</link><fromusr>wxid_alice</fromusr></favitem>', 's1', 'wxid_alice', 'wxid_alice', 1);",
            (base_ts + 100,),
        )
        fdb.execute(
            "INSERT INTO fav_db_item VALUES(2, 502, 5, ?, '<favitem><title>TOPSECRET_FAV_FROM_BOB</title><link>https://example.com/secret</link><fromusr>wxid_bob</fromusr></favitem>', 's2', 'wxid_bob', 'wxid_bob', 0);",
            (base_ts + 120,),
        )
        fdb.commit()

    return dec_dir


def test_config_imported_archive_path_and_doctor_exemption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_dir = tmp_path / "db_storage"
    (db_dir / "message").mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("WECHAT_IMPORTED_ARCHIVE_PATH", raising=False)

    # 1. JSON config loads and expands ~
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({"db_dir": str(db_dir), "imported_archive_path": "~/custom/imported.sqlite"}),
        encoding="utf-8",
    )
    cfg = load_config(config_file=cfg_path)
    expected_json_path = (home / "custom/imported.sqlite").resolve()
    assert cfg.imported_archive_path == expected_json_path
    assert cfg.to_dict()["imported_archive_path"] == str(expected_json_path)

    # 2. Env WECHAT_IMPORTED_ARCHIVE_PATH overrides JSON config cleanly
    env_target = tmp_path / "env_archive.sqlite"
    monkeypatch.setenv("WECHAT_IMPORTED_ARCHIVE_PATH", str(env_target))
    cfg_env = load_config(config_file=cfg_path)
    assert cfg_env.imported_archive_path == env_target.resolve()
    cfg_fb = load_send_config_fallback(config_file=cfg_path)
    assert cfg_fb.imported_archive_path == env_target.resolve()
    assert resolve_imported_archive_path(cfg_fb) == env_target.resolve()

    # 3. Non-string imported_archive_path fails closed with WeChatConfigError
    monkeypatch.delenv("WECHAT_IMPORTED_ARCHIVE_PATH", raising=False)
    for bad_val in (123, True, ["bad.sqlite"], {"path": "x"}):
        cfg_path.write_text(
            json.dumps({"db_dir": str(db_dir), "imported_archive_path": bad_val}),
            encoding="utf-8",
        )
        with pytest.raises(WeChatConfigError):
            load_config(config_file=cfg_path)
        with pytest.raises(WeChatConfigError):
            load_send_config_fallback(config_file=cfg_path)

    # 4. Invalid WECHAT_IMPORTED_ARCHIVE_PATH in env must NOT blame config_file in doctor
    cfg_path.write_text(json.dumps({"db_dir": str(db_dir)}), encoding="utf-8")
    bad_dir = tmp_path / "is_a_directory"
    bad_dir.mkdir()
    monkeypatch.setenv("WECHAT_IMPORTED_ARCHIVE_PATH", str(bad_dir))
    doc = run_doctor(config_file=str(cfg_path), wechat_app_path=tmp_path / "NoApp.app")
    assert [c for c in doc["checks"] if c["id"] == "config_file"] == []
    imp_chk = {c["id"]: c for c in doc["checks"]}["imported_archive"]
    assert imp_chk["status"] == "warn"


def test_opus_audio_wiring_and_db_exports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. db/__init__.py exports M3 helpers cleanly
    txt = tmp_path / "note.txt"
    txt.write_text("Quarterly OKR summary", encoding="utf-8")
    doc_res = extract_document_text(txt)
    assert doc_res["status"] == "ok"
    assert "Quarterly OKR summary" in doc_res["text"]

    rich = parse_rich_message(
        49,
        "<msg><appmsg><type>57</type><title>Looks good</title>"
        "<refermsg><displayname>Alice</displayname><content>Ship?</content></refermsg>"
        "</appmsg></msg>",
    )
    assert rich["kind"] == "quote_reply"
    assert isinstance(EmoticonResolver(tmp_path / "missing_emoticon.db"), EmoticonResolver)

    # 2. decode_audio_to_wav preserves SILK error behavior and handles OPUS_RAW_V1
    with pytest.raises(media_crypto.MediaDecodeError):
        media_crypto.decode_audio_to_wav(b"not-valid-audio", tmp_path / "bad.wav")

    monkeypatch.setattr(opus_audio, "find_libopus", lambda: None)
    opus_stream = _build_opus_raw([b"\xf8\xff\xfe", b"\xf8\x01\x02"])
    with pytest.raises(media_crypto.AudioDecoderUnavailableError):
        media_crypto.decode_audio_to_wav(opus_stream, tmp_path / "missing_opus.wav")

    # 3. MediaManager.derive_audio decodes OPUS_RAW_V1 from VoiceInfo via decode_audio_to_wav
    base_dir = tmp_path / "wxid_test"
    db_dir = base_dir / "db_storage"
    msg_dir = db_dir / "message"
    msg_dir.mkdir(parents=True)
    session = "wxid_alice"
    tname = md5_table(session)

    with sqlite3.connect(msg_dir / "media_0.db") as mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?);", (session,))
        mdb.execute(
            "CREATE TABLE VoiceInfo(chat_name_id INT, create_time INT, local_id INT, svr_id INT, voice_data BLOB, data_index TEXT DEFAULT '0');"
        )
        mdb.execute(
            "INSERT INTO VoiceInfo VALUES (1, 1700000100, 5, 5005, ?, '0');",
            (opus_stream,),
        )
        mdb.commit()

    with sqlite3.connect(msg_dir / "message_0.db") as db:
        db.execute("CREATE TABLE TimeStamp(timestamp INT);")
        db.execute("INSERT INTO TimeStamp VALUES(1700000200);")
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, ?, 0);", (session,))
        db.execute(
            f"""
            CREATE TABLE "{tname}"(
                local_id INT, server_id INT, local_type INT, sort_seq INT,
                real_sender_id INT, create_time INT, status INT, source TEXT,
                message_content TEXT, compress_content TEXT,
                WCDB_CT_message_content INT, WCDB_CT_source INT
            );
            """
        )
        db.execute(
            f'INSERT INTO "{tname}" VALUES(5, 5005, 34, 5, 1, 1700000100, 2, "", ?, NULL, 0, 0);',
            ('<msg><voicemsg voicelength="40" length="15" /></msg>',),
        )
        db.commit()

    fake_lib = _FakeLibOpus(samples_per_frame=320)
    orig_decode_opus = opus_audio.decode_opus_raw_to_wav
    monkeypatch.setattr(
        media_crypto,
        "decode_opus_raw_to_wav",
        lambda data, out_path=None, *, sample_rate=16000: orig_decode_opus(
            data, out_path, sample_rate=sample_rate, libopus=fake_lib
        ),
    )

    reader = HistoryReader(db_dir)
    mgr = MediaManager(
        reader=reader,
        wechat_base_dir=base_dir,
        audio_export_dir=tmp_path / "decoded_wavs",
    )
    st = mgr.media_status(session, "5005")
    assert st["encrypted_container"] == "opus_raw_v1"

    derived = mgr.derive_audio("default", session, "5005")
    wav_out = Path(derived["wav_path"])
    assert derived["codec"] == "opus_raw_v1"
    assert derived["sample_rate"] == 16000
    assert derived["duration_ms"] == 40
    assert wav_out.is_file()
    assert stat.S_IMODE(wav_out.stat().st_mode) == 0o600
    with wave.open(str(wav_out), "rb") as w:
        assert w.getframerate() == 16000
        assert w.getnframes() == 640

    # Corrupt OPUS_RAW_V1 payload maps to MediaDecodeError
    with pytest.raises(media_crypto.MediaDecodeError):
        media_crypto.decode_audio_to_wav(b"OPUS_RAW_V1", tmp_path / "corrupt_opus.wav")

    reader.shards.close()


def test_cli_import_zip_report_and_export_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dec_dir = _build_w2_decrypted_db(tmp_path / "decrypted")
    runtime_dir = tmp_path / "runtime"
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "db_dir": str(dec_dir),
                "decrypted_dir": str(dec_dir),
                "runtime_dir": str(runtime_dir),
                "wxid": "wxid_self",
                "excluded_contacts": ["wxid_bob"],
                "excluded_groups": ["hidden_ops@chatroom"],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)
    monkeypatch.delenv("WECHAT_IMPORTED_ARCHIVE_PATH", raising=False)
    runner = CliRunner()

    # 1. import-zip defaults cleanly into runtime/imported/imported.sqlite and fails closed on bad/missing ZIP
    zip_file = _make_forward_zip(tmp_path / "forward.zip")
    r_imp = runner.invoke(main, ["import-zip", str(zip_file), "--config", str(cfg_file), "--json"])
    assert r_imp.exit_code == 0, r_imp.output
    imp_res = json.loads(r_imp.output)
    assert imp_res["imported"] == 2
    default_db = (runtime_dir / "imported" / "imported.sqlite").resolve()
    assert Path(imp_res["archive_db_path"]) == default_db
    assert default_db.is_file()
    assert stat.S_IMODE(default_db.stat().st_mode) == 0o600

    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"not-a-zip")
    r_bad_zip = runner.invoke(main, ["import-zip", str(bad_zip), "--config", str(cfg_file)])
    assert r_bad_zip.exit_code != 0
    assert "Traceback" not in r_bad_zip.output

    # 2. Fail closed on bad config
    bad_cfg = tmp_path / "bad_cfg.json"
    bad_cfg.write_text("{bad-json", encoding="utf-8")
    r_bad_cfg = runner.invoke(main, ["report", "daily", "--config", str(bad_cfg)])
    assert r_bad_cfg.exit_code != 0

    # 3. report daily enforces PrivacyPolicy, --redact, 0600 file perms, and --claims-file / --validate-evidence
    claims_ok = tmp_path / "claims_ok.json"
    claims_ok.write_text(
        json.dumps(
            [
                {
                    "claim": "Team confirmed checklist.",
                    "citations": [
                        {"msg_id": "team_work@chatroom:1", "speaker": "Alice Boss", "quote": "Team checklist ready"}
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    daily_html_out = tmp_path / "reports" / "daily.html"
    r_daily = runner.invoke(
        main,
        [
            "report",
            "daily",
            "--config",
            str(cfg_file),
            "--days",
            "0",
            "--redact",
            "--claims-file",
            str(claims_ok),
            "--validate-evidence",
            "--output",
            str(daily_html_out),
            "--json",
        ],
    )
    assert r_daily.exit_code == 0, r_daily.output
    daily_json = json.loads(r_daily.output)
    assert daily_json["meta"]["evidence_validation"]["valid"] is True
    assert stat.S_IMODE(daily_html_out.stat().st_mode) == 0o600
    daily_html = daily_html_out.read_text(encoding="utf-8")
    assert "TOPSECRET_BOB_PRIVATE_NOTE" not in daily_html
    assert "TOPSECRET_OPS_CHANNEL" not in daily_html
    assert "13812345678" not in daily_html
    assert "alice@example.com" not in daily_html
    assert "sk-live-secret12345678" not in daily_html

    claims_fake = tmp_path / "claims_fake.json"
    claims_fake.write_text(
        json.dumps([{"claim": "Fake", "citations": [{"msg_id": "999999", "speaker": "Alice", "quote": "nope"}]}]),
        encoding="utf-8",
    )
    r_daily_bad = runner.invoke(
        main,
        [
            "report",
            "daily",
            "--config",
            str(cfg_file),
            "--days",
            "0",
            "--claims-file",
            str(claims_fake),
            "--validate-evidence",
        ],
    )
    assert r_daily_bad.exit_code != 0

    # 4. report favorites enforces PrivacyPolicy and --redact
    r_fav = runner.invoke(
        main, ["report", "favorites", "--config", str(cfg_file), "--redact", "--json"]
    )
    assert r_fav.exit_code == 0, r_fav.output
    fav_payload = json.loads(r_fav.output)
    assert fav_payload["total"] == 1
    assert "TOPSECRET_FAV_FROM_BOB" not in r_fav.output
    assert "13812345678" not in r_fav.output

    # 5. report portrait & style block excluded --session unless --include-hidden is set
    r_port_blocked = runner.invoke(
        main, ["report", "portrait", "--config", str(cfg_file), "--session", "wxid_bob", "--days", "0"]
    )
    assert r_port_blocked.exit_code != 0

    r_port_hidden = runner.invoke(
        main,
        [
            "report",
            "portrait",
            "--config",
            str(cfg_file),
            "--session",
            "wxid_bob",
            "--days",
            "0",
            "--include-hidden",
            "--json",
        ],
    )
    assert r_port_hidden.exit_code == 0, r_port_hidden.output
    port_hidden_json = json.loads(r_port_hidden.output)
    assert port_hidden_json["meta"]["privacy_bypassed"] is True
    assert port_hidden_json["total_messages"] == 1

    r_style = runner.invoke(
        main,
        ["report", "style", "--config", str(cfg_file), "--session", "wxid_alice", "--days", "0", "--redact", "--json"],
    )
    assert r_style.exit_code == 0, r_style.output
    style_json = json.loads(r_style.output)
    assert style_json["message_count"] == 1
    assert "sk-live-secret12345678" not in r_style.output

    # 6. export obsidian / html / csv / jsonl with PrivacyPolicy + --redact + CSV formula safety + 0600 perms
    r_exp_blocked = runner.invoke(
        main,
        ["export", "csv", "--config", str(cfg_file), "--session", "wxid_bob", "-o", str(tmp_path / "blocked.csv")],
    )
    assert r_exp_blocked.exit_code != 0
    assert not (tmp_path / "blocked.csv").exists()

    vault_dir = tmp_path / "vault"
    r_obs = runner.invoke(
        main,
        ["export", "obsidian", "--config", str(cfg_file), "--session", "wxid_alice", "--redact", "-o", str(vault_dir), "--json"],
    )
    assert r_obs.exit_code == 0, r_obs.output
    obs_res = json.loads(r_obs.output)
    obs_file = Path(obs_res["path"])
    assert obs_file.is_file()
    assert stat.S_IMODE(vault_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(obs_file.stat().st_mode) == 0o600
    assert "13812345678" not in obs_file.read_text(encoding="utf-8")

    html_out = tmp_path / "alice.html"
    r_html = runner.invoke(
        main,
        ["export", "html", "--config", str(cfg_file), "--session", "wxid_alice", "--redact", "-o", str(html_out)],
    )
    assert r_html.exit_code == 0, r_html.output
    assert stat.S_IMODE(html_out.stat().st_mode) == 0o600
    assert "alice@example.com" not in html_out.read_text(encoding="utf-8")

    csv_out = tmp_path / "all.csv"
    r_csv = runner.invoke(
        main,
        ["export", "csv", "--config", str(cfg_file), "--redact", "-o", str(csv_out)],
    )
    assert r_csv.exit_code == 0, r_csv.output
    assert stat.S_IMODE(csv_out.stat().st_mode) == 0o600
    csv_text = csv_out.read_text(encoding="utf-8")
    assert "TOPSECRET_BOB_PRIVATE_NOTE" not in csv_text
    assert "TOPSECRET_OPS_CHANNEL" not in csv_text
    assert "sk-live-secret12345678" not in csv_text
    with csv_out.open("r", encoding="utf-8", newline="") as fh:
        csv_rows = list(csv.DictReader(fh))
    cmd_rows = [row for row in csv_rows if "Confirmed release freeze" in (row.get("content") or "")]
    assert len(cmd_rows) == 1
    assert cmd_rows[0]["content"].startswith("'=CMD()")

    jsonl_out = tmp_path / "all.jsonl"
    r_jsonl = runner.invoke(
        main,
        ["export", "jsonl", "--config", str(cfg_file), "--redact", "-o", str(jsonl_out)],
    )
    assert r_jsonl.exit_code == 0, r_jsonl.output
    assert stat.S_IMODE(jsonl_out.stat().st_mode) == 0o600
    jsonl_lines = [json.loads(line) for line in jsonl_out.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert all(line["session"] not in ("wxid_bob", "hidden_ops@chatroom") for line in jsonl_lines)


def test_mcp_zip_import_and_imported_search_privacy_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dec_dir = _build_w2_decrypted_db(tmp_path / "decrypted")
    runtime_dir = tmp_path / "runtime"
    archive_target = tmp_path / "configured" / "imported.sqlite"

    cfg = Config(
        db_dir=dec_dir,
        wechat_base_dir=tmp_path,
        keys_file=tmp_path / "keys.json",
        decrypted_dir=dec_dir,
        decoded_image_dir=tmp_path / "decoded_images",
        runtime_dir=runtime_dir,
        wxid="wxid_self",
        imported_archive_path=archive_target,
        excluded_contacts=["wxid_bob", "Bob Secret"],
        excluded_groups=["hidden_ops@chatroom"],
    )
    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_GROUPS", raising=False)
    monkeypatch.delenv("WECHAT_EXCLUDED_TAGS", raising=False)

    reader = HistoryReader(dec_dir)
    server = create_mcp_server(config=cfg, reader=reader)

    assert len(TOOL_REQUIRED) == 43
    assert TOOL_REQUIRED["wechat_core_import_zip"] == ["zip_path"]
    assert TOOL_REQUIRED["wechat_core_imported_search"] == ["query"]
    assert len(asyncio.run(server.list_tools())) == 43
    assert len(asyncio.run(create_mcp_server(config=cfg, reader=reader, core_only=True).list_tools())) == 33

    # Missing archive check must NOT create imported.sqlite
    missing_search = server.call_tool_sync("wechat_core_imported_search", {"query": "release"})
    assert missing_search["archive_present"] is False
    assert missing_search["results"] == []
    assert missing_search["count"] == 0
    assert not archive_target.exists()

    # Doctor cold-start check creates zero files and reports libopus metadata + info archive
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr("wechat_mcp.doctor.discover_accounts", lambda: [])
    monkeypatch.setattr("wechat_mcp.doctor.find_libopus", lambda: "/opt/homebrew/lib/libopus.dylib")
    doc_before = run_doctor(db_dir=str(dec_dir), wechat_app_path=tmp_path / "NoApp.app")
    by_id_before = {c["id"]: c for c in doc_before["checks"]}
    assert by_id_before["media_decoders"]["details"]["libopus_available"] is True
    assert by_id_before["imported_archive"]["status"] == "info"
    assert not (home / ".local/share/wechat-mcp/runtime/imported/imported.sqlite").exists()

    # Missing required arg validation
    err_req = server.call_tool_sync("wechat_core_import_zip", {})
    assert err_req["schema"] == ERROR_SCHEMA
    assert err_req["error_type"] == "ValidationError"

    # Symlinked ZIP rejected safely
    real_zip = _make_forward_zip(
        tmp_path / "alice_chat.zip",
        session_title="wxid_alice",
        messages=[
            ("2026-12-01 09:00:00", "Alice", "Release checklist with 13812345678"),
            ("2026-12-01 09:01:00", "Bob Secret", "TOPSECRET_BOB_ZIP_MSG release"),
        ],
    )
    link_zip = tmp_path / "link.zip"
    link_zip.symlink_to(real_zip)
    err_link = server.call_tool_sync("wechat_core_import_zip", {"zip_path": str(link_zip)})
    assert err_link["schema"] == ERROR_SCHEMA

    # Real import writes strictly to cfg.imported_archive_path & sibling media dir
    imp_ok = server.call_tool_sync("wechat_core_import_zip", {"zip_path": str(real_zip)})
    assert imp_ok["status"] == "ok"
    assert Path(imp_ok["archive_db_path"]) == archive_target.resolve()
    assert Path(imp_ok["media_dir"]) == archive_target.resolve().parent / "media"
    assert archive_target.is_file()

    # Also import a hidden session to test starvation prevention + hidden count suppression
    bob_zip = _make_forward_zip(
        tmp_path / "bob_chat.zip",
        session_title="wxid_bob",
        messages=[
            ("2026-12-02 10:00:00", "Bob Secret", f"Release item {i}") for i in range(6)
        ],
    )
    server.call_tool_sync("wechat_core_import_zip", {"zip_path": str(bob_zip)})

    # Explicit excluded session returns excluded=True and zero results
    srch_bob = server.call_tool_sync(
        "wechat_core_imported_search", {"query": "Release", "session": "wxid_bob"}
    )
    assert srch_bob["excluded"] is True
    assert srch_bob["results"] == []
    assert srch_bob["count"] == 0

    # Global search rescues visible hit past excluded hits, hides Bob's message, and redacts PII
    srch_all = server.call_tool_sync(
        "wechat_core_imported_search", {"query": "Release", "limit": 0, "redact": True}
    )
    assert srch_all["archive_present"] is True
    assert srch_all["redacted"] is True
    assert srch_all["count"] == 1
    assert srch_all["total"] == 1
    assert srch_all["results"][0]["session"] == "wxid_alice"
    assert "13812345678" not in srch_all["results"][0]["body"]
    assert "[REDACTED_PHONE]" in srch_all["results"][0]["body"]
    assert "TOPSECRET_BOB_ZIP_MSG" not in json.dumps(srch_all)

    # Doctor detects initialized imported.sqlite (0600 ok -> 0644 warn)
    monkeypatch.setenv("WECHAT_IMPORTED_ARCHIVE_PATH", str(archive_target))
    doc_ok = run_doctor(db_dir=str(dec_dir), wechat_app_path=tmp_path / "NoApp.app")
    imp_chk_ok = {c["id"]: c for c in doc_ok["checks"]}["imported_archive"]
    assert imp_chk_ok["status"] == "ok"
    assert imp_chk_ok["details"]["permissions_ok"] is True

    archive_target.chmod(0o644)
    doc_warn = run_doctor(db_dir=str(dec_dir), wechat_app_path=tmp_path / "NoApp.app")
    imp_chk_warn = {c["id"]: c for c in doc_warn["checks"]}["imported_archive"]
    assert imp_chk_warn["status"] == "warn"
    assert imp_chk_warn["details"]["permissions_ok"] is False

    reader.shards.close()
