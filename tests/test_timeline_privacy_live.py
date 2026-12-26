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

"""Comprehensive unit and integration tests for privacy, TimelineReader, LiveSQLCipherPool, and SKILL.md."""
from __future__ import annotations

import base64
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from typing import Any, Dict, List
import zlib

import pytest

try:
    import zstandard
except ImportError:
    zstandard = None

from chatvault_mcp.db.live_sqlcipher import LiveSQLCipherPool
from chatvault_mcp.db.reader import HistoryReader
from chatvault_mcp.db.shards import md5_table
from chatvault_mcp.db.timeline import TimelineReader
from chatvault_mcp.privacy import PrivacyPolicy, redact_message, redact_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Helpers & Multi-Session Decrypted Fixture
# ---------------------------------------------------------------------------


def _make_sample_secrets() -> Dict[str, str]:
    """Construct synthetic token/key samples dynamically so sanitization checks stay clean."""
    return {
        "openai": "sk-" + "proj-" + "AbCdEf0123456789xyz",
        "ghp": "ghp_" + ("Ab12" * 9),
        "gho": "gho_" + ("Cd34" * 9),
        "aiza": "AIza" + "SyMockExampleKey" + "1234567890",
        "akia": "AKIA" + "IOSFODNN7EXAMPLE",
        "xoxb": "xoxb-" + "123456789012" + "-abcdef123456",
        "bearer": "Bearer " + "eyJhbGciOiJIUzI1NiJ9.mockpayload.sig",
        "pem": (
            "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n"
            "MIIEowIBAAKCAQEAmockdata\n"
            "-----END " + "RSA PRIVATE" + " KEY-----"
        ),
        "sqlcipher": "x'" + ("a1b2c3d4" * 8) + "'",
    }


@pytest.fixture
def timeline_db_dir(tmp_path: Path) -> Path:
    """Build multi-shard decrypted DB with DM, public group, excluded group, tags, and PII/tokens."""
    root = tmp_path / "decrypted"
    msg_dir = root / "message"
    contact_dir = root / "contact"
    session_dir = root / "session"
    for d in (msg_dir, contact_dir, session_dir):
        d.mkdir(parents=True, exist_ok=True)

    secrets = _make_sample_secrets()

    # 1. contact.db (includes optional tags column)
    with contextlib.closing(sqlite3.connect(contact_dir / "contact.db")) as db:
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
        db.execute(
            "INSERT INTO contact VALUES(1, 'wxid_alice', 'alice_alias', 'Alice VIP', 'Alice Wonder', 'work,vip');"
        )
        db.execute(
            "INSERT INTO contact VALUES(2, 'wxid_bob', 'bob_a', 'Bob Dev', 'Bob Builder', 'eng');"
        )
        db.execute(
            "INSERT INTO contact VALUES(3, 'wxid_me', 'me_a', 'Self', 'Me', '');"
        )
        db.execute(
            "INSERT INTO contact VALUES(4, 'wxid_test_hidden', 'hidden_a', 'Secret Contact', 'Hidden Nick', 'private,medical');"
        )
        db.execute(
            "INSERT INTO contact VALUES(5, 'team_work@chatroom', '', '', 'Engineering Team', 'work');"
        )
        db.execute(
            "INSERT INTO contact VALUES(6, 'secret_ops@chatroom', '', '', 'Confidential Ops', 'classified');"
        )
        db.commit()

    # 2. session.db
    with contextlib.closing(sqlite3.connect(session_dir / "session.db")) as db:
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
        db.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'See email', 1780000500, 'wxid_alice');")
        db.execute("INSERT INTO SessionTable VALUES('team_work@chatroom', 2, 1, 'Deploy', 1780000400, 'wxid_bob');")
        db.execute("INSERT INTO SessionTable VALUES('secret_ops@chatroom', 2, 0, 'Hidden', 1780000450, 'wxid_alice');")
        db.execute("INSERT INTO SessionTable VALUES('wxid_test_hidden', 1, 0, 'Private', 1780000350, 'wxid_test_hidden');")
        db.commit()

    def _create_msg_table(db: sqlite3.Connection, chat: str) -> str:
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

    # 3. message_0.db (recent shard)
    with contextlib.closing(sqlite3.connect(msg_dir / "message_0.db")) as db:
        db.execute("CREATE TABLE TimeStamp(timestamp INTEGER);")
        db.execute("INSERT INTO TimeStamp VALUES(1780000500);")
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        senders = ["wxid_alice", "wxid_bob", "wxid_me", "wxid_test_hidden"]
        for rid, s in enumerate(senders, start=1):
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(?, ?, 1);", (rid, s))

        t_alice = _create_msg_table(db, "wxid_alice")
        t_team = _create_msg_table(db, "team_work@chatroom")
        t_secret_grp = _create_msg_table(db, "secret_ops@chatroom")
        t_hidden_dm = _create_msg_table(db, "wxid_test_hidden")

        # Note deliberate timestamp tie at 1780000300 across sessions & local_ids!
        db.execute(
            f'INSERT INTO "{t_alice}" VALUES(10, 501, 1, 10, 1, 1780000500, 2, "", ?, NULL, 0, 0);',
            (f"Reach me at 13812345678 or alice@example.com with token {secrets['ghp']}",),
        )
        db.execute(
            f'INSERT INTO "{t_alice}" VALUES(11, 502, 1, 11, 3, 1780000300, 2, "", ?, NULL, 0, 0);',
            ("Timestamp tie in Alice DM at 1780000300 local 11",),
        )
        db.execute(
            f'INSERT INTO "{t_alice}" VALUES(12, 503, 1, 12, 1, 1780000300, 2, "", ?, NULL, 0, 0);',
            ("Timestamp tie in Alice DM at 1780000300 local 12",),
        )

        # Team group messages (including zlib compressed message)
        db.execute(
            f'INSERT INTO "{t_team}" VALUES(20, 601, 1, 20, 2, 1780000400, 2, "", ?, NULL, 0, 0);',
            (f"Group deploy key {secrets['openai']} and +1-415-555-0199",),
        )
        db.execute(
            f'INSERT INTO "{t_team}" VALUES(21, 602, 1, 21, 1, 1780000300, 2, "", ?, NULL, 0, 0);',
            ("Timestamp tie in team_work@chatroom at 1780000300",),
        )
        z_payload = zlib.compress(b"Zlib historical group note from shard 0")
        db.execute(
            f'INSERT INTO "{t_team}" VALUES(22, 603, 1, 22, 2, 1780000200, 2, "", NULL, ?, 0, 0);',
            (z_payload,),
        )

        # Excluded group & hidden DM
        db.execute(
            f'INSERT INTO "{t_secret_grp}" VALUES(30, 701, 1, 30, 1, 1780000450, 2, "", "Top secret ops message", NULL, 0, 0);'
        )
        db.execute(
            f'INSERT INTO "{t_hidden_dm}" VALUES(40, 801, 1, 40, 4, 1780000350, 2, "", "Hidden contact private msg", NULL, 0, 0);'
        )
        db.commit()

    # 4. message_1.db (older shard)
    with contextlib.closing(sqlite3.connect(msg_dir / "message_1.db")) as db:
        db.execute("CREATE TABLE TimeStamp(timestamp INTEGER);")
        db.execute("INSERT INTO TimeStamp VALUES(1750000100);")
        db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        # Intentionally swap rowid order to verify per-shard Name2Id resolution!
        db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_bob', 1);")
        db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(2, 'wxid_alice', 1);")

        t_alice = _create_msg_table(db, "wxid_alice")
        t_team = _create_msg_table(db, "team_work@chatroom")

        if zstandard is not None:
            raw_zstd = zstandard.ZstdCompressor(level=3).compress(b"Older shard 1 zstd message from Alice")
            db.execute(
                f'INSERT INTO "{t_alice}" VALUES(101, 901, 1, 101, 2, 1750000100, 2, "", ?, NULL, 4, 0);',
                (raw_zstd,),
            )
        else:
            db.execute(
                f'INSERT INTO "{t_alice}" VALUES(101, 901, 1, 101, 2, 1750000100, 2, "", "Older shard 1 message from Alice", NULL, 0, 0);'
            )

        db.execute(
            f'INSERT INTO "{t_team}" VALUES(102, 902, 1, 102, 1, 1750000050, 2, "", "Older shard 1 group message from Bob", NULL, 0, 0);'
        )
        db.commit()

    return root


# ---------------------------------------------------------------------------
# 1. PrivacyPolicy Tests
# ---------------------------------------------------------------------------


def test_privacy_policy_matching_all_fields():
    policy = PrivacyPolicy(
        excluded_contacts=["wxid_alice", "  Bob   Remark  ", "charlie nick", "ali_alias"],
        excluded_groups=["secret_ops@chatroom", "Confidential Room"],
        excluded_tags=["VIP", "Medical"],
    )

    # Exact case-insensitive username match
    assert policy.is_excluded("WXID_ALICE") is True
    # Normalized remark match (whitespace collapsed + case-insensitive)
    assert policy.is_excluded("wxid_other", remark="bob remark") is True
    # Nickname match
    assert policy.is_excluded("wxid_other", nick_name="CHARLIE NICK") is True
    # Display name & alias match
    assert policy.is_excluded("wxid_other", display_name="Bob Remark") is True
    assert policy.is_excluded("wxid_other", alias="ALI_ALIAS") is True
    # Tag match (list or comma-separated string)
    assert policy.is_excluded("wxid_other", tags=["team", "vip"]) is True
    assert policy.is_excluded("wxid_other", tags="personal, medical") is True

    # Precomputed Msg_<md5> exclusion even without session.db/contact.db metadata
    assert policy.is_excluded(md5_table("wxid_alice")) is True
    assert policy.is_excluded(md5_table("secret_ops@chatroom")) is True
    assert policy.is_excluded(md5_table("wxid_clean")) is False

    # None entries in excluded lists are ignored cleanly
    p_none = PrivacyPolicy(excluded_contacts=[None, "wxid_alice"])  # type: ignore[list-item]
    assert p_none.excluded_contacts == ("wxid_alice",)
    assert p_none.is_excluded("wxid_other", display_name="None") is False

    # Group matches by group ID or group display name
    assert policy.is_excluded("SECRET_OPS@chatroom") is True
    assert policy.is_excluded("grp1@chatroom", display_name="confidential room") is True
    # Group name exclusion should NOT exclude an unrelated DM with the same display name
    assert policy.is_excluded("wxid_unrelated", display_name="Confidential Room") is False
    # Non-matching contact stays allowed
    assert policy.is_excluded("wxid_clean", display_name="Clean User", tags=["work"]) is False


def test_privacy_policy_from_env_and_config():
    cfg = {
        "excluded_contacts": ["wxid_alice", "Bob Remark"],
        "excluded_groups": "ops@chatroom, Private Room",
        "excluded_tags": ["vip"],
    }
    # Empty env dict must preserve config without leaking os.environ
    p_cfg = PrivacyPolicy.from_env_and_config(config_dict=cfg, env={})
    assert p_cfg.excluded_contacts == ("wxid_alice", "Bob Remark")
    assert p_cfg.excluded_groups == ("ops@chatroom", "Private Room")
    assert p_cfg.excluded_tags == ("vip",)

    # Environment overrides config cleanly
    p_env = PrivacyPolicy.from_env_and_config(
        config_dict=cfg,
        env={
            "WECHAT_EXCLUDED_CONTACTS": "wxid_charlie,  New Contact ",
            "WECHAT_EXCLUDED_GROUPS": "",
            "WECHAT_EXCLUDED_TAGS": "secret, internal",
        },
    )
    assert p_env.excluded_contacts == ("wxid_charlie", "New Contact")
    assert p_env.excluded_groups == ()
    assert p_env.excluded_tags == ("secret", "internal")


def test_privacy_policy_filter_sessions_and_messages():
    policy = PrivacyPolicy(
        excluded_contacts=["wxid_alice"],
        excluded_groups=["Confidential Ops"],
        excluded_tags=["medical"],
    )

    sessions = [
        {"username": "wxid_alice", "display_name": "Alice", "is_group": False},
        {"username": "wxid_bob", "display_name": "Bob", "is_group": False, "tags": ["medical"]},
        {"username": "wxid_charlie", "display_name": "Charlie", "is_group": False, "tags": ["work"]},
        {"username": "grp1@chatroom", "display_name": "Confidential Ops", "is_group": True},
        {"username": "team@chatroom", "display_name": "Engineering", "is_group": True},
    ]
    kept_sessions = policy.filter_sessions(sessions)
    assert [s["username"] for s in kept_sessions] == ["wxid_charlie", "team@chatroom"]

    meta_map = {
        "wxid_bob": {"display_name": "Bob", "tags": ["medical"], "is_group": False},
        "grp1@chatroom": {"display_name": "Confidential Ops", "is_group": True},
    }
    msgs = [
        {"session": "wxid_alice", "content": "hidden dm"},
        {"session": "wxid_bob", "content": "tagged hidden"},
        {"session": "grp1@chatroom", "content": "hidden group"},
        {"table": md5_table("wxid_alice"), "content": "search_messages table leak"},
        {"session": "team@chatroom", "content": "visible group"},
    ]
    kept_msgs = policy.filter_messages(msgs, session_meta_map=meta_map)
    assert [m["session"] for m in kept_msgs] == ["team@chatroom"]


# ---------------------------------------------------------------------------
# 2. Redaction Tests
# ---------------------------------------------------------------------------


def test_redact_text_secrets_and_pii_preserves_timestamps_and_uuids():
    secrets = _make_sample_secrets()
    text = (
        f"CN: 13812345678, +86 139-8765-4321; Intl: +1-415-555-0199, +44 20 7946 0958, (415) 555-0123; "
        f"Email: alice.dev+ops@example.com; ID: 11010519900307123X; "
        f"Cards: 4111-1111-1111-1111 and 6222021234567890123; "
        f"Tokens: {secrets['openai']} {secrets['ghp']} {secrets['gho']} "
        f"{secrets['aiza']} {secrets['akia']} {secrets['xoxb']} {secrets['bearer']} "
        f"SQL={secrets['sqlcipher']}; "
        f"URL=https://example.com/docs/v1?page=2; "
        f"Chatroom=team_work@chatroom corp@im.chatroom; "
        f"SafeStamps: ts=1700000000 ms=1787449317123 us=1787449317123456 dt=20261207100444 "
        f"iso=2026-12-07 10:04:44 uuid=550e8400-e29b-41d4-a716-446655440000\n"
        f"{secrets['pem']}"
    )

    redacted_keep_url, counts = redact_text(text, redact_urls=False)
    for sensitive_val in (
        "13812345678",
        "139-8765-4321",
        "415-555-0199",
        "7946 0958",
        "555-0123",
        "alice.dev+ops@example.com",
        "11010519900307123X",
        "4111-1111-1111-1111",
        "6222021234567890123",
        secrets["openai"],
        secrets["ghp"],
        secrets["gho"],
        secrets["aiza"],
        secrets["akia"],
        secrets["xoxb"],
        "eyJhbGciOiJIUzI1NiJ9",
        "a1b2c3d4",
        "MIIEowIBAAKCAQEAmockdata",
    ):
        assert sensitive_val not in redacted_keep_url

    # Preserved safe values
    assert "https://example.com/docs/v1?page=2" in redacted_keep_url
    assert "team_work@chatroom" in redacted_keep_url
    assert "corp@im.chatroom" in redacted_keep_url
    assert "1700000000" in redacted_keep_url
    assert "1787449317123" in redacted_keep_url
    assert "1787449317123456" in redacted_keep_url
    assert "20261207100444" in redacted_keep_url
    assert "2026-12-07 10:04:44" in redacted_keep_url
    assert "550e8400-e29b-41d4-a716-446655440000" in redacted_keep_url

    assert counts["phone"] == 5
    assert counts["email"] == 1
    assert counts["cn_id"] == 1
    assert counts["card"] == 2
    assert counts["token"] == 7
    assert counts["private_key"] == 1
    assert counts["sqlcipher_key"] == 1
    assert "url" not in counts

    redacted_no_url, url_counts = redact_text(text, redact_urls=True)
    assert "https://example.com/docs/v1?page=2" not in redacted_no_url
    assert "[REDACTED_URL]" in redacted_no_url
    assert "[REDACTED_URL]]" not in redacted_no_url
    assert url_counts["url"] == 1

    token_url = f"See [link](https://example.com/?key={secrets['openai']}) now."
    redacted_tok_url, tok_url_counts = redact_text(token_url, redact_urls=True)
    assert redacted_tok_url == "See [link]([REDACTED_URL]) now."
    assert tok_url_counts == {"url": 1}


def test_redact_text_clean_prose_untouched():
    prose = (
        "Let's meet on 2026-12-07 at 14:30 in Building 3, Room 402. "
        "Ticket #1234567890 and UUID 123e4567-e89b-12d3-a456-426614174000 are done."
    )
    out, counts = redact_text(prose)
    assert out == prose
    assert counts == {}


def test_redact_text_trailing_email_0086_and_scalars():
    out1, c1 = redact_text("Email bob@example.com. Backup: alice@sub.example.com. UK: ops@example.co.uk.")
    assert out1 == "Email [REDACTED_EMAIL]. Backup: [REDACTED_EMAIL]. UK: [REDACTED_EMAIL]."
    assert c1 == {"email": 3}

    out2, c2 = redact_text("Call 008613812345678 ASAP")
    assert out2 == "Call [REDACTED_PHONE] ASAP"
    assert c2 == {"phone": 1}

    assert redact_text(None) == ("", {})
    assert redact_text("") == ("", {})
    assert redact_text(0) == ("0", {})
    assert redact_text(False) == ("False", {})

    # Linear-time PEM scanning under repeated unclosed headers
    unclosed = ("-----BEGIN " + "RSA PRIVATE" + " KEY-----\n" + "A" * 128 + "\n") * 50
    out_unclosed, c_unclosed = redact_text(unclosed)
    assert out_unclosed == unclosed
    assert c_unclosed == {}


def test_redact_message_does_not_mutate_input():
    orig = {
        "session": "wxid_alice",
        "sender_wxid": "wxid_alice",
        "create_time": 1780000500,
        "content": "Call 13812345678 or mail bob@example.com",
        "summary": "Phone 13812345678",
    }
    redacted, counts = redact_message(orig)
    assert orig["content"] == "Call 13812345678 or mail bob@example.com"
    assert "[REDACTED_PHONE]" in redacted["content"]
    assert "[REDACTED_EMAIL]" in redacted["content"]
    assert "[REDACTED_PHONE]" in redacted["summary"]
    assert redacted["session"] == "wxid_alice"
    assert counts["phone"] == 2
    assert counts["email"] == 1


# ---------------------------------------------------------------------------
# 3. TimelineReader Tests
# ---------------------------------------------------------------------------


def _collect_all_pages(tl: TimelineReader, **kwargs: Any) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    pages: List[Dict[str, Any]] = []
    all_msgs: List[Dict[str, Any]] = []
    cursor = None
    for _ in range(50):
        res = tl.query_timeline(cursor=cursor, **kwargs)
        pages.append(res)
        all_msgs.extend(res["messages"])
        if not res["has_more"]:
            assert res["next_cursor"] is None
            break
        assert res["next_cursor"] is not None
        cursor = res["next_cursor"]
    else:
        pytest.fail("Pagination exceeded safety bound")
    return all_msgs, pages


def test_timeline_pagination_desc_and_asc_zero_dups_zero_skips(timeline_db_dir: Path):
    reader = HistoryReader(timeline_db_dir)
    policy = PrivacyPolicy(
        excluded_groups=["Confidential Ops"],
        excluded_tags=["medical"],
    )
    tl = TimelineReader(reader, privacy_policy=policy)

    # Visible sessions: wxid_alice (4 msgs) + team_work@chatroom (4 msgs) = 8 msgs total.
    # Excluded sessions: secret_ops@chatroom (by group name) + wxid_test_hidden (by 'medical' tag).
    desc_msgs, desc_pages = _collect_all_pages(tl, limit=2, order="desc")
    assert len(desc_msgs) == 8
    assert len(desc_pages) == 4
    assert all(p["count"] == 2 for p in desc_pages)
    assert desc_pages[0]["total_sessions_scanned"] == 2
    assert desc_pages[0]["meta"]["coverage"] == {
        "sessions_scanned": 2,
        "sessions_excluded": 2,
        "sessions_included": 2,
        "sessions_errored": 0,
        "sessions_skipped": 0,
    }
    assert desc_pages[0]["meta"]["excluded_count"] == 2
    assert desc_pages[0]["meta"]["shards_queried"] == 2
    assert desc_pages[0]["meta"]["source"] == "local_decrypted_shards"
    assert desc_pages[0]["meta"]["order"] == "desc"
    assert desc_pages[0]["meta"]["redacted"] is False
    assert desc_pages[0]["meta"]["truncated"] is True
    assert desc_pages[-1]["meta"]["truncated"] is False
    expected_snapshot_at = max(
        int((timeline_db_dir / "message" / f"message_{i}.db").stat().st_mtime) for i in (0, 1)
    )
    assert desc_pages[0]["meta"]["snapshot_at"] == expected_snapshot_at
    assert desc_pages[0]["meta"]["freshness"] == expected_snapshot_at

    # Verify opaque base64 cursor structure
    raw_cur = desc_pages[0]["next_cursor"]
    pad = "=" * (-len(raw_cur) % 4)
    decoded_cur = json.loads(base64.urlsafe_b64decode(raw_cur + pad).decode("utf-8"))
    assert decoded_cur["v"] == 1
    assert decoded_cur["order"] == "desc"

    # Verify exact deterministic (ts, session, local_id) descending order & uniqueness
    desc_keys = [(m["create_time"], m["session"], m["local_id"]) for m in desc_msgs]
    assert len(set(desc_keys)) == 8
    assert desc_keys == sorted(desc_keys, reverse=True)
    # Timestamp ties at 1780000300 must appear in exact descending (session, local_id) order
    tie_keys = [k for k in desc_keys if k[0] == 1780000300]
    assert tie_keys == [
        (1780000300, "wxid_alice", 12),
        (1780000300, "wxid_alice", 11),
        (1780000300, "team_work@chatroom", 21),
    ]

    # Verify ascending pagination is exact reverse
    asc_msgs, asc_pages = _collect_all_pages(tl, limit=3, order="asc")
    assert len(asc_msgs) == 8
    assert len(asc_pages) == 3
    asc_keys = [(m["create_time"], m["session"], m["local_id"]) for m in asc_msgs]
    assert asc_keys == list(reversed(desc_keys))
    # Verify zlib & older shard message content decoded cleanly
    contents = [m["content"] for m in asc_msgs]
    assert any("Zlib historical group note" in c for c in contents)
    assert any("Older shard 1" in c for c in contents)

    reader.shards.close()


def test_timeline_filters_include_hidden_and_redaction(timeline_db_dir: Path):
    reader = HistoryReader(timeline_db_dir)
    policy = PrivacyPolicy(
        excluded_groups=["secret_ops@chatroom"],
        excluded_tags=["medical"],
    )
    tl = TimelineReader(reader, privacy_policy=policy)

    # session_type=dm (wxid_test_hidden excluded)
    dm_res = tl.query_timeline(session_type="dm", order="desc")
    assert dm_res["count"] == 4
    assert all(not m["is_group"] for m in dm_res["messages"])
    assert dm_res["meta"]["coverage"]["sessions_excluded"] == 1

    # session_type=group (secret_ops@chatroom excluded)
    grp_res = tl.query_timeline(session_type="group", order="desc")
    assert grp_res["count"] == 4
    assert all(m["is_group"] for m in grp_res["messages"])
    assert grp_res["meta"]["coverage"]["sessions_excluded"] == 1

    # include_hidden=True brings back all 10 messages across all 4 sessions
    all_res = tl.query_timeline(include_hidden=True, order="desc")
    assert all_res["count"] == 10
    assert all_res["meta"]["coverage"] == {
        "sessions_scanned": 4,
        "sessions_excluded": 0,
        "sessions_included": 4,
        "sessions_errored": 0,
        "sessions_skipped": 0,
    }

    # Negative since clamps to 0 before comparing with until
    neg_res = tl.query_timeline(since=-10, until=-5)
    assert neg_res["count"] == 0
    assert neg_res["meta"]["truncated"] is False

    # since / until bounded window
    win_res = tl.query_timeline(since=1780000250, until=1780000450, include_hidden=False)
    assert all(1780000250 <= m["create_time"] <= 1780000450 for m in win_res["messages"])
    assert win_res["count"] == 4

    # sender_only by nickname/wxid across shards
    bob_res = tl.query_timeline(sender_only="Bob Builder", order="desc")
    assert bob_res["count"] == 3
    assert all(m["sender_wxid"] == "wxid_bob" for m in bob_res["messages"])

    # redact=True scrubs phone, email, and API tokens
    red_res = tl.query_timeline(since=1780000399, redact=True, order="desc")
    assert red_res["meta"]["redacted"] is True
    joined = "\n".join(m["content"] for m in red_res["messages"])
    assert "13812345678" not in joined
    assert "alice@example.com" not in joined
    assert "415-555-0199" not in joined
    assert "ghp_" not in joined
    assert "sk-proj-" not in joined
    assert "[REDACTED_PHONE]" in joined
    assert "[REDACTED_EMAIL]" in joined
    assert "[REDACTED_TOKEN]" in joined

    # Validation checks
    with pytest.raises(ValueError):
        tl.query_timeline(order="sideways")
    with pytest.raises(ValueError):
        tl.query_timeline(session_type="channel")
    with pytest.raises(ValueError):
        tl.query_timeline(cursor="not-valid-base64!!!")

    reader.shards.close()


def test_timeline_empty_shards_dir(tmp_path: Path):
    reader = HistoryReader(tmp_path)
    tl = TimelineReader(reader)
    res = tl.query_timeline()
    assert res["messages"] == []
    assert res["count"] == 0
    assert res["has_more"] is False
    assert res["next_cursor"] is None
    assert res["meta"]["snapshot_at"] is None
    assert res["meta"]["freshness"] is None
    assert res["meta"]["shards_queried"] == 0
    assert res["meta"]["truncated"] is False
    assert res["meta"]["source"] == "local_decrypted_shards"


def test_timeline_shard_error_marks_truncated_and_multishard_tie_cursor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Build 2 shards where wxid_alice has identical (create_time, local_id) in main and shard_1
    msg_dir = tmp_path / "message"
    session_dir = tmp_path / "session"
    msg_dir.mkdir()
    session_dir.mkdir()

    with contextlib.closing(sqlite3.connect(session_dir / "session.db")) as db, db:
        db.execute("CREATE TABLE SessionTable(username TEXT PRIMARY KEY, type INT, unread_count INT, summary TEXT, last_timestamp INT, last_msg_sender TEXT);")
        db.execute("INSERT INTO SessionTable VALUES('wxid_alice', 1, 0, 'hi', 1780000100, 'wxid_alice');")
        db.commit()

    t_alice = md5_table("wxid_alice")
    for idx, text in ((0, "from main shard"), (1, "from shard 1")):
        with contextlib.closing(sqlite3.connect(msg_dir / f"message_{idx}.db")) as db, db:
            db.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INT);")
            db.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(1, 'wxid_alice', 1);")
            db.execute(
                f'CREATE TABLE "{t_alice}"('
                "local_id INTEGER PRIMARY KEY, server_id INT, local_type INT, sort_seq INT, "
                "real_sender_id INT, create_time INT, status INT, source TEXT, "
                "message_content TEXT, compress_content BLOB, WCDB_CT_message_content INT);"
            )
            db.execute(
                f'INSERT INTO "{t_alice}" VALUES(77, ?, 1, 77, 1, 1780000100, 2, "", ?, NULL, 0);',
                (100 + idx, text),
            )
            db.commit()

    reader = HistoryReader(tmp_path)
    tl = TimelineReader(reader)

    desc_msgs, desc_pages = _collect_all_pages(tl, limit=1, order="desc")
    assert len(desc_msgs) == 2
    assert len(desc_pages) == 2
    assert [(m["shard"], m["content"]) for m in desc_msgs] == [
        ("shard_1", "from shard 1"),
        ("main", "from main shard"),
    ]

    asc_msgs, asc_pages = _collect_all_pages(tl, limit=1, order="asc")
    assert len(asc_msgs) == 2
    assert [(m["shard"], m["content"]) for m in asc_msgs] == [
        ("main", "from main shard"),
        ("shard_1", "from shard 1"),
    ]

    # Shard slice sqlite3.Error must NOT increment sessions_scanned and MUST mark truncated=True
    def _boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("simulated shard failure")

    monkeypatch.setattr(tl, "_fetch_session_slice", _boom)
    err_res = tl.query_timeline()
    assert err_res["meta"]["truncated"] is True
    assert err_res["meta"]["coverage"]["sessions_scanned"] == 0
    assert err_res["meta"]["coverage"]["sessions_errored"] == 1

    # Missing shards when sessions exist in session.db must mark truncated=True
    monkeypatch.setattr(reader.shards, "discover_shards", lambda: [])
    missing_res = tl.query_timeline()
    assert missing_res["meta"]["truncated"] is True
    assert missing_res["meta"]["snapshot_at"] is None
    assert missing_res["meta"]["coverage"]["sessions_errored"] == 1

    reader.shards.close()


def test_timeline_missing_session_db_fallback_and_sender_pagination(timeline_db_dir: Path):
    (timeline_db_dir / "session" / "session.db").unlink()
    reader = HistoryReader(timeline_db_dir)
    policy = PrivacyPolicy(excluded_groups=["Confidential Ops"], excluded_tags=["medical"])
    tl = TimelineReader(reader, privacy_policy=policy)

    bob_msgs, bob_pages = _collect_all_pages(tl, sender_only="Bob Builder", limit=1, order="desc")
    assert len(bob_msgs) == 3
    assert len(bob_pages) == 3
    assert all(m["sender_wxid"] == "wxid_bob" for m in bob_msgs)
    assert [m["create_time"] for m in bob_msgs] == [1780000400, 1780000200, 1750000050]
    reader.shards.close()


# ---------------------------------------------------------------------------
# 4. LiveSQLCipherPool Tests
# ---------------------------------------------------------------------------


def _sample_key_hex() -> str:
    return "0123456789abcdef" * 4


def test_live_sqlcipher_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(LiveSQLCipherPool, "_try_import_driver", staticmethod(lambda _name: None))
    monkeypatch.setattr(shutil, "which", lambda _cmd: None)

    pool = LiveSQLCipherPool(tmp_path, {"message/message_0.db": _sample_key_hex()})
    assert pool.is_available() is False
    st = pool.status()
    assert st["available"] is False
    assert st["backend"] == "none"
    assert _sample_key_hex() not in json.dumps(st)

    with pytest.raises(RuntimeError):
        pool.query("message/message_0.db", "SELECT 1")


def test_live_sqlcipher_native_mock_reuse_invalidation_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    db_file = msg_dir / "message_0.db"
    db_file.write_bytes(b"SQLCipher-stub-v1")
    wal_file = msg_dir / "message_0.db-wal"

    open_calls: List[tuple[str, bool]] = []
    closed_ids: List[int] = []
    executed_sql: List[str] = []

    class FakeCursor:
        def __init__(self, rows, cols):
            self._rows = rows
            self.description = [(c,) for c in cols] if cols else None

        def fetchall(self):
            return self._rows

    class FakeConn:
        def __init__(self, cid: int):
            self.cid = cid

        def execute(self, sql: str, params=()):
            executed_sql.append(sql)
            if sql.upper().startswith("PRAGMA"):
                return FakeCursor([], [])
            return FakeCursor([(self.cid, len(params))], ["conn_id", "param_count"])

        def close(self):
            closed_ids.append(self.cid)

    def fake_connect(uri_or_path: str, **kwargs):
        assert kwargs.get("uri") is True
        assert uri_or_path.startswith("file:") and uri_or_path.endswith("?mode=ro")
        # Must open staged snapshot, never the live db_dir path
        assert str(tmp_path.resolve()) not in uri_or_path
        open_calls.append((uri_or_path, bool(kwargs.get("uri"))))
        return FakeConn(len(open_calls))

    fake_mod = SimpleNamespace(connect=fake_connect)
    monkeypatch.setattr(
        LiveSQLCipherPool,
        "_try_import_driver",
        staticmethod(lambda name: fake_mod if name == "sqlcipher3" else None),
    )

    key_hex = _sample_key_hex()
    # Short 32-hex / non-64-hex keys must be rejected strictly
    for bad_key in ("0123456789abcdef" * 2, "0123456789abcdef" * 3, "zzzz" * 16):
        with pytest.raises(ValueError):
            LiveSQLCipherPool(tmp_path, {"message/message_0.db": bad_key})

    pool = LiveSQLCipherPool(tmp_path, {"message/message_0.db": key_hex})
    assert pool.is_available() is True
    assert pool.status()["backend"] == "sqlcipher3"
    assert key_hex not in json.dumps(pool.status())

    # 1. Unchanged .db and -wal reuse the same open connection & staged snapshot
    fp1 = pool.fingerprint("message/message_0.db")
    assert fp1 is not None
    r1 = pool.query("message/message_0.db", "SELECT local_id, delete_flag FROM contact WHERE id = ?", (7,))
    r2 = pool.query("message/message_0.db", "WITH cte AS (SELECT 1 AS n) SELECT * FROM cte")
    assert len(open_calls) == 1
    assert r1 == [{"conn_id": 1, "param_count": 1}]
    assert r2 == [{"conn_id": 1, "param_count": 0}]
    assert any("PRAGMA query_only = ON" in s for s in executed_sql)
    assert any("PRAGMA key" in s for s in executed_sql)
    first_stage = pool._stage_dirs["message/message_0.db"]
    assert first_stage.is_dir()

    # 2. Mutating SQLite .db file triggers automatic snapshot refresh & reopen
    db_file.write_bytes(b"SQLCipher-stub-v2-changed-size")
    st_db = db_file.stat()
    os.utime(db_file, ns=(st_db.st_atime_ns, st_db.st_mtime_ns + 1_000_000))
    r3 = pool.query("message/message_0.db", "\n  SELECT 1 AS ok WHERE 1 = ?;\n", (1,))
    assert len(open_calls) == 2
    assert closed_ids == [1]
    assert r3[0]["conn_id"] == 2
    assert not first_stage.exists()

    # 3. Creating or growing -wal file triggers automatic snapshot refresh & copies -wal/-shm
    wal_file.write_bytes(b"wal-frame-1")
    shm_file = msg_dir / "message_0.db-shm"
    shm_file.write_bytes(b"shm-1")
    r4 = pool.query("message/message_0.db", "SELECT replace('abc', 'a', 'x') AS cleaned")
    assert len(open_calls) == 3
    assert closed_ids == [1, 2]
    assert r4[0]["conn_id"] == 3
    stage_3 = pool._stage_dirs["message/message_0.db"]
    assert (stage_3 / "message_0.db-wal").read_bytes() == b"wal-frame-1"
    assert (stage_3 / "message_0.db-shm").read_bytes() == b"shm-1"

    # String literals containing mutating words are allowed
    r5 = pool.query("message/message_0.db", "SELECT 1 WHERE 'DELETE DROP' != ''")
    assert r5[0]["conn_id"] == 3

    # Read-only SQL guard rejects mutating keywords, EXPLAIN, @/$ params, and dangerous functions
    for bad_sql in (
        "INSERT INTO contact VALUES (1, 'x')",
        "DELETE FROM contact WHERE id = 1",
        "UPDATE contact SET remark = 'x'",
        "DROP TABLE contact",
        "ALTER TABLE contact ADD COLUMN x TEXT",
        "CREATE TABLE evil(x INT)",
        "PRAGMA key = \"x'00'\"",
        "PRAGMA writable_schema = ON",
        "ATTACH DATABASE '/tmp/x.db' AS x",
        "SELECT 1; DROP TABLE contact",
        "WITH d AS (DELETE FROM contact RETURNING *) SELECT * FROM d",
        "REPLACE INTO contact VALUES (1)",
        "VACUUM",
        "EXPLAIN QUERY PLAN SELECT 1",
        "EXPLAIN SELECT 1",
        "SELECT writefile('/tmp/pwn.txt', 'data')",
        "SELECT \"writefile\"('/tmp/pwn.txt', 'data')",
        "SELECT readfile('/etc/passwd')",
        "SELECT edit('abc')",
        "SELECT zipfile('/tmp/z.zip', 'a')",
        "SELECT zipfile_cds('/tmp/z.zip')",
        "SELECT fts3_tokenizer('simple')",
        "SELECT sqlcipher_export('plain')",
        "SELECT load_extension('/tmp/ext.so')",
        "SELECT sqlite_compileoption_get(0)",
        "SELECT sqlite_source_id()",
        "SELECT * FROM contact WHERE id = @id",
        "SELECT * FROM contact WHERE id = $id",
    ):
        with pytest.raises(ValueError):
            pool.query("message/message_0.db", bad_sql)

    # Path traversal and missing key/db guards
    with pytest.raises(ValueError):
        pool.query("../outside.db", "SELECT 1")
    with pytest.raises(KeyError):
        pool.query("message/unknown.db", "SELECT 1")
    with pytest.raises(FileNotFoundError):
        pool2 = LiveSQLCipherPool(tmp_path, {"message/missing.db": key_hex})
        pool2.query("message/missing.db", "SELECT 1")

    pool.close()
    assert closed_ids == [1, 2, 3]
    assert pool.status()["open_connections"] == 0
    assert pool.status()["staged_snapshots"] == 0
    assert not stage_3.exists()


def test_live_sqlcipher_fails_closed_when_uri_mode_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    (msg_dir / "message_0.db").write_bytes(b"enc")

    rw_called = {"count": 0}

    def strict_no_uri_connect(target: str, **kwargs):
        if "uri" in kwargs:
            raise TypeError("uri keyword unsupported")
        rw_called["count"] += 1
        return SimpleNamespace(execute=lambda *_a, **_k: None, close=lambda: None)

    monkeypatch.setattr(
        LiveSQLCipherPool,
        "_try_import_driver",
        staticmethod(lambda name: SimpleNamespace(connect=strict_no_uri_connect) if name == "sqlcipher3" else None),
    )

    pool = LiveSQLCipherPool(tmp_path, {"message/message_0.db": _sample_key_hex()})
    with pytest.raises(RuntimeError, match="uri=True"):
        pool.query("message/message_0.db", "SELECT 1")
    # Never fell back to non-URI RW connect, and cleaned up fingerprint & stage dir on failure
    assert rw_called["count"] == 0
    assert pool._fingerprints == {}
    assert pool._stage_dirs == {}


def test_live_sqlcipher_uri_escapes_special_chars_in_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    if sys.platform == "win32":
        rel = "message/msg #1%2.db"
        expected_uri_tail = "%231%252.db?mode=ro"
    else:
        rel = "message/msg #1?2%3.db"
        expected_uri_tail = "%231%3F2%253.db?mode=ro"
    (tmp_path / rel).write_bytes(b"enc")

    seen_uris: List[str] = []

    def fake_connect(database: str, **_kwargs):
        seen_uris.append(database)
        return SimpleNamespace(
            execute=lambda sql, *_a: SimpleNamespace(fetchall=lambda: [], description=None),
            close=lambda: None,
        )

    monkeypatch.setattr(
        LiveSQLCipherPool,
        "_try_import_driver",
        staticmethod(lambda name: SimpleNamespace(connect=fake_connect) if name == "sqlcipher3" else None),
    )

    pool = LiveSQLCipherPool(tmp_path, {rel: _sample_key_hex()})
    pool.query(rel, "SELECT 1")
    assert len(seen_uris) == 1
    assert expected_uri_tail in seen_uris[0]
    pool.close_all()


def test_live_sqlcipher_cli_fallback_mocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    db_file = msg_dir / "message_0.db"
    db_file.write_bytes(b"enc")
    (msg_dir / "message_0.db-wal").write_bytes(b"wal")

    monkeypatch.setattr(LiveSQLCipherPool, "_try_import_driver", staticmethod(lambda _name: None))
    monkeypatch.setattr(shutil, "which", lambda cmd: "/opt/homebrew/bin/sqlcipher" if cmd == "sqlcipher" else None)

    captured: Dict[str, Any] = {}

    def fake_run(argv, *, input=None, capture_output=None, text=None, timeout=None):
        captured["argv"] = argv
        captured["input"] = input
        return SimpleNamespace(
            returncode=0,
            stdout='[{"ok":"ok"}]\n[{"local_id": 42, "content": "hello"}]\n',
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    pool = LiveSQLCipherPool(tmp_path, {"message/message_0.db": _sample_key_hex()})
    assert pool.is_available() is True
    assert pool.status()["backend"] == "sqlcipher_cli"

    # Multiline indented SQL with leading whitespace & trailing semicolon must bind exact offsets
    rows = pool.query(
        "message/message_0.db",
        "\n    SELECT local_id, content\n    FROM Msg_abc\n    WHERE content = ? AND local_id = ?;\n",
        ("O'Reilly", 42),
    )
    assert rows == [{"local_id": 42, "content": "hello"}]
    assert "-readonly" in captured["argv"]
    assert captured["argv"][captured["argv"].index("-init") + 1] == os.devnull
    assert "-json" in captured["argv"]
    # CLI runs against staged snapshot, not live db_file
    assert captured["argv"][-1] != str(db_file)
    assert "PRAGMA query_only = ON;" in captured["input"]
    assert "WHERE content = 'O''Reilly' AND local_id = 42;" in captured["input"]

    # Reject NUL byte injection in CLI params
    with pytest.raises(ValueError):
        pool.query("message/message_0.db", "SELECT * FROM t WHERE x = ?", ("bad\x00val",))
    pool.close_all()


@pytest.mark.skipif(not shutil.which("sqlcipher"), reason="sqlcipher CLI not installed")
def test_live_sqlcipher_real_cli_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(LiveSQLCipherPool, "_try_import_driver", staticmethod(lambda _name: None))
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    db_file = msg_dir / "message_0.db"
    key_hex = _sample_key_hex()

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "sqlite3").mkdir()
    for rc in (tmp_path / ".sqliterc", tmp_path / "sqlite3" / "sqliterc"):
        rc.write_text(".exit 42\n", encoding="utf-8")

    subprocess.run(
        ["sqlcipher", "-batch", "-bail", "-init", os.devnull, str(db_file)],
        input=(
            f"PRAGMA key = \"x'{key_hex}'\";\n"
            "CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT);\n"
            "INSERT INTO items VALUES(1, 'alpha'), (2, 'beta');\n"
        ),
        text=True,
        check=True,
        capture_output=True,
    )

    pool = LiveSQLCipherPool(tmp_path, {"message/message_0.db": key_hex})
    assert pool.status()["backend"] == "sqlcipher_cli"
    rows = pool.query(
        "message/message_0.db",
        "\n  SELECT id, label FROM items WHERE id = ? AND label = ?;\n",
        (2, "beta"),
    )
    assert rows == [{"id": 2, "label": "beta"}]
    empty_rows = pool.query("message/message_0.db", "SELECT id, label FROM items WHERE id = ?", (999,))
    assert empty_rows == []
    with pytest.raises(ValueError):
        pool.query("message/message_0.db", "SELECT writefile('/tmp/nope.txt', 'x')")
    with pytest.raises(ValueError):
        pool.query("message/message_0.db", "SELECT readfile('/etc/hosts')")
    with pytest.raises(ValueError):
        pool.query("message/message_0.db", "SELECT sqlcipher_export('out')")
    pool.close_all()


# ---------------------------------------------------------------------------
# 5. Agent Skill Specification & Sanitization Tests
# ---------------------------------------------------------------------------


def test_official_agent_skill_frontmatter_and_coverage():
    skill_path = PROJECT_ROOT / "skills" / "chatvault-mcp" / "SKILL.md"
    ref_path = PROJECT_ROOT / "skills" / "chatvault-mcp" / "references" / "workflows.md"
    assert skill_path.is_file(), "skills/chatvault-mcp/SKILL.md missing"
    assert ref_path.is_file(), "skills/chatvault-mcp/references/workflows.md missing"
    assert not (PROJECT_ROOT / "skills" / "wechat-mcp").exists(), "legacy skills/wechat-mcp should be removed"

    content = skill_path.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", content, re.DOTALL)
    assert m is not None, "SKILL.md must begin with YAML frontmatter"
    frontmatter = m.group(1)

    name_match = re.search(r"^name:\s*(.+)$", frontmatter, re.MULTILINE)
    desc_match = re.search(r"^description:\s*(.+)$", frontmatter, re.MULTILINE)
    assert name_match and name_match.group(1).strip() == "chatvault-mcp"
    assert desc_match and 20 <= len(desc_match.group(1).strip()) <= 1024

    combined = content + "\n" + ref_path.read_text(encoding="utf-8")
    for required_term in (
        "npx skills add Popcornnnnnnnn/chatvault-mcp",
        "chatvault-mcp doctor",
        "chatvault-mcp demo",
        "--shadow-bootstrap",
        "--import",
        "--image-keys-only",
        "timeline",
        "dossier",
        "favorites",
        "find",
        "import-zip",
        "report",
        "--redact",
        "CHATVAULT_EXCLUDED_CONTACTS",
        "decrypted/message/message_0.db",
        "v0.4.0",
        "references/workflows.md",
    ):
        assert required_term in combined, f"Skill missing required workflow coverage: {required_term}"

    # Verify zero hardcoded /Users/<name> paths in skill docs
    assert not re.search(r"/(?:Users|home)/[A-Za-z0-9_.-]+", combined)


def test_setup_onboarding_skill_frontmatter_and_coverage():
    setup_skill = PROJECT_ROOT / "skills" / "chatvault-mcp-setup" / "SKILL.md"
    assert setup_skill.is_file(), "skills/chatvault-mcp-setup/SKILL.md missing"
    assert not (PROJECT_ROOT / "skills" / "wechat-mcp-setup").exists(), "legacy skills/wechat-mcp-setup should be removed"
    verify_skill = PROJECT_ROOT / ".agents" / "skills" / "verify-chatvault-mcp" / "SKILL.md"
    assert verify_skill.is_file(), ".agents/skills/verify-chatvault-mcp/SKILL.md missing"
    assert not (PROJECT_ROOT / ".agents" / "skills" / "verify-wechat-mcp").exists(), "legacy verify-wechat-mcp should be removed"

    content = setup_skill.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", content, re.DOTALL)
    assert m is not None, "chatvault-mcp-setup SKILL.md must begin with YAML frontmatter"
    frontmatter = m.group(1)

    name_match = re.search(r"^name:\s*(.+)$", frontmatter, re.MULTILINE)
    desc_match = re.search(r"^description:\s*(.+)$", frontmatter, re.MULTILINE)
    assert name_match and name_match.group(1).strip() == "chatvault-mcp-setup"
    assert desc_match and 20 <= len(desc_match.group(1).strip()) <= 1024

    for required_term in (
        "chatvault-mcp doctor --json",
        "chatvault-mcp setup --json",
        "--demo",
        "--shadow-bootstrap",
        "import-zip",
        "--discover-external",
        "NSWindowSharingNone",
        "ilink",
        "stage",
        "send",
        "non_allowlist",
        "excluded_contacts",
        "chatvault-mcp setup --verify --json",
        "chatvault-mcp send-queue review",
        "bot_token",
    ):
        assert required_term in content, f"Onboarding skill missing required coverage: {required_term}"

    assert not re.search(r"/(?:Users|home)/[A-Za-z0-9_.-]+", content)

    readme_en = (PROJECT_ROOT / "README_EN.md").read_text(encoding="utf-8")
    readme_cn = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    assert "skills/chatvault-mcp-setup/SKILL.md" in readme_en
    assert "skills/chatvault-mcp-setup/SKILL.md" in readme_cn
    assert "npx skills add Popcornnnnnnnn/chatvault-mcp" in readme_en
    assert "npx skills add Popcornnnnnnnn/chatvault-mcp" in readme_cn
