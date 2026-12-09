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

"""Isolated local synthetic WeChat 4.x sandbox for zero-risk onboarding (`--demo`)."""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import time
from typing import Any, Dict, List, Optional
import zlib

from Crypto.Cipher import AES

from wechat_mcp.config import Config, get_user_home
from wechat_mcp.db import media_crypto
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.private_files import private_output
from wechat_mcp.watcher.recall import RecallArchive

_DEMO_MARKER = ".demo-ready.json"
_DEMO_UIN = "123456789"
_DEMO_BASE_WXID = "wxid_test_self"
_DEMO_ACCT_WXID = f"{_DEMO_BASE_WXID}_de30"
_DEMO_SUBPATHS = (
    "Documents",
    "decrypted",
    "decoded_images",
    "decoded_audio",
    "media_export",
    "runtime",
    "keys.json",
    _DEMO_MARKER,
)


@dataclass
class DemoWorkspace:
    """Paths and pre-seeded metadata for a local synthetic WeChat sandbox."""

    root_dir: Path
    account_dir: Path
    db_dir: Path
    decrypted_dir: Path
    decoded_image_dir: Path
    audio_export_dir: Path
    media_export_dir: Path
    runtime_dir: Path
    wxid: str
    sessions: List[str]
    sample_ids: Dict[str, str]
    config: Config
    summary: Dict[str, Any]


def default_demo_dir() -> Path:
    """Return the default private location for the local demo sandbox."""
    return get_user_home() / ".local/share/wechat-mcp/demo"


def _md5_table(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def _make_demo_png(width: int = 64, height: int = 64) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            raw_rows.extend(((x * 4) & 0xFF, (y * 4) & 0xFF, 160))
    idat = zlib.compress(bytes(raw_rows), level=0)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", idat) + _png_chunk(b"IEND", b"")


def _encode_demo_v2_dat(plain: bytes, uin: str, base_wxid: str, xor_size: int = 256) -> bytes:
    key_hex16 = hashlib.md5(f"{uin}{base_wxid}".encode("utf-8")).hexdigest()[:16]
    aes_key = key_hex16.encode("latin-1")
    xor_key = int(uin) & 0xFF

    aes_size = min(1024, len(plain))
    actual_xor = min(xor_size, max(0, len(plain) - aes_size))
    head = plain[:aes_size]
    pad_len = 16 - (len(head) % 16)
    enc_head = AES.new(aes_key, AES.MODE_ECB).encrypt(head + bytes([pad_len]) * pad_len)
    mid = plain[aes_size : len(plain) - actual_xor] if actual_xor else plain[aes_size:]
    enc_tail = bytes(b ^ xor_key for b in plain[len(plain) - actual_xor :]) if actual_xor else b""
    header = media_crypto.V2_MAGIC + struct.pack("<II", aes_size, actual_xor) + b"\x01"
    return header + enc_head + mid + enc_tail


def _make_demo_silk() -> tuple[bytes, bool]:
    """Generate a real SILK v3 stream when pilk is installed, else a stub header."""
    if media_crypto.pilk is None:
        return b"\x02#!SILK_V3" + (b"\x00" * 64), False

    with tempfile.TemporaryDirectory() as td:
        pcm = Path(td) / "demo.pcm"
        silk = Path(td) / "demo.silk"
        samples = [int(9000 * math.sin(2 * math.pi * 440 * i / 16000)) for i in range(3200)]
        pcm.write_bytes(struct.pack("<" + "h" * len(samples), *samples))
        media_crypto.pilk.encode(str(pcm), str(silk), pcm_rate=16000, tencent=True)
        return silk.read_bytes(), True


def _mkdir_private(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)


def _build_demo_config(base: Path) -> Config:
    acct_dir = base / "Documents" / "xwechat_files" / _DEMO_ACCT_WXID
    db_dir = acct_dir / "db_storage"
    dec_dir = base / "decrypted"
    return Config(
        db_dir=db_dir,
        wechat_base_dir=acct_dir,
        keys_file=base / "keys.json",
        decrypted_dir=dec_dir,
        decoded_image_dir=base / "decoded_images",
        runtime_dir=base / "runtime",
        wxid=_DEMO_ACCT_WXID,
        recall_archive_path=dec_dir / "recall-archive.sqlite",
        media_export_dir=base / "media_export",
        audio_export_dir=base / "decoded_audio",
    )


def _unlink_sqlite_with_sidecars(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = db_path if not suffix else db_path.with_name(db_path.name + suffix)
        if p.exists() or p.is_symlink():
            p.unlink()


def _remove_demo_subpaths(base: Path) -> None:
    for rel in _DEMO_SUBPATHS:
        target = base / rel
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.is_dir():
            shutil.rmtree(target)


def _seed_sqlite_files(base: Path) -> Dict[str, Any]:
    docs_root = base / "Documents"
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    acct_dir = docs_root / "xwechat_files" / _DEMO_ACCT_WXID
    db_dir = acct_dir / "db_storage"
    dec_dir = base / "decrypted"

    for d in (
        base,
        docs_root,
        kv_dir,
        acct_dir,
        db_dir,
        dec_dir,
        dec_dir / "contact",
        dec_dir / "session",
        dec_dir / "message",
        dec_dir / "hardlink",
        dec_dir / "favorite",
        dec_dir / "sns",
        base / "decoded_images",
        base / "decoded_audio",
        base / "media_export",
        base / "runtime",
    ):
        _mkdir_private(d)

    for rel_db in (
        "contact/contact.db",
        "session/session.db",
        "message/message_0.db",
        "hardlink/hardlink.db",
        "message/media_0.db",
        "favorite/favorite.db",
        "sns/sns.db",
        "recall-archive.sqlite",
        "multimodal-index.sqlite",
    ):
        _unlink_sqlite_with_sidecars(dec_dir / rel_db)

    # Plant kvcomm statistic file so offline V2 DAT derivation resolves and verifies naturally
    stat_file = kv_dir / f"key_{_DEMO_UIN}_0.statistic"
    stat_file.write_bytes(b"\x00")
    stat_file.chmod(0o600)

    now = int(time.time())
    session_alice = "wxid_alice"
    session_bob = "wxid_bob"
    session_group = "demo_team@chatroom"
    sessions = [session_alice, session_group, session_bob]

    # 1. Plant V2 encrypted PNG image in account container
    chat_md5 = hashlib.md5(session_alice.encode("utf-8")).hexdigest()
    ym = "2026-12"
    img_dir = acct_dir / "msg" / "attach" / chat_md5 / ym / "Img"
    _mkdir_private(img_dir)

    plain_png = _make_demo_png(64, 64)
    v2_bytes = _encode_demo_v2_dat(plain_png, _DEMO_UIN, _DEMO_BASE_WXID)
    img_md5 = hashlib.md5(v2_bytes).hexdigest()
    dat_path = img_dir / f"{img_md5}_h.dat"
    dat_path.write_bytes(v2_bytes)
    dat_path.chmod(0o600)

    silk_bytes, silk_playable = _make_demo_silk()

    # 2. contact.db
    with contextlib.closing(sqlite3.connect(dec_dir / "contact" / "contact.db")) as cdb:
        cdb.execute(
            """
            CREATE TABLE contact(
                id INTEGER PRIMARY KEY,
                username TEXT,
                local_type INTEGER,
                alias TEXT,
                remark TEXT,
                nick_name TEXT,
                big_head_url TEXT,
                small_head_url TEXT
            );
            """
        )
        cdb.execute("CREATE INDEX contact_localType ON contact(local_type);")
        cdb.execute(
            "CREATE TABLE chat_room(id INTEGER PRIMARY KEY, username TEXT, owner TEXT, ext_buffer BLOB);"
        )
        cdb.execute(
            "CREATE TABLE chatroom_member(room_id INTEGER, member_id INTEGER, CONSTRAINT room_member UNIQUE(room_id, member_id));"
        )
        cdb.execute("CREATE TABLE name2id(username TEXT PRIMARY KEY);")

        users = [
            (_DEMO_ACCT_WXID, 1, "demo_me", "", "Demo User"),
            (session_alice, 1, "alice_pm", "Alice Chen (PM)", "Alice"),
            (session_bob, 1, "bob_eng", "Bob Lin (Eng)", "Bob"),
            (session_group, 2, "", "", "Launch Squad / 发布冲刺群"),
        ]
        for uid, (uname, ltype, alias, remark, nick) in enumerate(users, start=1):
            cdb.execute("INSERT INTO name2id(rowid, username) VALUES(?, ?)", (uid, uname))
            cdb.execute(
                "INSERT INTO contact(id, username, local_type, alias, remark, nick_name, big_head_url, small_head_url) "
                "VALUES(?, ?, ?, ?, ?, ?, '', '')",
                (uid, uname, ltype, alias, remark, nick),
            )
        cdb.execute("INSERT INTO chat_room(id, username, owner, ext_buffer) VALUES(4, ?, ?, NULL)", (session_group, session_alice))
        for member_id in (1, 2, 3):
            cdb.execute("INSERT INTO chatroom_member(room_id, member_id) VALUES(4, ?)", (member_id,))
        cdb.commit()

    # 3. session.db
    with contextlib.closing(sqlite3.connect(dec_dir / "session" / "session.db")) as sdb:
        sdb.execute(
            """
            CREATE TABLE SessionTable(
                username TEXT PRIMARY KEY,
                type INTEGER,
                unread_count INTEGER,
                summary TEXT,
                last_timestamp INTEGER,
                last_msg_locald_id INTEGER,
                last_msg_type INTEGER,
                last_msg_sub_type INTEGER,
                last_msg_sender TEXT
            );
            """
        )
        sdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY);")
        session_rows = [
            (session_alice, 1, 1, "明天下午三点在 Coffee Lab 过一遍 v1.0 发布清单", now - 300, 3, 1, 0, session_alice),
            (session_group, 2, 0, "Benchmark passed with zero regressions", now - 900, 3, 1, 0, session_bob),
            (session_bob, 1, 0, "Homebrew bottle build finished green", now - 1800, 1, 1, 0, session_bob),
        ]
        for row in session_rows:
            sdb.execute("INSERT INTO SessionTable VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
            sdb.execute("INSERT INTO Name2Id VALUES(?)", (row[0],))
        sdb.commit()

    # 4. message_0.db
    with contextlib.closing(sqlite3.connect(dec_dir / "message" / "message_0.db")) as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INT);")
        mdb.execute("INSERT INTO TimeStamp VALUES(?);", (now - 86400,))
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        for idx, sess in enumerate(sessions, start=1):
            mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES(?, ?, 0);", (idx, sess))
            tname = _md5_table(sess)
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

        alice_tbl = _md5_table(session_alice)
        alice_msgs = [
            (1, 5000, 1, 1, 2, now - 3600, 2, "", "明天下午三点在 Coffee Lab 过一遍 v1.0 发布清单，我发你最新设计稿。", None, 0, 0),
            (2, 5001, 3, 2, 2, now - 3200, 2, "", f'<msg><img md5="{img_md5}" length="{len(v2_bytes)}" hdlength="{len(v2_bytes)}" /></msg>', None, 0, 0),
            (3, 5002, 34, 3, 2, now - 2800, 2, "", '<msg><voicemsg voicelength="200" length="348" /></msg>', None, 0, 0),
            (4, 5004, 1, 4, 1, now - 2400, 2, "", "Sounds good — I'll bring the release checklist.", None, 0, 0),
        ]
        mdb.executemany(f'INSERT INTO "{alice_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);', alice_msgs)

        grp_tbl = _md5_table(session_group)
        grp_msgs = [
            (1, 5101, 1, 1, 2, now - 7200, 2, "", "下周三前完成发布验收，大家把问题列在这里。", None, 0, 0),
            (2, 5102, 1, 2, 3, now - 5400, 2, "", "Benchmark passed with zero regressions.", None, 0, 0),
            (3, 5103, 49, 3, 2, now - 4000, 2, "", '<msg><appmsg><title>v1.0 Launch Readiness Checklist</title><des>Final QA and release verification steps</des><type>5</type><url>https://example.com/launch-checklist</url></appmsg></msg>', None, 0, 0),
        ]
        mdb.executemany(f'INSERT INTO "{grp_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);', grp_msgs)

        bob_tbl = _md5_table(session_bob)
        mdb.execute(
            f'INSERT INTO "{bob_tbl}" VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);',
            (1, 5201, 1, 1, 3, now - 1800, 2, "", "Homebrew bottle build finished green; doctor reports OK.", None, 0, 0),
        )
        mdb.commit()

    # 5. hardlink.db + media_0.db
    with contextlib.closing(sqlite3.connect(dec_dir / "hardlink" / "hardlink.db")) as hdb:
        hdb.execute("CREATE TABLE dir2id(username TEXT PRIMARY KEY);")
        hdb.execute("INSERT INTO dir2id(rowid, username) VALUES(1, ?), (2, ?);", (chat_md5, ym))
        hdb.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        hdb.execute("INSERT INTO image_hardlink_info_v4 VALUES(?, ?, ?, 1, 2, 2);", (img_md5, dat_path.name, len(v2_bytes)))
        hdb.execute("CREATE TABLE file_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        hdb.execute("CREATE TABLE video_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        hdb.commit()

    with contextlib.closing(sqlite3.connect(dec_dir / "message" / "media_0.db")) as vdb:
        vdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY);")
        vdb.execute("INSERT INTO Name2Id(rowid, user_name) VALUES(1, ?);", (session_alice,))
        vdb.execute("CREATE TABLE VoiceInfo(chat_name_id INT, create_time INT, local_id INT, svr_id INT, voice_data BLOB, data_index TEXT DEFAULT '0');")
        vdb.execute("INSERT INTO VoiceInfo VALUES(1, ?, 3, 5002, ?, '0');", (now - 2800, silk_bytes))
        vdb.commit()

    # 6. favorite.db
    with contextlib.closing(sqlite3.connect(dec_dir / "favorite" / "favorite.db")) as fdb:
        fdb.execute(
            """
            CREATE TABLE fav_db_item(
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                type INTEGER,
                update_time INTEGER,
                content TEXT,
                source_id TEXT,
                fromusr TEXT,
                realchatname TEXT,
                star INTEGER
            );
            """
        )
        fdb.execute("CREATE TABLE fav_tag_db_item(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, name TEXT, seq INTEGER);")
        fdb.execute("CREATE TABLE fav_bind_tag_db_item(tag_local_id INTEGER, tag_server_id INTEGER, fav_local_id INTEGER, fav_server_id INTEGER, op_code INTEGER);")
        link_xml = (
            "<favitem type='5'>"
            "<title>Launch Readiness Checklist</title>"
            "<desc>macOS permissions, Homebrew bottle, and release QA steps</desc>"
            "<link>https://example.com/launch-checklist</link>"
            "<fromusr>wxid_alice</fromusr>"
            "<taglist><tag>work</tag></taglist>"
            "</favitem>"
        )
        loc_xml = (
            "<favitem type='6'>"
            "<locitem><poiname>Coffee Lab</poiname><label>100 Demo Plaza</label></locitem>"
            "<fromusr>wxid_alice</fromusr>"
            "</favitem>"
        )
        fdb.execute("INSERT INTO fav_db_item VALUES(1, 9001, 5, ?, ?, 'demo_src1', 'wxid_alice', '', 1);", (now - 5000, link_xml))
        fdb.execute("INSERT INTO fav_db_item VALUES(2, 9002, 6, ?, ?, 'demo_src2', 'wxid_alice', '', 0);", (now - 4500, loc_xml))
        fdb.execute("INSERT INTO fav_tag_db_item VALUES(1, 701, 'work', 1);")
        fdb.execute("INSERT INTO fav_bind_tag_db_item VALUES(1, 701, 1, 9001, 1);")
        fdb.commit()

    # 7. sns.db
    moments_xml = (
        "<SnsDataItem><TimelineObject>"
        f"<id>8001</id><username>{session_alice}</username><createTime>{now - 6000}</createTime>"
        "<contentDesc>Finished the v1.0 dry run — coffee time!</contentDesc>"
        "<location latitude='0' longitude='0'/>"
        "<ContentObject><type>1</type></ContentObject>"
        f"</TimelineObject><LocalExtraInfo><tid>8001</tid><nickname>Alice</nickname></LocalExtraInfo></SnsDataItem>"
    )
    with contextlib.closing(sqlite3.connect(dec_dir / "sns" / "sns.db")) as sndb:
        sndb.execute("CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT);")
        sndb.execute("INSERT INTO SnsTimeLine VALUES(8001, ?, ?, '');", (session_alice, moments_xml))
        sndb.commit()

    # 8. RecallArchive + Multimodal FTS5 index
    archive = RecallArchive(dec_dir, archive_path=dec_dir / "recall-archive.sqlite")
    archive._persist_recall(
        {
            "server_id": 5099,
            "session": session_alice,
            "sender": "Alice Chen (PM)",
            "sender_wxid": session_alice,
            "content": "Actually let's move the launch review from Thursday to Wednesday afternoon.",
            "recalled_at": now - 1500,
            "created_at": now - 1600,
            "detected_at": now - 1500,
            "source": "diff",
            "seq": 10,
        }
    )

    fav_stats = MultimodalIndex(dec_dir).index_favorites(FavoritesReader(dec_dir))

    for db_file in dec_dir.rglob("*.db"):
        db_file.chmod(0o600)

    return {
        "sessions": sessions,
        "sample_ids": {
            "image_session": session_alice,
            "image_server_id": "5001",
            "voice_session": session_alice,
            "voice_server_id": "5002",
        },
        "v2_image_md5": img_md5,
        "silk_playable": silk_playable,
        "favorites_indexed": fav_stats.get("indexed", 0),
        "recalls": 1,
        "moments": 1,
    }


def _assert_no_symlink_subpaths(base: Path) -> None:
    for rel in _DEMO_SUBPATHS:
        target = base / rel
        if target.is_symlink():
            raise ValueError(f"Refusing to traverse symlinked demo subpath: {target}")


def create_demo_workspace(
    root_dir: Optional[Path | str] = None,
    *,
    force: bool = False,
) -> DemoWorkspace:
    """Create or reuse an isolated synthetic WeChat sandbox under *root_dir*."""
    raw_base = Path(root_dir).expanduser() if root_dir else default_demo_dir()
    if raw_base.is_symlink():
        raise ValueError(f"Refusing to use symlinked demo directory: {raw_base}")
    if raw_base.exists() and not raw_base.is_dir():
        raise ValueError(f"Demo path exists and is not a directory: {raw_base}")
    base = raw_base.resolve()
    marker_path = base / _DEMO_MARKER

    if force and base.exists():
        if not marker_path.is_file():
            raise ValueError(f"Refusing to reset non-demo directory without {_DEMO_MARKER}: {base}")
        _remove_demo_subpaths(base)

    if base.exists():
        _assert_no_symlink_subpaths(base)

    cfg = _build_demo_config(base)
    if marker_path.is_file() and cfg.decrypted_dir.is_dir():
        try:
            meta = json.loads(marker_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                return DemoWorkspace(
                    root_dir=base,
                    account_dir=cfg.wechat_base_dir,
                    db_dir=cfg.db_dir,
                    decrypted_dir=cfg.decrypted_dir,
                    decoded_image_dir=cfg.decoded_image_dir,
                    audio_export_dir=cfg.audio_export_dir or base / "decoded_audio",
                    media_export_dir=cfg.media_export_dir or base / "media_export",
                    runtime_dir=cfg.runtime_dir,
                    wxid=cfg.wxid,
                    sessions=list(meta.get("sessions", [])),
                    sample_ids=dict(meta.get("sample_ids", {})),
                    config=cfg,
                    summary=meta,
                )
        except (OSError, ValueError):
            pass

    meta = _seed_sqlite_files(base)
    payload = {
        "schema": "wechat.core.demo.v1",
        "wxid": _DEMO_ACCT_WXID,
        **meta,
    }
    with private_output(marker_path, "w") as out:
        json.dump(payload, out, indent=2)

    return DemoWorkspace(
        root_dir=base,
        account_dir=cfg.wechat_base_dir,
        db_dir=cfg.db_dir,
        decrypted_dir=cfg.decrypted_dir,
        decoded_image_dir=cfg.decoded_image_dir,
        audio_export_dir=cfg.audio_export_dir or base / "decoded_audio",
        media_export_dir=cfg.media_export_dir or base / "media_export",
        runtime_dir=cfg.runtime_dir,
        wxid=cfg.wxid,
        sessions=list(meta["sessions"]),
        sample_ids=dict(meta["sample_ids"]),
        config=cfg,
        summary=payload,
    )


def clean_demo_workspace(root_dir: Optional[Path | str] = None) -> bool:
    """Safely remove a created demo sandbox without touching unrelated folders."""
    raw_base = Path(root_dir).expanduser() if root_dir else default_demo_dir()
    if raw_base.is_symlink():
        raise ValueError(f"Refusing to remove symlinked directory: {raw_base}")
    if not raw_base.exists():
        return False
    base = raw_base.resolve()
    marker = base / _DEMO_MARKER
    if not marker.is_file():
        raise ValueError(f"Refusing to remove directory without {_DEMO_MARKER}: {base}")
    _remove_demo_subpaths(base)
    if base.exists() and not any(base.iterdir()):
        base.rmdir()
    return True
