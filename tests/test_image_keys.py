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

"""Unit tests for offline WeChat 4.1+ V2 DAT image AES/XOR key derivation."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import struct

from Crypto.Cipher import AES

from wechat_mcp.crypto.image_keys import derive_v2_image_keys, verify_v2_image_aes_key
from wechat_mcp.db import media_crypto
from wechat_mcp.db.media import MediaManager
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table


def _make_jpeg(width: int = 640, height: int = 480, body_size: int = 1600) -> bytes:
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", height, width) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof0 + (b"\x55" * body_size) + b"\xff\xd9"


def _encode_v2_dat(plain: bytes, aes_key: bytes, xor_key: int, xor_size: int = 256) -> bytes:
    aes_size = min(1024, len(plain))
    head = plain[:aes_size]
    pad_len = 16 - (len(head) % 16)
    enc_head = AES.new(aes_key, AES.MODE_ECB).encrypt(head + bytes([pad_len]) * pad_len)
    mid = plain[aes_size : len(plain) - xor_size]
    tail = plain[len(plain) - xor_size :]
    enc_tail = bytes(b ^ xor_key for b in tail)
    header = media_crypto.V2_MAGIC + struct.pack("<II", aes_size, xor_size) + b"\x01"
    return header + enc_head + mid + enc_tail


def test_derive_v2_image_keys_from_kvcomm_and_auto_decode_media(tmp_path: Path):
    """Offline kvcomm+wxid derivation verifies V2 keys and feeds MediaManager automatically."""
    docs_root = tmp_path / "Documents"
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    kv_dir.mkdir(parents=True)

    uin = "123456789"
    base_wxid = "wxid_synthetic"
    acct_dir = docs_root / "xwechat_files" / f"{base_wxid}_ab12"
    db_dir = acct_dir / "db_storage"
    msg_dir = db_dir / "message"
    hl_dir = db_dir / "hardlink"
    msg_dir.mkdir(parents=True)
    hl_dir.mkdir(parents=True)

    # Plant kvcomm statistic file matching real WeChat 4.x layout
    (kv_dir / f"key_{uin}_1700000000.statistic").write_bytes(b"\x00")

    expected_hex16 = hashlib.md5(f"{uin}{base_wxid}".encode("utf-8")).hexdigest()[:16]
    aes_key_bytes = expected_hex16.encode("latin-1")
    expected_xor = int(uin) & 0xFF

    session = "wxid_alice"
    chat_md5 = hashlib.md5(session.encode("utf-8")).hexdigest()
    ym = "2026-12"
    img_dir = acct_dir / "msg" / "attach" / chat_md5 / ym / "Img"
    img_dir.mkdir(parents=True)

    plain_jpg = _make_jpeg(320, 240)
    v2_bytes = _encode_v2_dat(plain_jpg, aes_key_bytes, xor_key=expected_xor)
    img_md5 = hashlib.md5(v2_bytes).hexdigest()
    dat_path = img_dir / f"{img_md5}_h.dat"
    dat_path.write_bytes(v2_bytes)

    derived = derive_v2_image_keys(acct_dir)
    assert derived is not None
    assert derived["image_aes_key"] == expected_hex16
    assert derived["image_xor_key"] == expected_xor
    assert derived["verified_samples"] >= 1
    assert verify_v2_image_aes_key(v2_bytes, expected_hex16) is True
    assert verify_v2_image_aes_key(v2_bytes, "0000000000000000") is False

    # Build minimal hardlink + message DBs and verify MediaManager decodes without manual AES key
    with sqlite3.connect(hl_dir / "hardlink.db") as hdb:
        hdb.execute("CREATE TABLE dir2id(username TEXT PRIMARY KEY);")
        hdb.execute("INSERT INTO dir2id(rowid, username) VALUES (1, ?), (2, ?);", (chat_md5, ym))
        hdb.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        hdb.execute("INSERT INTO image_hardlink_info_v4 VALUES (?, ?, ?, 1, 2, 2);", (img_md5, dat_path.name, len(v2_bytes)))
        hdb.commit()

    tname = md5_table(session)
    with sqlite3.connect(msg_dir / "message_0.db") as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INT);")
        mdb.execute("INSERT INTO TimeStamp VALUES(1700000000);")
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES (1, ?, 0);", (session,))
        mdb.execute(
            f'CREATE TABLE "{tname}"(local_id INT, server_id INT, local_type INT, sort_seq INT, '
            "real_sender_id INT, create_time INT, status INT, source TEXT, message_content TEXT, "
            "compress_content TEXT, WCDB_CT_message_content INT, WCDB_CT_source INT);"
        )
        img_xml = f'<msg><img md5="{img_md5}" length="{len(v2_bytes)}" hdlength="{len(v2_bytes)}" /></msg>'
        mdb.execute(f'INSERT INTO "{tname}" VALUES(1, 501, 3, 1, 1, 1700000100, 3, "", ?, NULL, 0, 0);', (img_xml,))
        mdb.commit()

    mgr = MediaManager(
        reader=HistoryReader(db_dir),
        wechat_base_dir=acct_dir,
        decoded_image_dir=tmp_path / "decoded_images",
    )
    res = mgr.derive_image("default", session, "501")
    assert res["format"] == "JPEG"
    assert res["source_container"] == "dat_v2"
    assert Path(res["image_path"]).read_bytes() == plain_jpg


def test_derive_v2_image_keys_missing_or_wrong_uin(tmp_path: Path):
    """Returns None cleanly when V2 DAT samples or matching uin files are absent."""
    docs_root = tmp_path / "Documents"
    acct_dir = docs_root / "xwechat_files" / "wxid_nobody"
    (acct_dir / "msg" / "attach").mkdir(parents=True)
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    kv_dir.mkdir(parents=True)
    (kv_dir / "key_999999_0.statistic").write_bytes(b"\x00")

    assert derive_v2_image_keys(acct_dir) is None

    # Wrong uin against a V2 sample yields None instead of returning unverified keys
    aes_bytes = hashlib.md5(b"111wxid_nobody").hexdigest()[:16].encode("latin-1")
    v2_bytes = _encode_v2_dat(_make_jpeg(), aes_bytes, xor_key=0x11)
    (acct_dir / "msg" / "attach" / "sample.dat").write_bytes(v2_bytes)
    assert derive_v2_image_keys(acct_dir) is None


def test_wxgf_tail_xor_uses_kvcomm_uin_when_trailer_unknown(tmp_path: Path):
    """When V2 image head is WXGF, derive_v2_image_keys still falls back to uin & 0xff XOR."""
    docs_root = tmp_path / "Documents"
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    kv_dir.mkdir(parents=True)
    uin = "305419896"  # 0x12345678 -> low byte 0x78
    base_wxid = "wxid_wxgfuser"
    acct_dir = docs_root / "xwechat_files" / base_wxid
    (acct_dir / "msg" / "attach").mkdir(parents=True)
    (kv_dir / f"key_{uin}_0.statistic").write_bytes(b"\x00")

    expected_hex16 = hashlib.md5(f"{uin}{base_wxid}".encode("utf-8")).hexdigest()[:16]
    wxgf_plain = b"wxgf\x13\x00\x02\x03" + (b"\x44" * 1600)
    v2_wxgf = _encode_v2_dat(wxgf_plain, expected_hex16.encode("latin-1"), xor_key=0x78)
    (acct_dir / "msg" / "attach" / "wxgf_sample.dat").write_bytes(v2_wxgf)

    derived = derive_v2_image_keys(acct_dir)
    assert derived is not None
    assert derived["image_aes_key"] == expected_hex16
    assert derived["image_xor_key"] == (int(uin) & 0xFF)
    assert derived["xor_key_source"] == "uin_low_byte"


def _encode_v1_dat(plain: bytes, xor_key: int = 0x5A, xor_size: int = 128) -> bytes:
    aes_size = min(1024, len(plain))
    head = plain[:aes_size]
    pad_len = 16 - (len(head) % 16)
    enc_head = AES.new(media_crypto.V1_AES_KEY, AES.MODE_ECB).encrypt(head + bytes([pad_len]) * pad_len)
    mid = plain[aes_size : len(plain) - xor_size]
    enc_tail = bytes(b ^ xor_key for b in plain[len(plain) - xor_size :])
    header = media_crypto.V1_MAGIC + struct.pack("<II", aes_size, xor_size) + b"\x01"
    return header + enc_head + mid + enc_tail


def test_mixed_v2_v1_legacy_xor_and_plain_container_decode(tmp_path: Path):
    """Auto-derived V2 keys never break V1 DAT, legacy XOR DAT, or plain images in one account."""
    docs_root = tmp_path / "Documents"
    kv_dir = docs_root / "app_data" / "net" / "kvcomm"
    kv_dir.mkdir(parents=True)
    uin = "22334455"
    base_wxid = "wxid_test_mixed"
    acct_dir = docs_root / "xwechat_files" / f"{base_wxid}_c0de"
    db_dir = acct_dir / "db_storage"
    msg_dir = db_dir / "message"
    hl_dir = db_dir / "hardlink"
    msg_dir.mkdir(parents=True)
    hl_dir.mkdir(parents=True)
    (kv_dir / f"key_{uin}_0.statistic").write_bytes(b"\x00")

    v2_aes_hex16 = hashlib.md5(f"{uin}{base_wxid}".encode("utf-8")).hexdigest()[:16]
    session = "wxid_alice"
    chat_md5 = hashlib.md5(session.encode("utf-8")).hexdigest()
    ym = "2026-12"
    img_dir = acct_dir / "msg" / "attach" / chat_md5 / ym / "Img"
    img_dir.mkdir(parents=True)

    plain_jpg = _make_jpeg(320, 240)
    samples = {
        701: (img_dir / "v2.dat", _encode_v2_dat(plain_jpg, v2_aes_hex16.encode("latin-1"), xor_key=int(uin) & 0xFF), "dat_v2"),
        702: (img_dir / "v1.dat", _encode_v1_dat(plain_jpg, xor_key=0x4B), "dat_v1"),
        703: (img_dir / "xor.dat", bytes(b ^ 0x3A for b in plain_jpg), "dat_xor"),
        704: (img_dir / "plain.dat", plain_jpg, "plain"),
    }
    for _sid, (path, raw, _kind) in samples.items():
        path.write_bytes(raw)

    # Even direct decode_dat_bytes with V2 keys must keep V1 and legacy XOR working
    assert media_crypto.decode_dat_bytes(samples[702][1], aes_key=v2_aes_hex16, xor_key=0x99)[0] == plain_jpg
    assert media_crypto.decode_dat_bytes(samples[703][1], aes_key=v2_aes_hex16, xor_key=0x99)[0] == plain_jpg

    with sqlite3.connect(hl_dir / "hardlink.db") as hdb:
        hdb.execute("CREATE TABLE dir2id(username TEXT PRIMARY KEY);")
        hdb.execute("INSERT INTO dir2id(rowid, username) VALUES (1, ?), (2, ?);", (chat_md5, ym))
        hdb.execute("CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);")
        for _sid, (path, raw, _kind) in samples.items():
            hdb.execute(
                "INSERT INTO image_hardlink_info_v4 VALUES (?, ?, ?, 1, 2, 2);",
                (hashlib.md5(raw).hexdigest(), path.name, len(raw)),
            )
        hdb.commit()

    tname = md5_table(session)
    with sqlite3.connect(msg_dir / "message_0.db") as mdb:
        mdb.execute("CREATE TABLE TimeStamp(timestamp INT);")
        mdb.execute("INSERT INTO TimeStamp VALUES(1700000000);")
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name, is_session) VALUES (1, ?, 0);", (session,))
        mdb.execute(
            f'CREATE TABLE "{tname}"(local_id INT, server_id INT, local_type INT, sort_seq INT, '
            "real_sender_id INT, create_time INT, status INT, source TEXT, message_content TEXT, "
            "compress_content TEXT, WCDB_CT_message_content INT, WCDB_CT_source INT);"
        )
        for idx, (sid, (_path, raw, _kind)) in enumerate(samples.items(), 1):
            md5_hex = hashlib.md5(raw).hexdigest()
            xml = f'<msg><img md5="{md5_hex}" length="{len(raw)}" hdlength="{len(raw)}" /></msg>'
            mdb.execute(f'INSERT INTO "{tname}" VALUES(?, ?, 3, ?, 1, 1700000100, 3, "", ?, NULL, 0, 0);', (idx, sid, idx, xml))
        mdb.commit()

    mgr = MediaManager(
        reader=HistoryReader(db_dir),
        wechat_base_dir=acct_dir,
        decoded_image_dir=tmp_path / "decoded_images",
    )
    for sid, (_path, _raw, expected_kind) in samples.items():
        res = mgr.derive_image("default", session, str(sid))
        assert res["source_container"] == expected_kind
        assert Path(res["image_path"]).read_bytes() == plain_jpg
