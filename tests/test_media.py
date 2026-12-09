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

"""Tests for local chat media crypto (V1/V2/XOR DAT + SILK->WAV) and MediaManager."""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import wave
import zipfile

from Crypto.Cipher import AES
try:
    import pilk
except ImportError:  # pragma: no cover - optional [media] extra
    pilk = None  # type: ignore[assignment]
import pytest

from wechat_mcp.db import media_crypto
from wechat_mcp.db.media import MediaManager, prepare_inline_image
from wechat_mcp.db.media_crypto import MediaDecodeError
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table


def _make_png(width: int = 320, height: int = 240, body_size: int = 2048) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"
    payload = b"IDAT" + (b"\x42" * body_size)
    idat_chunk = struct.pack(">I", len(payload) - 4) + payload + b"\x00\x00\x00\x00"
    iend = b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"
    return b"\x89PNG\r\n\x1a\n" + ihdr_chunk + idat_chunk + iend


def _make_jpeg(width: int = 640, height: int = 480, body_size: int = 2048) -> bytes:
    # SOI + APP0 (16 bytes) + SOF0 (width x height) + body + EOI
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0\x00\x0b\x08" + struct.pack(">HH", height, width) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof0 + (b"\x55" * body_size) + b"\xff\xd9"


def _encode_v_dat(
    plain: bytes,
    magic: bytes,
    aes_key: bytes,
    aes_size: int = 1024,
    xor_size: int = 512,
    xor_key: int = 0xE5,
) -> bytes:
    head = plain[:aes_size]
    pad_len = 16 - (len(head) % 16)
    padded_head = head + bytes([pad_len]) * pad_len
    enc_head = AES.new(aes_key, AES.MODE_ECB).encrypt(padded_head)

    if xor_size > 0:
        mid = plain[aes_size : len(plain) - xor_size]
        tail = plain[len(plain) - xor_size :]
        enc_tail = bytes(b ^ xor_key for b in tail)
    else:
        mid = plain[aes_size:]
        enc_tail = b""

    header = magic + struct.pack("<II", aes_size, xor_size) + b"\x01"
    return header + enc_head + mid + enc_tail


def test_parse_image_dimensions_for_supported_formats():
    png = _make_png(800, 600, body_size=64)
    assert media_crypto.parse_image_format_and_dimensions(png) == ("PNG", 800, 600)

    jpg = _make_jpeg(1280, 720, body_size=64)
    assert media_crypto.parse_image_format_and_dimensions(jpg) == ("JPEG", 1280, 720)

    gif = b"GIF89a" + struct.pack("<HH", 120, 90) + b"\x00\x00\x00\x3b"
    assert media_crypto.parse_image_format_and_dimensions(gif) == ("GIF", 120, 90)

    bmp = b"BM" + b"\x00" * 16 + struct.pack("<ii", 64, -32) + b"\x00" * 16
    assert media_crypto.parse_image_format_and_dimensions(bmp) == ("BMP", 64, 32)


def test_decode_dat_plain_legacy_xor_v1_and_v2():
    jpg = _make_jpeg(640, 480, body_size=2048)
    decoded_plain, kind = media_crypto.decode_dat_bytes(jpg)
    assert kind == "plain"
    assert decoded_plain == jpg

    legacy_xor = bytes(b ^ 0x3A for b in jpg)
    decoded_xor, kind = media_crypto.decode_dat_bytes(legacy_xor)
    assert kind == "dat_xor"
    assert decoded_xor == jpg

    v1 = _encode_v_dat(jpg, media_crypto.V1_MAGIC, media_crypto.V1_AES_KEY, xor_key=0x4B)
    decoded_v1, kind = media_crypto.decode_dat_bytes(v1)
    assert kind == "dat_v1"
    assert decoded_v1 == jpg

    aes_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    png = _make_png(400, 300, body_size=2048)
    v2 = _encode_v_dat(png, media_crypto.V2_MAGIC, aes_key, xor_key=0xE5)
    decoded_v2, kind = media_crypto.decode_dat_bytes(v2, aes_key=aes_key.hex())
    assert kind == "dat_v2"
    assert decoded_v2 == png


def test_decode_dat_v2_missing_or_wrong_key_never_leaks_secret():
    aes_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    wrong_hex = "ffffffffffffffffffffffffffffffff"
    jpg = _make_jpeg(320, 240, body_size=2048)
    v2 = _encode_v_dat(jpg, media_crypto.V2_MAGIC, bytes.fromhex(aes_hex), xor_key=0xE5)

    with pytest.raises(media_crypto.ImageKeyRequiredError) as missing_exc:
        media_crypto.decode_dat_bytes(v2)
    assert aes_hex not in str(missing_exc.value)

    with pytest.raises(media_crypto.MediaDecodeError) as wrong_exc:
        media_crypto.decode_dat_bytes(v2, aes_key=wrong_hex)
    assert wrong_hex not in str(wrong_exc.value)
    assert aes_hex not in str(wrong_exc.value)

    with pytest.raises(media_crypto.MediaDecodeError):
        media_crypto.decode_dat_bytes(media_crypto.V2_MAGIC + b"\x00\x01")


def test_decode_silk_to_wav_real_roundtrip_and_unavailable_error(tmp_path: Path, monkeypatch):
    with pytest.raises(media_crypto.MediaDecodeError):
        media_crypto.decode_silk_to_wav(b"not-silk", tmp_path / "bad.wav")

    if pilk is None:
        with pytest.raises(media_crypto.AudioDecoderUnavailableError):
            media_crypto.decode_silk_to_wav(b"\x02#!SILK_V3" + (b"\x00" * 64), tmp_path / "missing_pilk.wav")
        pytest.skip("pilk optional dependency not installed for SILK roundtrip")

    # Generate real Tencent SILK_V3 stream from a short 440 Hz tone
    with tempfile.TemporaryDirectory() as td:
        pcm = Path(td) / "tone.pcm"
        silk = Path(td) / "tone.silk"
        samples = [int(10000 * math.sin(2 * math.pi * 440 * i / 16000)) for i in range(3200)]
        pcm.write_bytes(struct.pack("<" + "h" * len(samples), *samples))
        pilk.encode(str(pcm), str(silk), pcm_rate=16000, tencent=True)
        silk_bytes = silk.read_bytes()

    wav_out = tmp_path / "decoded" / "voice.wav"
    res = media_crypto.decode_silk_to_wav(silk_bytes, wav_out, sample_rate=16000)
    assert Path(res["wav_path"]) == wav_out
    assert wav_out.is_file()
    if sys.platform != "win32":
        assert (wav_out.stat().st_mode & 0o777) == 0o600
    assert res["sample_rate"] == 16000
    assert res["duration_ms"] >= 150
    with wave.open(str(wav_out), "rb") as w:
        assert w.getframerate() == 16000
        assert w.getnchannels() == 1
        assert w.getsampwidth() == 2

    monkeypatch.setattr(media_crypto, "pilk", None)
    with pytest.raises(media_crypto.AudioDecoderUnavailableError):
        media_crypto.decode_silk_to_wav(silk_bytes, tmp_path / "missing_pilk.wav")


def test_media_manager_end_to_end(tmp_path: Path):
    base_dir = tmp_path / "wxid_testaccount"
    db_dir = base_dir / "db_storage"
    msg_dir = db_dir / "message"
    hl_dir = db_dir / "hardlink"
    msg_dir.mkdir(parents=True)
    hl_dir.mkdir(parents=True)

    session = "wxid_alice"
    chat_md5 = hashlib.md5(session.encode("utf-8")).hexdigest()
    ym = "2026-12"
    img_dir = base_dir / "msg" / "attach" / chat_md5 / ym / "Img"
    img_dir.mkdir(parents=True)
    file_dir = base_dir / "msg" / "file" / ym
    file_dir.mkdir(parents=True)

    aes_hex = "0123456789abcdef0123456789abcdef"
    png_plain = _make_png(512, 384, body_size=2048)
    v2_bytes = _encode_v_dat(png_plain, media_crypto.V2_MAGIC, bytes.fromhex(aes_hex), xor_key=0x77)
    img_md5 = hashlib.md5(v2_bytes).hexdigest()
    dat_path = img_dir / f"{img_md5}_h.dat"
    dat_path.write_bytes(v2_bytes)

    pdf_bytes = b"%PDF-1.7\nhello world\n"
    pdf_md5 = hashlib.md5(pdf_bytes).hexdigest()
    pdf_path = file_dir / "quarterly_report.pdf"
    pdf_path.write_bytes(pdf_bytes)

    missing_md5 = "11111111111111111111111111111111"

    # Real SILK bytes for VoiceInfo (or valid header stub when optional pilk is absent)
    if pilk is not None:
        with tempfile.TemporaryDirectory() as td:
            pcm = Path(td) / "v.pcm"
            silk = Path(td) / "v.silk"
            samples = [int(8000 * math.sin(2 * math.pi * 330 * i / 16000)) for i in range(3200)]
            pcm.write_bytes(struct.pack("<" + "h" * len(samples), *samples))
            pilk.encode(str(pcm), str(silk), pcm_rate=16000, tencent=True)
            silk_bytes = silk.read_bytes()
    else:
        silk_bytes = b"\x02#!SILK_V3" + (b"\x00" * 64)

    # hardlink.db
    with sqlite3.connect(hl_dir / "hardlink.db") as hdb:
        hdb.execute("CREATE TABLE dir2id(username TEXT PRIMARY KEY);")
        hdb.execute("INSERT INTO dir2id(rowid, username) VALUES (1, ?), (2, ?);", (chat_md5, ym))
        hdb.execute(
            "CREATE TABLE image_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);"
        )
        hdb.execute(
            "INSERT INTO image_hardlink_info_v4 VALUES (?, ?, ?, 1, 2, 2);",
            (img_md5, dat_path.name, len(v2_bytes)),
        )
        hdb.execute(
            "CREATE TABLE file_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);"
        )
        hdb.execute(
            "INSERT INTO file_hardlink_info_v4 VALUES (?, ?, ?, 2, 0, 1);",
            (pdf_md5, pdf_path.name, len(pdf_bytes)),
        )
        hdb.execute(
            "CREATE TABLE video_hardlink_info_v4(md5 TEXT, file_name TEXT, file_size INT, dir1 INT, dir2 INT, type INT);"
        )
        hdb.commit()

    # media_0.db
    with sqlite3.connect(msg_dir / "media_0.db") as mdb:
        mdb.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY);")
        mdb.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?);", (session,))
        mdb.execute(
            "CREATE TABLE VoiceInfo(chat_name_id INT, create_time INT, local_id INT, svr_id INT, voice_data BLOB, data_index TEXT DEFAULT '0');"
        )
        mdb.execute(
            "INSERT INTO VoiceInfo VALUES (1, 1700000100, 2, 2002, ?, '0');",
            (silk_bytes,),
        )
        mdb.commit()

    # message_0.db
    tname = md5_table(session)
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
            f'INSERT INTO "{tname}" VALUES(1, 2001, 3, 1, 1, 1700000050, 2, "", ?, NULL, 0, 0);',
            (f'<msg><img md5="{img_md5}" length="{len(v2_bytes)}" /></msg>',),
        )
        db.execute(
            f'INSERT INTO "{tname}" VALUES(2, 2002, 34, 2, 1, 1700000100, 2, "", ?, NULL, 0, 0);',
            ('<msg><voicemsg voicelength="200" length="348" /></msg>',),
        )
        db.execute(
            f'INSERT INTO "{tname}" VALUES(3, 2003, 49, 3, 1, 1700000150, 2, "", ?, NULL, 0, 0);',
            (
                f'<msg><appmsg><title>quarterly_report.pdf</title><type>6</type>'
                f'<appattach><totallen>{len(pdf_bytes)}</totallen><fileext>pdf</fileext></appattach>'
                f'<md5>{pdf_md5}</md5></appmsg></msg>',
            ),
        )
        # Missing original image (old timestamp -> expired risk hint)
        db.execute(
            f'INSERT INTO "{tname}" VALUES(4, 2004, 3, 4, 1, 1600000000, 2, "", ?, NULL, 0, 0);',
            (f'<msg><img md5="{missing_md5}" length="12345" /></msg>',),
        )
        # Non-file link share (type 5) should NOT appear in media_inbox
        db.execute(
            f'INSERT INTO "{tname}" VALUES(5, 2005, 49, 5, 1, 1700000180, 2, "", ?, NULL, 0, 0);',
            ('<msg><appmsg><title>Article</title><type>5</type><url>https://example.com</url></appmsg></msg>',),
        )
        db.commit()

    reader = HistoryReader(db_dir)
    mgr = MediaManager(
        reader=reader,
        wechat_base_dir=base_dir,
        media_export_dir=tmp_path / "exports",
        decoded_image_dir=tmp_path / "decoded_imgs",
        audio_export_dir=tmp_path / "decoded_wavs",
        image_aes_key=aes_hex,
    )

    # 1. media_status
    st_img = mgr.media_status(session, "2001")
    assert st_img["media_bytes_available"] is True
    assert st_img["encrypted_container"] == "dat_v2"
    assert st_img["acquisition_plan"] == {"type": "local_cache", "verified": True}

    st_voice = mgr.media_status(session, "2002")
    assert st_voice["media_bytes_available"] is True
    assert st_voice["encrypted_container"] == "silk_v3"
    assert st_voice["acquisition_plan"] == {"type": "local_db", "verified": True}

    st_missing = mgr.media_status(session, "2004")
    assert st_missing["media_bytes_available"] is False
    assert st_missing["acquisition_plan"] == {"type": "remote_download_required", "verified": False}

    # 2. media_inbox & media_retention
    inbox = mgr.media_inbox(session=session)
    assert inbox["total"] == 1
    assert inbox["items"][0]["server_id"] == "2004"

    ret = mgr.media_retention(session=session, retention_seconds=604800)
    assert ret["total"] == 1
    assert ret["expired"] == 1
    assert ret["items"][0]["risk_hint"] == "expired"

    # 3. export_media (preserves exact bytes & extension, 0600 perms)
    exported = mgr.export_media("default", session, "2003")
    exp_path = Path(exported["exported_path"])
    assert exp_path.is_file()
    assert exp_path.suffix == ".pdf"
    assert exp_path.read_bytes() == pdf_bytes
    if sys.platform != "win32":
        assert (exp_path.stat().st_mode & 0o777) == 0o600
    assert exported["sha256"] == hashlib.sha256(pdf_bytes).hexdigest()

    # 4. derive_image (decodes V2 DAT -> PNG, leaves source DAT untouched)
    derived_img = mgr.derive_image("default", session, "2001")
    img_out = Path(derived_img["image_path"])
    assert derived_img["format"] == "PNG"
    assert derived_img["width"] == 512
    assert derived_img["height"] == 384
    assert derived_img["source_container"] == "dat_v2"
    assert img_out.read_bytes() == png_plain
    if sys.platform != "win32":
        assert (img_out.stat().st_mode & 0o777) == 0o600
    assert dat_path.read_bytes() == v2_bytes  # untouched

    # 5. derive_audio (decodes SILK -> WAV, 0600 perms; or cleanly reports unavailable without pilk)
    if pilk is not None:
        derived_wav = mgr.derive_audio("default", session, "2002")
        wav_out = Path(derived_wav["wav_path"])
        assert wav_out.is_file()
        if sys.platform != "win32":
            assert (wav_out.stat().st_mode & 0o777) == 0o600
        assert derived_wav["sample_rate"] == 16000
        assert derived_wav["duration_ms"] >= 150
    else:
        with pytest.raises(media_crypto.AudioDecoderUnavailableError):
            mgr.derive_audio("default", session, "2002")


def test_mcp_image_and_audio_derive_on_demand_ocr_and_transcribe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """wechat_core_image_derive(ocr=True) and wechat_core_audio_derive(transcribe=True) inspect on demand while respecting PrivacyPolicy."""
    from wechat_mcp.db.multimodal_index import NullOCRBackend, NullTranscriber
    from wechat_mcp.mcp.server import create_mcp_server

    img_file = tmp_path / "decoded.png"
    img_file.write_bytes(_make_png(200, 100))
    wav_file = tmp_path / "decoded.wav"
    with wave.open(str(wav_file), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * 1600)

    class _FakeMediaMgr:
        def derive_image(self, resource_id: str, session: str, source_server_id: str):
            return {
                "schema": "wechat.core.media.image-derivation.v1",
                "image_path": str(img_file),
                "format": "PNG",
                "width": 200,
                "height": 100,
                "source_container": "dat_v2",
                "resource_id": resource_id,
            }

        def derive_audio(self, resource_id: str, session: str, source_server_id: str):
            return {
                "schema": "wechat.core.media.audio-derivation.v1",
                "wav_path": str(wav_file),
                "codec": "silk_v3",
                "sample_rate": 16000,
                "duration_ms": 100,
                "resource_id": resource_id,
            }

    class _MinReader:
        shards = None
        contact_db = None
        session_db = None
        db_dir = None

        def list_chats(self, limit=100, offset=0):
            return [{"username": "wxid_alice01", "display_name": "Alice"}]

    monkeypatch.delenv("WECHAT_EXCLUDED_CONTACTS", raising=False)
    server = create_mcp_server(reader=_MinReader(), media_manager=_FakeMediaMgr(), core_only=True)

    # Default behavior unchanged (no OCR/STT invoked)
    base_img = server.call_tool_sync(
        "wechat_core_image_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "1"},
    )
    assert "ocr_text" not in base_img
    base_aud = server.call_tool_sync(
        "wechat_core_audio_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "2"},
    )
    assert "transcript" not in base_aud

    class _FakeOCR:
        name = "vision"

        def available(self) -> bool:
            return True

        def extract_batch(self, image_paths):
            return {str(Path(p)): "Invoice #42 Total $100" for p in image_paths}

    class _FakeTranscriber:
        name = "whisper_cli"

        def available(self) -> bool:
            return True

        def transcribe(self, wav_path: Path) -> str:
            assert wav_path == wav_file
            return "Meet at 3pm tomorrow"

    monkeypatch.setattr("wechat_mcp.db.multimodal_index.select_ocr_backend", lambda *_a, **_k: _FakeOCR())
    monkeypatch.setattr(
        "wechat_mcp.db.multimodal_index.select_transcriber", lambda **_k: _FakeTranscriber()
    )

    ocr_res = server.call_tool_sync(
        "wechat_core_image_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "1", "ocr": True},
    )
    assert ocr_res["ocr_backend"] == "vision"
    assert ocr_res["ocr_available"] is True
    assert ocr_res["ocr_text"] == "Invoice #42 Total $100"

    stt_res = server.call_tool_sync(
        "wechat_core_audio_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "2", "transcribe": True},
    )
    assert stt_res["transcriber"] == "whisper_cli"
    assert stt_res["transcriber_available"] is True
    assert stt_res["transcript"] == "Meet at 3pm tomorrow"

    # Unavailable backends report cleanly without crashing
    monkeypatch.setattr(
        "wechat_mcp.db.multimodal_index.select_ocr_backend", lambda *_a, **_k: NullOCRBackend()
    )
    monkeypatch.setattr(
        "wechat_mcp.db.multimodal_index.select_transcriber",
        lambda **_k: NullTranscriber("missing model"),
    )
    ocr_unavail = server.call_tool_sync(
        "wechat_core_image_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "1", "ocr": True},
    )
    assert ocr_unavail["ocr_available"] is False and ocr_unavail["ocr_text"] == ""
    assert "No local OCR backend" in ocr_unavail["ocr_reason"]
    stt_unavail = server.call_tool_sync(
        "wechat_core_audio_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "2", "transcribe": True},
    )
    assert stt_unavail["transcriber_available"] is False
    assert stt_unavail["transcriber_reason"] == "missing model"

    # PrivacyPolicy blocks excluded sessions before invoking OCR or transcriber
    monkeypatch.setenv("WECHAT_EXCLUDED_CONTACTS", "wxid_alice01")
    blocked_img = server.call_tool_sync(
        "wechat_core_image_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "1", "ocr": True},
    )
    assert blocked_img["error_type"] == "PrivacyPolicyExcluded"
    assert blocked_img["details"]["excluded"] is True
    blocked_aud = server.call_tool_sync(
        "wechat_core_audio_derive",
        {"resource_id": "default", "session": "wxid_alice01", "source_server_id": "2", "transcribe": True},
    )
    assert blocked_aud["error_type"] == "PrivacyPolicyExcluded"
    assert blocked_aud["details"]["excluded"] is True


def test_media_manager_file_fallback_and_prepare_inline_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MediaManager resolves msg/file/ attachments safely, extracts text, and prepares inline MCP images."""
    account_dir = tmp_path / "xwechat_files" / "wxid_file_user"
    db_dir = account_dir / "db_storage"
    msg_dir = db_dir / "message"
    msg_dir.mkdir(parents=True)

    file_dir = account_dir / "msg" / "file" / "2026-12"
    file_dir.mkdir(parents=True)
    docx_path = file_dir / "ArchitectureSpec.docx"
    with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/word/2006/main">'
            "<w:body><w:p><w:r><w:t>Hybrid search design doc</w:t></w:r></w:p></w:body></w:document>",
        )

    session = "wxid_colleague01"
    table = md5_table(session)
    with sqlite3.connect(msg_dir / "message_0.db") as db:
        db.execute(
            "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);"
        )
        db.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?)", (session,))
        db.execute(
            f"""
            CREATE TABLE "{table}" (
                local_id INTEGER PRIMARY KEY,
                server_id INTEGER,
                local_type INTEGER,
                sort_seq INTEGER,
                real_sender_id INTEGER,
                create_time INTEGER,
                status INTEGER,
                upload_status INTEGER,
                download_status INTEGER,
                server_seq INTEGER,
                origin_source INTEGER,
                source TEXT,
                message_content TEXT,
                compress_content BLOB,
                WCDB_CT_message_content INTEGER DEFAULT 0
            );
            """
        )
        xml_msg = (
            "<msg><appmsg><title>ArchitectureSpec.docx</title><type>6</type>"
            "<appattach><totallen>512</totallen><fileext>docx</fileext>"
            "<md5>deadbeef1234567890abcdef12345678</md5></appattach></appmsg></msg>"
        )
        db.execute(
            f'INSERT INTO "{table}" (local_id, server_id, local_type, sort_seq, real_sender_id, create_time, message_content) '
            "VALUES (1, 3003, 49, 1, 1, 1796700000, ?)",
            (xml_msg,),
        )
        db.commit()

    reader = HistoryReader(db_dir)
    mgr = MediaManager(
        reader=reader,
        wechat_base_dir=account_dir,
        media_export_dir=tmp_path / "export",
        decoded_image_dir=tmp_path / "decoded_img",
    )
    try:
        st = mgr.media_status(session, "3003")
        assert st["found_message"] is True
        assert st["media_type"] == "file"
        assert st["media_bytes_available"] is True
        assert st["resources"][0]["file_name"] == "ArchitectureSpec.docx"

        extracted = mgr.extract_file_text("default", session, "3003")
        assert extracted["status"] == "ok"
        assert "Hybrid search design doc" in extracted["text"]
    finally:
        reader.shards.close()

    # prepare_inline_image returns small PNG directly and rejects WXGF / oversized non-resizable
    small_png = tmp_path / "small.png"
    small_png.write_bytes(_make_png(320, 240))
    payload, mime, w, h, resized = prepare_inline_image(small_png, max_dimension=1280)
    assert mime == "image/png"
    assert (w, h) == (320, 240)
    assert resized is False

    wxgf_file = tmp_path / "bad.wxgf"
    wxgf_file.write_bytes(b"wxgf" + b"\x00" * 64)
    with pytest.raises(MediaDecodeError):
        prepare_inline_image(wxgf_file)

    if sys.platform == "darwin" and Path("/usr/bin/sips").is_file():
        large_png = tmp_path / "large.png"
        large_png.write_bytes(_make_png(2400, 1600))
        out_jpg_bytes = _make_jpeg(640, 427)

        def _fake_sips(cmd, **_kw):
            Path(cmd[-1]).write_bytes(out_jpg_bytes)
            return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        monkeypatch.setattr("wechat_mcp.db.media.subprocess.run", _fake_sips)
        r_bytes, r_mime, r_w, r_h, r_resized = prepare_inline_image(large_png, max_dimension=640)
        assert r_mime == "image/jpeg"
        assert (r_w, r_h) == (640, 427)
        assert r_resized is True
        assert r_bytes == out_jpg_bytes

