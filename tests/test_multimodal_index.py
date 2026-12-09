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

"""Unit tests for MultimodalIndex FTS5 trigram store, OCR selection, and voice indexing."""
from __future__ import annotations

from pathlib import Path
import sqlite3
import sys

import pytest

from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.media_crypto import AudioDecoderUnavailableError, ImageKeyRequiredError
from wechat_mcp.db.multimodal_index import (
    INDEX_FILENAME,
    CommandTranscriber,
    MultimodalIndex,
    NullOCRBackend,
    VisionOCRBackend,
    WhisperCliTranscriber,
)


def test_multimodal_index_cold_start_does_not_create_db(tmp_path: Path):
    idx = MultimodalIndex(tmp_path)
    assert idx.exists() is False
    st = idx.stats()
    assert st["exists"] is False
    assert st["total"] == 0
    sr = idx.search("invoice")
    assert sr["available"] is False
    assert sr["results"] == []
    # Read operations must never create the SQLite file on disk
    assert not (tmp_path / INDEX_FILENAME).exists()


def test_multimodal_index_favorites_and_cjk_short_queries(tmp_path: Path):
    fav_dir = tmp_path / "favorite"
    fav_dir.mkdir()
    with sqlite3.connect(fav_dir / "favorite.db") as db:
        db.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        db.execute(
            "INSERT INTO fav_db_item VALUES(1, 100, 8, 1710000100, '<favitem><datatitle>报销发票_Q4.pdf</datatitle><datadesc>上海差旅高铁车票汇总</datadesc></favitem>', 's1', '', '', 0);"
        )
        db.commit()

    idx = MultimodalIndex(tmp_path)
    fav_reader = FavoritesReader(tmp_path)
    res = idx.index_favorites(fav_reader)
    assert res["status"] == "ok"
    assert res["indexed"] == 1
    if sys.platform != "win32":
        assert (tmp_path / INDEX_FILENAME).stat().st_mode & 0o777 == 0o600

    # >= 3 chars uses FTS5 trigram
    hit_long = idx.search("报销发")
    assert hit_long["total"] == 1
    assert hit_long["results"][0]["source_kind"] == "favorite"

    # 2-char CJK query uses LIKE fallback transparently
    hit_short = idx.search("发票")
    assert hit_short["total"] == 1

    # Re-indexing same favorite stays idempotent
    idx.index_favorites(fav_reader)
    st = idx.stats()
    assert st["total"] == 1
    assert st["by_kind"] == {"favorite": 1}


def test_multimodal_index_images_with_fake_ocr_and_key_skip(tmp_path: Path):
    img_path = tmp_path / "receipt.png"
    img_path.write_bytes(b"\x89PNG\r\n\x1a\nFAKE")

    class FakeReader:
        def iter_media_messages(self, session: str = "", limit: int = 50):
            return [
                {"session": "wxid_alice", "server_id": 101, "type": 3, "create_time": 1710000100},
                {"session": "wxid_alice", "server_id": 102, "type": 3, "create_time": 1710000200},
            ]

    class FakeMedia:
        def derive_image(self, resource_id: str, session: str, source_server_id: str):
            if source_server_id == "102":
                raise ImageKeyRequiredError("missing key")
            return {"image_path": str(img_path)}

    class FakeOCR:
        name = "fake_ocr"

        def available(self) -> bool:
            return True

        def extract_batch(self, paths):
            return {str(p): "Total USD 199.00 Hotel Receipt" for p in paths}

    idx = MultimodalIndex(tmp_path)
    report = idx.index_images(FakeReader(), FakeMedia(), limit=10, ocr_backend=FakeOCR())
    assert report["status"] == "ok"
    assert report["indexed"] == 1
    assert report["skipped_missing_key"] == 1

    search = idx.search("Hotel Receipt", kind="image_ocr")
    assert search["total"] == 1
    assert search["results"][0]["source_id"] == "101"


def test_multimodal_index_voice_and_missing_decoder_or_model(tmp_path: Path):
    wav_file = tmp_path / "voice.wav"
    wav_file.write_bytes(b"RIFF\x00\x00\x00\x00WAVEfmt ")

    class FakeReader:
        def iter_media_messages(self, session: str = "", limit: int = 50):
            return [{"session": "wxid_bob", "server_id": 201, "type": 34, "create_time": 1710000300}]

    class FakeMedia:
        def derive_audio(self, resource_id: str, session: str, source_server_id: str):
            return {"wav_path": str(wav_file), "duration_ms": 1200}

    class MissingPilkMedia:
        def derive_audio(self, resource_id: str, session: str, source_server_id: str):
            raise AudioDecoderUnavailableError("pilk is not installed")

    class FakeSTT:
        name = "fake_whisper"

        def available(self) -> bool:
            return True

        def reason(self) -> str:
            return "ready"

        def transcribe(self, wav_path: Path) -> str:
            return "Friday standup moved to 10am"

    idx = MultimodalIndex(tmp_path)
    # Missing whisper model skips gracefully without creating DB
    skipped = idx.index_voice(FakeReader(), FakeMedia(), model_path=tmp_path / "missing.bin")
    assert skipped["status"] == "skipped"
    assert not (tmp_path / INDEX_FILENAME).exists()

    # Missing pilk reports skipped cleanly
    skipped_pilk = idx.index_voice(FakeReader(), MissingPilkMedia(), transcriber=FakeSTT())
    assert skipped_pilk["status"] == "skipped"
    assert "pilk" in skipped_pilk["reason"]

    # Valid transcriber indexes transcript
    ok = idx.index_voice(FakeReader(), FakeMedia(), transcriber=FakeSTT())
    assert ok["status"] == "ok"
    assert ok["indexed"] == 1
    found = idx.search("standup", kind="voice")
    assert found["total"] == 1
    assert found["results"][0]["session"] == "wxid_bob"


def test_command_transcriber_and_whisper_availability(tmp_path: Path):
    wav = tmp_path / "sample.wav"
    wav.write_bytes(b"RIFF\x00\x00\x00\x00WAVEfmt ")

    cmd = CommandTranscriber(f"{sys.executable} -c \"import sys; print('ok:' + sys.argv[1])\" {{wav}}")
    assert cmd.available() is True
    assert f"ok:{wav}" == cmd.transcribe(wav)

    missing_whisper = WhisperCliTranscriber(model_path=tmp_path / "nope.bin", binary=str(tmp_path / "no-bin"))
    assert missing_whisper.available() is False
    assert "whisper-cli" in missing_whisper.reason()

    null_ocr = NullOCRBackend()
    assert null_ocr.available() is False
    assert null_ocr.extract_batch([wav]) == {str(wav): ""}


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple Vision only runs on macOS")
def test_vision_ocr_smoke_on_synthetic_png(tmp_path: Path):
    backend = VisionOCRBackend()
    if not backend.available():
        pytest.skip("/usr/bin/swift not available")

    # Render a clean high-contrast PNG via Swift AppKit and OCR it with Apple Vision
    import json
    import subprocess

    png_path = tmp_path / "hello_ocr.png"
    render_script = (
        "import AppKit\n"
        f"let out = URL(fileURLWithPath: {json.dumps(str(png_path))})\n"
        "let size = NSSize(width: 480, height: 120)\n"
        "let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 480, pixelsHigh: 120, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!\n"
        "NSGraphicsContext.saveGraphicsState()\n"
        "NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)\n"
        "NSColor.white.setFill(); NSRect(origin: .zero, size: size).fill()\n"
        "let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.boldSystemFont(ofSize: 36), .foregroundColor: NSColor.black]\n"
        "\"INVOICE 2026\".draw(at: NSPoint(x: 24, y: 36), withAttributes: attrs)\n"
        "NSGraphicsContext.restoreGraphicsState()\n"
        "try! rep.representation(using: .png, properties: [:])!.write(to: out)\n"
    )
    proc = subprocess.run(["/usr/bin/swift", "-"], input=render_script, text=True, capture_output=True)
    if proc.returncode != 0 or not png_path.is_file():
        pytest.skip("Could not render synthetic AppKit PNG in headless environment")

    ocr = backend.extract_batch([png_path])
    text = ocr[str(png_path)]
    assert "INVOICE" in text.upper() or "2026" in text


def test_multimodal_index_files_extracts_and_retries_missing(tmp_path: Path):
    """MultimodalIndex.index_files indexes local attachments and skips missing ones without locking them out."""
    import zipfile

    docx_path = tmp_path / "Budget_Q4.docx"
    with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/word/2006/main">'
            "<w:body><w:p><w:r><w:t>Travel reimbursement summary 2026</w:t></w:r></w:p></w:body></w:document>",
        )

    class _FakeReader:
        def iter_media_messages(self, session: str = "", limit: int = 50):
            return [
                {"session": "wxid_doc", "server_id": 101, "type": 49, "create_time": 1710000100},
                {"session": "wxid_doc", "server_id": 102, "type": 49, "create_time": 1710000200},
                {"session": "wxid_doc", "server_id": 103, "type": 49, "create_time": 1710000300},
            ]

    missing_resolved = {"available": False}

    class _FakeMedia:
        def parse_media_reference(self, msg):
            titles = {101: "Budget_Q4.docx", 102: "Later.txt", 103: "Archive.zip"}
            return {"is_media": True, "media_type": "file", "title": titles.get(msg["server_id"], "")}

        def extract_file_text(self, _rid: str, _sess: str, sid: str, **_kw):
            if sid == "101":
                from wechat_mcp.db.doc_parser import extract_document_text

                return {
                    "schema": "wechat.core.media.document-text.v1",
                    "resource_id": "file:101:Budget_Q4.docx",
                    "file_name": "Budget_Q4.docx",
                    **extract_document_text(docx_path),
                }
            if sid == "102":
                if not missing_resolved["available"]:
                    raise FileNotFoundError("not cached yet")
                return {
                    "schema": "wechat.core.media.document-text.v1",
                    "resource_id": "file:102:Later.txt",
                    "file_name": "Later.txt",
                    "status": "ok",
                    "format": "txt",
                    "backend": "stdlib_text",
                    "total_pages": 1,
                    "truncated": False,
                    "text": "Followup contract deliverable",
                }
            return {
                "schema": "wechat.core.media.document-text.v1",
                "resource_id": "file:103:Archive.zip",
                "file_name": "Archive.zip",
                "status": "unsupported",
                "format": "zip",
                "text": "",
            }

    idx = MultimodalIndex(tmp_path)
    res1 = idx.index_files(_FakeReader(), _FakeMedia())
    assert res1["indexed"] == 1
    assert res1["skipped_unavailable"] == 1
    assert res1["skipped_unsupported"] == 1

    # Once file 102 is cached locally, a second index_files run picks it up!
    missing_resolved["available"] = True
    res2 = idx.index_files(_FakeReader(), _FakeMedia())
    assert res2["indexed"] == 1

    hits = idx.search("reimbursement", kind="file")
    assert hits["total"] == 1
    assert hits["results"][0]["title"] == "Budget_Q4.docx"
    hits2 = idx.search("deliverable", kind="file")
    assert hits2["total"] == 1
    assert hits2["results"][0]["title"] == "Later.txt"
