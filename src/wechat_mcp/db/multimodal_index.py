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

"""Lazy private SQLite FTS5 trigram index for Favorites, Vision OCR images, and Whisper voice transcripts."""
from __future__ import annotations

import contextlib
import json
import logging
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Protocol, Sequence, Union

from wechat_mcp.db.media_crypto import (
    AudioDecoderUnavailableError,
    ImageKeyRequiredError,
    MediaDecodeError,
)
from wechat_mcp.private_files import prepare_private_database

logger = logging.getLogger("wechat_mcp.db.multimodal_index")

INDEX_FILENAME = "multimodal-index.sqlite"

_VISION_SWIFT_SCRIPT = r"""
import Foundation
import Vision
import AppKit

let paths = Array(CommandLine.arguments.dropFirst())
var results: [String: String] = [:]

for path in paths {
    let url = URL(fileURLWithPath: path)
    guard let image = NSImage(contentsOf: url),
          let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
        results[path] = ""
        continue
    }
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = true
    request.recognitionLanguages = ["zh-Hans", "zh-Hant", "en-US"]
    let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
    do {
        try handler.perform([request])
        let lines = (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
        results[path] = lines.joined(separator: "\n")
    } catch {
        results[path] = ""
    }
}

if let data = try? JSONSerialization.data(withJSONObject: results, options: []),
   let json = String(data: data, encoding: .utf8) {
    print(json)
} else {
    print("{}")
}
"""


class OCRBackend(Protocol):
    """Protocol for offline image OCR backends."""

    name: str

    def available(self) -> bool: ...

    def extract_batch(self, image_paths: Sequence[Path]) -> Dict[str, str]: ...


class TranscriberBackend(Protocol):
    """Protocol for offline voice WAV transcription backends."""

    name: str

    def available(self) -> bool: ...

    def reason(self) -> str: ...

    def transcribe(self, wav_path: Path) -> str: ...


class VisionOCRBackend:
    """macOS Apple Vision OCR via /usr/bin/swift (supports zh-Hans, zh-Hant, en-US)."""

    name = "apple_vision"

    def __init__(
        self,
        swift_bin: str = "/usr/bin/swift",
        batch_size: int = 20,
        timeout_seconds: int = 60,
    ) -> None:
        self.swift_bin = swift_bin
        self.batch_size = max(1, int(batch_size))
        self.timeout_seconds = max(5, int(timeout_seconds))

    def available(self) -> bool:
        return sys.platform == "darwin" and Path(self.swift_bin).is_file()

    def extract_batch(self, image_paths: Sequence[Path]) -> Dict[str, str]:
        paths = [str(Path(p)) for p in image_paths if Path(p).is_file()]
        out: Dict[str, str] = {p: "" for p in paths}
        if not paths or not self.available():
            return out

        for start in range(0, len(paths), self.batch_size):
            chunk = paths[start : start + self.batch_size]
            try:
                proc = subprocess.run(
                    [self.swift_bin, "-", *chunk],
                    input=_VISION_SWIFT_SCRIPT,
                    text=True,
                    capture_output=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("Vision OCR invocation failed: %s", exc)
                continue

            if proc.returncode != 0:
                logger.debug("Vision OCR exited with %s: %s", proc.returncode, proc.stderr.strip()[:200])
                continue

            parsed: Dict[str, str] = {}
            for line in reversed(proc.stdout.splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        raw = json.loads(line)
                        if isinstance(raw, dict):
                            parsed = {str(k): str(v or "") for k, v in raw.items()}
                            break
                    except json.JSONDecodeError:
                        continue
            for p in chunk:
                if p in parsed:
                    out[p] = parsed[p].strip()
        return out


class TesseractOCRBackend:
    """Fallback local Tesseract OCR backend."""

    name = "tesseract"

    def __init__(
        self,
        binary: Optional[str] = None,
        lang: Optional[str] = None,
        timeout_seconds: int = 30,
    ) -> None:
        self.binary = binary or shutil.which("tesseract") or ""
        self._lang = lang
        self.timeout_seconds = max(5, int(timeout_seconds))

    def available(self) -> bool:
        return bool(self.binary and Path(self.binary).is_file())

    def _pick_lang(self) -> str:
        if self._lang:
            return self._lang
        if not self.available():
            return "eng"
        try:
            proc = subprocess.run(
                [self.binary, "--list-langs"],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
            langs = {
                line.strip()
                for line in proc.stdout.splitlines()
                if line.strip() and not line.lower().startswith("list of")
            }
            chosen = [l for l in ("chi_sim", "eng") if l in langs]
            return "+".join(chosen) if chosen else "eng"
        except (OSError, subprocess.SubprocessError):
            return "eng"

    def extract_batch(self, image_paths: Sequence[Path]) -> Dict[str, str]:
        paths = [str(Path(p)) for p in image_paths if Path(p).is_file()]
        out: Dict[str, str] = {p: "" for p in paths}
        if not paths or not self.available():
            return out
        lang = self._pick_lang()
        for p in paths:
            try:
                proc = subprocess.run(
                    [self.binary, p, "stdout", "-l", lang],
                    text=True,
                    capture_output=True,
                    timeout=self.timeout_seconds,
                    check=False,
                )
                if proc.returncode == 0:
                    out[p] = proc.stdout.strip()
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("Tesseract OCR failed on %s: %s", p, exc)
        return out


class NullOCRBackend:
    """No-op OCR backend used when no local OCR binary is available."""

    name = "none"

    def available(self) -> bool:
        return False

    def extract_batch(self, image_paths: Sequence[Path]) -> Dict[str, str]:
        return {str(Path(p)): "" for p in image_paths}


def select_ocr_backend(preference: str = "auto") -> OCRBackend:
    """Select an available local OCR backend without mutating disk."""
    pref = (preference or "auto").strip().lower()
    vision = VisionOCRBackend()
    tess = TesseractOCRBackend()
    if pref == "vision":
        return vision if vision.available() else NullOCRBackend()
    if pref == "tesseract":
        return tess if tess.available() else NullOCRBackend()
    if vision.available():
        return vision
    if tess.available():
        return tess
    return NullOCRBackend()


def _discover_whisper_model(explicit_path: Optional[Union[str, Path]] = None) -> Optional[Path]:
    if explicit_path:
        p = Path(explicit_path).expanduser()
        return p if p.is_file() else None
    home = Path.home()
    candidates_dirs = [
        home / ".local/share/wechat-mcp/models",
        home / ".cache/whisper",
        home / ".local/share/whisper",
        home / "Library/Application Support/whisper",
    ]
    for directory in candidates_dirs:
        if directory.is_dir():
            for match in sorted(directory.glob("ggml-*.bin")):
                if match.is_file():
                    return match
    return None


class WhisperCliTranscriber:
    """Local whisper.cpp CLI transcriber."""

    name = "whisper_cli"

    def __init__(
        self,
        model_path: Optional[Union[str, Path]] = None,
        binary: Optional[str] = None,
        language: str = "auto",
        timeout_seconds: int = 120,
    ) -> None:
        self.binary = binary or shutil.which("whisper-cli") or ""
        self.model_path = _discover_whisper_model(model_path)
        self.language = language or "auto"
        self.timeout_seconds = max(10, int(timeout_seconds))

    def available(self) -> bool:
        return bool(
            self.binary
            and Path(self.binary).is_file()
            and self.model_path is not None
            and self.model_path.is_file()
        )

    def reason(self) -> str:
        if not self.binary or not Path(self.binary).is_file():
            return "whisper-cli binary not found on PATH"
        if self.model_path is None or not self.model_path.is_file():
            return "No Whisper ggml model configured or discovered (set WECHAT_WHISPER_MODEL)"
        return "ready"

    def transcribe(self, wav_path: Path) -> str:
        if not self.available() or not Path(wav_path).is_file():
            return ""
        try:
            proc = subprocess.run(
                [
                    self.binary,
                    "-m",
                    str(self.model_path),
                    "-l",
                    self.language,
                    "-nt",
                    "-np",
                    "-f",
                    str(wav_path),
                ],
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            if proc.returncode != 0:
                logger.debug("whisper-cli error %s: %s", proc.returncode, proc.stderr.strip()[:200])
                return ""
            return " ".join(line.strip() for line in proc.stdout.splitlines() if line.strip()).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("whisper-cli execution failed: %s", exc)
            return ""


class CommandTranscriber:
    """User-configured local transcription command (e.g. 'mlx_whisper {wav} --output-format txt')."""

    name = "custom_command"

    def __init__(self, cmd_template: str, timeout_seconds: int = 120) -> None:
        self.cmd_template = (cmd_template or "").strip()
        self.timeout_seconds = max(10, int(timeout_seconds))

    def available(self) -> bool:
        if not self.cmd_template:
            return False
        parts = shlex.split(self.cmd_template)
        if not parts:
            return False
        exe = parts[0]
        return bool(Path(exe).is_file() or shutil.which(exe))

    def reason(self) -> str:
        return "ready" if self.available() else "Configured transcribe_cmd executable not found"

    def transcribe(self, wav_path: Path) -> str:
        if not self.available() or not Path(wav_path).is_file():
            return ""
        raw_parts = shlex.split(self.cmd_template)
        has_placeholder = any("{wav}" in part for part in raw_parts)
        argv = [part.replace("{wav}", str(wav_path)) for part in raw_parts]
        if not has_placeholder:
            argv.append(str(wav_path))
        try:
            proc = subprocess.run(
                argv,
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            if proc.returncode != 0:
                return ""
            return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Custom transcriber failed: %s", exc)
            return ""


class NullTranscriber:
    """No-op transcriber returned when no local model or command is configured."""

    name = "none"

    def __init__(self, reason_text: str = "No local speech-to-text backend configured") -> None:
        self._reason = reason_text

    def available(self) -> bool:
        return False

    def reason(self) -> str:
        return self._reason

    def transcribe(self, wav_path: Path) -> str:
        return ""


def select_transcriber(
    *,
    model_path: Optional[Union[str, Path]] = None,
    transcribe_cmd: Optional[str] = None,
) -> TranscriberBackend:
    """Pick configured CommandTranscriber or WhisperCliTranscriber, or NullTranscriber."""
    if transcribe_cmd and transcribe_cmd.strip():
        cmd = CommandTranscriber(transcribe_cmd)
        if cmd.available():
            return cmd
        return NullTranscriber(cmd.reason())
    whisper = WhisperCliTranscriber(model_path=model_path)
    if whisper.available():
        return whisper
    return NullTranscriber(whisper.reason())


def _escape_like(token: str) -> str:
    return token.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class MultimodalIndex:
    """Lazy private SQLite FTS5 trigram index stored in decrypted_dir/multimodal-index.sqlite."""

    def __init__(self, decrypted_or_index_path: Union[str, Path]) -> None:
        p = Path(decrypted_or_index_path)
        self.index_path = p if p.suffix == ".sqlite" or p.name.endswith(".db") else p / INDEX_FILENAME

    def exists(self) -> bool:
        return self.index_path.is_file()

    def _ensure_schema(self) -> None:
        prepare_private_database(self.index_path)
        with contextlib.closing(sqlite3.connect(self.index_path)) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS index_entries (
                    doc_key TEXT PRIMARY KEY,
                    source_kind TEXT NOT NULL,
                    session TEXT NOT NULL DEFAULT '',
                    source_id TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    text TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL DEFAULT 0,
                    indexed_at INTEGER NOT NULL DEFAULT 0,
                    backend TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS index_fts USING fts5(
                    doc_key UNINDEXED,
                    source_kind UNINDEXED,
                    session UNINDEXED,
                    title,
                    text,
                    tokenize='trigram'
                );
                CREATE TABLE IF NOT EXISTS processed_assets (
                    doc_key TEXT PRIMARY KEY,
                    source_kind TEXT NOT NULL,
                    processed_at INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'ok'
                );
                """
            )
            conn.commit()

    def _connect_ro(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            f"file:{self.index_path.resolve().as_posix()}?mode=ro",
            uri=True,
        )
        conn.row_factory = sqlite3.Row
        return conn

    def _upsert_entry(
        self,
        conn: sqlite3.Connection,
        *,
        doc_key: str,
        source_kind: str,
        session: str,
        source_id: str,
        title: str,
        text: str,
        created_at: int,
        backend: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        now = int(time.time())
        meta_json = json.dumps(metadata or {}, ensure_ascii=False)
        conn.execute(
            """
            INSERT INTO index_entries(
                doc_key, source_kind, session, source_id, title, text,
                created_at, indexed_at, backend, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(doc_key) DO UPDATE SET
                source_kind=excluded.source_kind,
                session=excluded.session,
                source_id=excluded.source_id,
                title=excluded.title,
                text=excluded.text,
                created_at=excluded.created_at,
                indexed_at=excluded.indexed_at,
                backend=excluded.backend,
                metadata_json=excluded.metadata_json;
            """,
            (doc_key, source_kind, session, source_id, title, text, int(created_at), now, backend, meta_json),
        )
        conn.execute("DELETE FROM index_fts WHERE doc_key = ?;", (doc_key,))
        conn.execute(
            "INSERT INTO index_fts(doc_key, source_kind, session, title, text) VALUES (?, ?, ?, ?, ?);",
            (doc_key, source_kind, session, title, text),
        )
        conn.execute(
            """
            INSERT INTO processed_assets(doc_key, source_kind, processed_at, status)
            VALUES (?, ?, ?, 'indexed')
            ON CONFLICT(doc_key) DO UPDATE SET processed_at=excluded.processed_at, status='indexed';
            """,
            (doc_key, source_kind, now),
        )

    def _mark_processed(self, conn: sqlite3.Connection, doc_key: str, source_kind: str, status: str) -> None:
        conn.execute(
            """
            INSERT INTO processed_assets(doc_key, source_kind, processed_at, status)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(doc_key) DO UPDATE SET processed_at=excluded.processed_at, status=excluded.status;
            """,
            (doc_key, source_kind, int(time.time()), status),
        )

    def _load_processed_keys(self, conn: sqlite3.Connection, source_kind: str) -> set[str]:
        rows = conn.execute(
            "SELECT doc_key FROM processed_assets WHERE source_kind = ?;",
            (source_kind,),
        ).fetchall()
        return {str(r[0]) for r in rows}

    def stats(self) -> Dict[str, Any]:
        """Return index counts without creating index_path if missing."""
        if not self.exists():
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "exists": False,
                "index_name": self.index_path.name,
                "total": 0,
                "by_kind": {},
                "last_indexed_at": None,
            }
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                }
                if "index_entries" not in tables:
                    return {
                        "schema": "wechat.core.v1",
                        "available": True,
                        "exists": True,
                        "index_name": self.index_path.name,
                        "total": 0,
                        "by_kind": {},
                        "last_indexed_at": None,
                    }
                rows = conn.execute(
                    "SELECT source_kind, COUNT(*) AS cnt FROM index_entries GROUP BY source_kind;"
                ).fetchall()
                by_kind = {str(r["source_kind"]): int(r["cnt"]) for r in rows}
                last_row = conn.execute("SELECT MAX(indexed_at) FROM index_entries;").fetchone()
                last_indexed = int(last_row[0]) if last_row and last_row[0] is not None else None
                return {
                    "schema": "wechat.core.v1",
                    "available": True,
                    "exists": True,
                    "index_name": self.index_path.name,
                    "total": sum(by_kind.values()),
                    "by_kind": by_kind,
                    "last_indexed_at": last_indexed,
                }
        except sqlite3.Error as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            logger.debug("Error reading multimodal index stats: %s", exc)
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "exists": True,
                "index_name": self.index_path.name,
                "total": 0,
                "by_kind": {},
                "last_indexed_at": None,
                "error": redact_sensitive(str(exc)),
            }

    def search(
        self,
        query: str,
        *,
        kind: Optional[str] = None,
        session: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Search indexed Favorites, OCR images, and voice transcripts cleanly."""
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        raw_q = (query or "").strip()
        if not raw_q or not self.exists():
            return {
                "schema": "wechat.core.v1",
                "available": self.exists(),
                "query": query,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
            }

        tokens = [t for t in raw_q.split() if t]
        use_fts = bool(tokens) and all(len(t) >= 3 for t in tokens)

        where: List[str] = []
        params: List[Any] = []
        if kind:
            where.append("e.source_kind = ?")
            params.append(kind.strip())
        if session:
            where.append("e.session = ?")
            params.append(session.strip())

        try:
            with contextlib.closing(self._connect_ro()) as conn:
                if use_fts:
                    fts_expr = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
                    where_sql = ("AND " + " AND ".join(where)) if where else ""
                    total = conn.execute(
                        f"""
                        SELECT COUNT(*)
                        FROM index_fts f
                        JOIN index_entries e ON e.doc_key = f.doc_key
                        WHERE index_fts MATCH ? {where_sql};
                        """,
                        (fts_expr, *params),
                    ).fetchone()[0]
                    rows = conn.execute(
                        f"""
                        SELECT e.doc_key, e.source_kind, e.session, e.source_id, e.title,
                               e.text, e.created_at, e.indexed_at, e.backend, e.metadata_json
                        FROM index_fts f
                        JOIN index_entries e ON e.doc_key = f.doc_key
                        WHERE index_fts MATCH ? {where_sql}
                        ORDER BY e.created_at DESC, e.indexed_at DESC
                        LIMIT ? OFFSET ?;
                        """,
                        (fts_expr, *params, limit, offset),
                    ).fetchall()
                else:
                    like_clauses: List[str] = []
                    like_params: List[Any] = []
                    for tok in (tokens or [raw_q]):
                        pat = f"%{_escape_like(tok)}%"
                        like_clauses.append(
                            "(e.title LIKE ? ESCAPE '\\' OR e.text LIKE ? ESCAPE '\\')"
                        )
                        like_params.extend([pat, pat])
                    all_where = like_clauses + where
                    where_sql = "WHERE " + " AND ".join(all_where)
                    all_params = like_params + params
                    total = conn.execute(
                        f"SELECT COUNT(*) FROM index_entries e {where_sql};",
                        all_params,
                    ).fetchone()[0]
                    rows = conn.execute(
                        f"""
                        SELECT e.doc_key, e.source_kind, e.session, e.source_id, e.title,
                               e.text, e.created_at, e.indexed_at, e.backend, e.metadata_json
                        FROM index_entries e
                        {where_sql}
                        ORDER BY e.created_at DESC, e.indexed_at DESC
                        LIMIT ? OFFSET ?;
                        """,
                        (*all_params, limit, offset),
                    ).fetchall()
        except sqlite3.Error as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            logger.debug("Multimodal index search failed: %s", exc)
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "query": query,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
                "error": redact_sensitive(str(exc)),
            }

        results = []
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"] or "{}")
            except json.JSONDecodeError:
                meta = {}
            results.append(
                {
                    "doc_key": r["doc_key"],
                    "source_kind": r["source_kind"],
                    "session": r["session"],
                    "source_id": r["source_id"],
                    "title": r["title"],
                    "text": r["text"],
                    "created_at": r["created_at"],
                    "indexed_at": r["indexed_at"],
                    "backend": r["backend"],
                    "metadata": meta,
                }
            )
        return {
            "schema": "wechat.core.v1",
            "available": True,
            "query": query,
            "results": results,
            "total": int(total),
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(results)) < int(total),
        }

    def index_favorites(
        self,
        favorites_reader: Any,
        *,
        limit: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Index parsed Favorites into the multimodal FTS5 store."""
        if favorites_reader is None or not favorites_reader.available():
            return {"status": "skipped", "reason": "favorite.db unavailable", "indexed": 0}

        try:
            self._ensure_schema()
        except (sqlite3.Error, OSError) as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "indexed": 0,
            }
        indexed = 0
        scanned = 0
        with contextlib.closing(sqlite3.connect(self.index_path)) as conn:
            for item in favorites_reader.iter_all():
                if limit is not None and scanned >= limit:
                    break
                scanned += 1
                title = (item.get("title") or "").strip()
                text = (item.get("text") or "").strip()
                if not title and not text:
                    continue
                lid = item.get("local_id")
                doc_key = f"fav:{lid}"
                self._upsert_entry(
                    conn,
                    doc_key=doc_key,
                    source_kind="favorite",
                    session=item.get("chat") or "",
                    source_id=str(lid),
                    title=title,
                    text=text,
                    created_at=int(item.get("update_time") or 0),
                    backend="favorite_xml",
                    metadata={
                        "type_name": item.get("type_name"),
                        "tags": item.get("tags", []),
                        "url": item.get("url", ""),
                        "from_name": item.get("from_name", ""),
                    },
                )
                indexed += 1
            conn.commit()
        return {"status": "ok", "scanned": scanned, "indexed": indexed}

    def index_images(
        self,
        reader: Any,
        media_manager: Any,
        *,
        limit: int = 50,
        session: str = "",
        ocr_backend: Optional[OCRBackend] = None,
    ) -> Dict[str, Any]:
        """Decode local images cleanly and index extracted OCR text."""
        backend = ocr_backend or select_ocr_backend()
        if not backend.available():
            return {
                "status": "skipped",
                "reason": "No local OCR backend available",
                "backend": backend.name,
                "scanned": 0,
                "indexed": 0,
            }
        if reader is None or media_manager is None:
            return {
                "status": "skipped",
                "reason": "Reader or MediaManager unavailable",
                "backend": backend.name,
                "scanned": 0,
                "indexed": 0,
            }

        try:
            self._ensure_schema()
        except (sqlite3.Error, OSError) as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "backend": backend.name,
                "scanned": 0,
                "indexed": 0,
            }
        msgs = [
            m
            for m in reader.iter_media_messages(session=session, limit=max(limit * 3, 50))
            if int(m.get("type") or 0) == 3
        ]

        with contextlib.closing(sqlite3.connect(self.index_path)) as conn:
            already = self._load_processed_keys(conn, "image_ocr")
            pending_items: List[Tuple[str, Dict[str, Any], Path]] = []
            skipped_missing_key = 0
            skipped_unavailable = 0
            scanned = 0

            for m in msgs:
                if scanned >= limit:
                    break
                sess = str(m.get("session") or "")
                sid = str(m.get("server_id") or m.get("local_id") or "")
                doc_key = f"image_ocr:{sess}:{sid}"
                if doc_key in already:
                    continue
                scanned += 1
                try:
                    derived = media_manager.derive_image("default", sess, sid)
                    img_path = Path(derived.get("image_path") or derived.get("path") or "")
                    if img_path.is_file():
                        pending_items.append((doc_key, m, img_path))
                    else:
                        skipped_unavailable += 1
                except ImageKeyRequiredError:
                    skipped_missing_key += 1
                except (FileNotFoundError, MediaDecodeError, OSError, ValueError) as exc:
                    logger.debug("Image decode skipped for %s/%s: %s", sess, sid, exc)
                    skipped_unavailable += 1

            ocr_map = backend.extract_batch([item[2] for item in pending_items])
            indexed = 0
            for doc_key, m, img_path in pending_items:
                ocr_text = (ocr_map.get(str(img_path)) or "").strip()
                if ocr_text:
                    sess = str(m.get("session") or "")
                    sid = str(m.get("server_id") or m.get("local_id") or "")
                    self._upsert_entry(
                        conn,
                        doc_key=doc_key,
                        source_kind="image_ocr",
                        session=sess,
                        source_id=sid,
                        title=img_path.name,
                        text=ocr_text,
                        created_at=int(m.get("create_time") or 0),
                        backend=backend.name,
                        metadata={"file_name": img_path.name},
                    )
                    indexed += 1
                else:
                    self._mark_processed(conn, doc_key, "image_ocr", "empty_ocr")
            conn.commit()

        return {
            "status": "ok",
            "backend": backend.name,
            "scanned": scanned,
            "decoded": len(pending_items),
            "indexed": indexed,
            "skipped_missing_key": skipped_missing_key,
            "skipped_unavailable": skipped_unavailable,
        }

    def index_voice(
        self,
        reader: Any,
        media_manager: Any,
        *,
        limit: int = 50,
        session: str = "",
        transcriber: Optional[TranscriberBackend] = None,
        model_path: Optional[Union[str, Path]] = None,
        transcribe_cmd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Decode local SILK voice notes to WAV and index local Whisper transcripts."""
        stt = transcriber or select_transcriber(
            model_path=model_path, transcribe_cmd=transcribe_cmd
        )
        if not stt.available():
            return {
                "status": "skipped",
                "reason": stt.reason(),
                "backend": stt.name,
                "scanned": 0,
                "indexed": 0,
            }
        if reader is None or media_manager is None:
            return {
                "status": "skipped",
                "reason": "Reader or MediaManager unavailable",
                "backend": stt.name,
                "scanned": 0,
                "indexed": 0,
            }

        try:
            self._ensure_schema()
        except (sqlite3.Error, OSError) as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "backend": stt.name,
                "scanned": 0,
                "indexed": 0,
            }
        msgs = [
            m
            for m in reader.iter_media_messages(session=session, limit=max(limit * 3, 50))
            if int(m.get("type") or 0) == 34
        ]

        with contextlib.closing(sqlite3.connect(self.index_path)) as conn:
            already = self._load_processed_keys(conn, "voice")
            scanned = 0
            indexed = 0
            skipped_unavailable = 0
            decoder_missing_reason: Optional[str] = None

            for m in msgs:
                if scanned >= limit:
                    break
                sess = str(m.get("session") or "")
                sid = str(m.get("server_id") or m.get("local_id") or "")
                doc_key = f"voice:{sess}:{sid}"
                if doc_key in already:
                    continue
                scanned += 1
                try:
                    derived = media_manager.derive_audio("default", sess, sid)
                except AudioDecoderUnavailableError as exc:
                    decoder_missing_reason = str(exc)
                    break
                except (FileNotFoundError, MediaDecodeError, OSError, ValueError) as exc:
                    logger.debug("Audio decode skipped for %s/%s: %s", sess, sid, exc)
                    skipped_unavailable += 1
                    continue

                wav_path = Path(derived.get("wav_path") or derived.get("path") or "")
                if not wav_path.is_file():
                    skipped_unavailable += 1
                    continue

                transcript = (stt.transcribe(wav_path) or "").strip()
                if transcript:
                    self._upsert_entry(
                        conn,
                        doc_key=doc_key,
                        source_kind="voice",
                        session=sess,
                        source_id=sid,
                        title=f"Voice {sid}",
                        text=transcript,
                        created_at=int(m.get("create_time") or 0),
                        backend=stt.name,
                        metadata={"duration_ms": derived.get("duration_ms")},
                    )
                    indexed += 1
                else:
                    self._mark_processed(conn, doc_key, "voice", "empty_transcript")
            conn.commit()

        if decoder_missing_reason:
            return {
                "status": "skipped",
                "reason": decoder_missing_reason,
                "backend": stt.name,
                "scanned": scanned,
                "indexed": indexed,
                "skipped_unavailable": skipped_unavailable,
            }

        return {
            "status": "ok",
            "backend": stt.name,
            "scanned": scanned,
            "indexed": indexed,
            "skipped_unavailable": skipped_unavailable,
        }
