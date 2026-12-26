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

"""Lazy private SQLite FTS5 trigram index for Favorites, Vision OCR images, and Whisper voice transcripts."""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Protocol, Sequence, Tuple, Union

from chatvault_mcp.db.decompress import decompress_content
from chatvault_mcp.db.embeddings import (
    LocalEmbeddingClient,
    cosine_similarity_unit,
    pack_vector,
    rrf_fuse,
    unpack_vector,
)
from chatvault_mcp.db.media_crypto import (
    AudioDecoderUnavailableError,
    ImageKeyRequiredError,
    MediaDecodeError,
)
from chatvault_mcp.db.packed import extract_voice_transcript, voice_column
from chatvault_mcp.db.shards import md5_table
from chatvault_mcp.privacy import redact_sensitive
from chatvault_mcp.private_files import prepare_private_database

logger = logging.getLogger("chatvault_mcp.db.multimodal_index")

INDEX_FILENAME = "multimodal-index.sqlite"
_SQLITE_IN_CHUNK_SIZE = 500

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


_VISION_SCRIPT_HASH = hashlib.sha256(_VISION_SWIFT_SCRIPT.encode("utf-8")).hexdigest()[:12]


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
    """macOS Apple Vision OCR via cached compiled swiftc binary or /usr/bin/swift fallback."""

    name = "apple_vision"

    def __init__(
        self,
        swift_bin: str = "/usr/bin/swift",
        batch_size: int = 20,
        timeout_seconds: int = 60,
        cache_dir: Optional[Union[str, Path]] = None,
        swiftc_bin: Optional[str] = None,
    ) -> None:
        self.swift_bin = swift_bin
        self.batch_size = max(1, int(batch_size))
        self.timeout_seconds = max(5, int(timeout_seconds))
        self._cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._swiftc_bin = swiftc_bin

    def available(self) -> bool:
        return sys.platform == "darwin" and Path(self.swift_bin).is_file()

    def _resolve_swiftc(self) -> Optional[str]:
        if self._swiftc_bin is not None:
            return self._swiftc_bin if (self._swiftc_bin and Path(self._swiftc_bin).is_file()) else None
        sibling = Path(self.swift_bin).with_name("swiftc")
        if sibling.is_file():
            return str(sibling)
        if self.swift_bin == "/usr/bin/swift":
            found = shutil.which("swiftc")
            if found and Path(found).is_file():
                return found
        return None

    def _cache_binary_path(self) -> Path:
        base = self._cache_dir if self._cache_dir is not None else (Path.home() / ".cache" / "chatvault-mcp")
        return base / f"vision-ocr-{_VISION_SCRIPT_HASH}"

    def _ensure_compiled_binary(self) -> Optional[Path]:
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:
            return None
        target = self._cache_binary_path()
        cache_dir = target.parent
        uid = geteuid()

        # Verify cache_dir without following symlinks; create privately if absent
        try:
            st_dir = os.lstat(cache_dir)
        except FileNotFoundError:
            try:
                cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                st_dir = os.lstat(cache_dir)
            except OSError as exc:
                logger.debug("Cannot create Vision OCR cache dir %s: %s", cache_dir, exc)
                return None
        except OSError:
            return None

        if (
            stat.S_ISLNK(st_dir.st_mode)
            or not stat.S_ISDIR(st_dir.st_mode)
            or st_dir.st_uid != uid
        ):
            logger.debug("Rejecting unsafe Vision OCR cache dir: %s", cache_dir)
            return None
        if stat.S_IMODE(st_dir.st_mode) & 0o077:
            try:
                os.chmod(cache_dir, 0o700)
            except OSError:
                pass

        # Verify existing target binary is a regular owner-owned executable (never a symlink)
        try:
            st_target = os.lstat(target)
        except FileNotFoundError:
            st_target = None
        except OSError:
            return None

        if st_target is not None:
            if (
                stat.S_ISLNK(st_target.st_mode)
                or not stat.S_ISREG(st_target.st_mode)
                or st_target.st_uid != uid
                or not os.access(target, os.X_OK)
            ):
                logger.debug("Rejecting unsafe Vision OCR cached binary: %s", target)
                return None
            return target

        swiftc_exe = self._resolve_swiftc()
        if not swiftc_exe:
            return None

        try:
            with tempfile.TemporaryDirectory(prefix=".vision-build-", dir=str(cache_dir)) as tmp_dir:
                os.chmod(tmp_dir, 0o700)
                tmp_path = Path(tmp_dir)
                src_swift = tmp_path / "vision_ocr.swift"
                bin_path = tmp_path / "vision-ocr"
                src_swift.write_text(_VISION_SWIFT_SCRIPT, encoding="utf-8")
                proc = subprocess.run(
                    [swiftc_exe, "-O", str(src_swift), "-o", str(bin_path)],
                    text=True,
                    capture_output=True,
                    timeout=max(30, self.timeout_seconds),
                    check=False,
                )
                if proc.returncode != 0 or not bin_path.is_file():
                    logger.debug(
                        "swiftc compile failed (%s), falling back to %s -",
                        proc.returncode,
                        self.swift_bin,
                    )
                    return None
                os.chmod(bin_path, 0o700)
                if self._cache_dir is None:
                    from chatvault_mcp.maintenance.cache import install_vision
                    from chatvault_mcp.maintenance.common import MaintenanceError

                    try:
                        install_vision(bin_path, target)
                    except MaintenanceError:
                        return None
                else:
                    os.replace(bin_path, target)
                return target
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("swiftc compile error, falling back to swift -: %s", exc)
            return None

    def extract_batch(self, image_paths: Sequence[Path]) -> Dict[str, str]:
        paths = [str(Path(p)) for p in image_paths if Path(p).is_file()]
        out: Dict[str, str] = {p: "" for p in paths}
        if not paths or not self.available():
            return out

        compiled = self._ensure_compiled_binary()

        for start in range(0, len(paths), self.batch_size):
            chunk = paths[start : start + self.batch_size]
            proc: Optional[subprocess.CompletedProcess[str]] = None
            if compiled is not None:
                from chatvault_mcp.maintenance.cache import discard_failed_vision

                original = None
                try:
                    original = compiled.lstat()
                    proc = subprocess.run(
                        [str(compiled), *chunk],
                        text=True,
                        capture_output=True,
                        timeout=self.timeout_seconds,
                        check=False,
                    )
                    if proc.returncode != 0:
                        logger.debug(
                            "Compiled Vision OCR exited with %s (%s), falling back to %s -",
                            proc.returncode,
                            proc.stderr.strip()[:200],
                            self.swift_bin,
                        )
                        discard_failed_vision(compiled, original, custom=self._cache_dir is not None)
                        compiled = None
                        proc = None
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.debug("Compiled Vision OCR invocation failed, falling back: %s", exc)
                    if original is not None:
                        discard_failed_vision(compiled, original, custom=self._cache_dir is not None)
                    compiled = None
                    proc = None

            if proc is None:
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
        home / ".local/share/chatvault-mcp/models",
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


_BREW_PREFIXES = (Path("/opt/homebrew"), Path("/usr/local"))


def _homebrew_whisper() -> str:
    if sys.platform != "darwin":
        return ""
    for prefix in _BREW_PREFIXES:
        try:
            # Brew links bin/whisper-cli into its Cellar. Reject unrelated targets.
            path = (prefix / "bin/whisper-cli").resolve(strict=True)
            info = path.stat()
            if (
                path.is_relative_to(prefix)
                and stat.S_ISREG(info.st_mode)
                and info.st_uid in (0, os.geteuid())
                and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                and os.access(path, os.X_OK)
            ):
                return str(path)
        except (OSError, RuntimeError):
            continue
    return ""


class WhisperCliTranscriber:
    """Local whisper.cpp CLI transcriber."""

    name = "whisper_cli"

    def __init__(
        self,
        model_path: Optional[Union[str, Path]] = None,
        binary: Optional[str] = None,
        language: str = "auto",
        prompt: str = "",
        timeout_seconds: int = 120,
        runner: Optional[Callable] = None,
    ) -> None:
        self.binary = binary or shutil.which("whisper-cli") or _homebrew_whisper()
        self.model_path = _discover_whisper_model(model_path)
        self.language = language or "auto"
        self.prompt = " ".join(str(prompt or "").split())
        self.timeout_seconds = max(10, int(timeout_seconds))
        self.runner = runner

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
            return "No Whisper ggml model configured or discovered (set CHATVAULT_WHISPER_MODEL)"
        return "ready"

    def transcribe(self, wav_path: Path) -> str:
        if not self.available() or not Path(wav_path).is_file():
            return ""
        try:
            cmd = [
                self.binary,
                "-m",
                str(self.model_path),
                "-l",
                self.language,
                "-nt",
                "-np",
                "-f",
                str(wav_path),
            ]
            if self.prompt:
                cmd += ["--prompt", self.prompt]
            proc = (self.runner or subprocess.run)(
                cmd,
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

    def __init__(self, cmd_template: str, timeout_seconds: int = 120, *, runner: Optional[Callable] = None) -> None:
        self.cmd_template = (cmd_template or "").strip()
        self.timeout_seconds = max(10, int(timeout_seconds))
        self.runner = runner

    @staticmethod
    def _split_command(cmd_template: str) -> List[str]:
        parts = shlex.split(cmd_template, posix=(os.name != "nt"))
        if os.name == "nt":
            cleaned: List[str] = []
            for part in parts:
                if len(part) >= 2 and part[0] == part[-1] and part[0] in ('"', "'"):
                    part = part[1:-1]
                cleaned.append(part)
            return cleaned
        return parts

    def available(self) -> bool:
        if not self.cmd_template:
            return False
        parts = self._split_command(self.cmd_template)
        if not parts:
            return False
        exe = parts[0]
        return bool(Path(exe).is_file() or shutil.which(exe))

    def reason(self) -> str:
        return "ready" if self.available() else "Configured transcribe_cmd executable not found"

    def transcribe(self, wav_path: Path) -> str:
        if not self.available() or not Path(wav_path).is_file():
            return ""
        raw_parts = self._split_command(self.cmd_template)
        has_placeholder = any("{wav}" in part for part in raw_parts)
        argv = [part.replace("{wav}", str(wav_path)) for part in raw_parts]
        if not has_placeholder:
            argv.append(str(wav_path))
        try:
            proc = (self.runner or subprocess.run)(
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
    language: str = "auto",
    prompt: str = "",
) -> TranscriberBackend:
    """Pick configured CommandTranscriber or WhisperCliTranscriber, or NullTranscriber."""
    if transcribe_cmd and transcribe_cmd.strip():
        cmd = CommandTranscriber(transcribe_cmd)
        if cmd.available():
            return cmd
        return NullTranscriber(cmd.reason())
    whisper = WhisperCliTranscriber(model_path=model_path, language=language, prompt=prompt)
    if whisper.available():
        return whisper
    return NullTranscriber(whisper.reason())


def _escape_like(token: str) -> str:
    return token.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def image_ocr_source(media_manager: Any, session: str, sid: str, derived: dict) -> str:
    """An empty string is reserved for legacy entries whose source was never recorded."""
    variant = derived.get("variant") or "unknown"
    if derived.get("fallback_from") and hasattr(media_manager, "image_ocr_source"):
        try:
            return media_manager.image_ocr_source(session, sid, variant)
        except (OSError, ValueError, sqlite3.Error):
            pass
    return variant


def retry_empty_ocr(media_manager: Any, session: str, sid: str, source: str) -> str | None:
    """Return the next attempt stamp, or None if this source was already tried."""
    variant = source.partition(":")[0] or "unavailable"
    probe = getattr(media_manager, "image_ocr_source", None)
    if not probe or variant == "hd":
        return None if source else variant
    try:
        current = probe(session, sid, variant)
    except (OSError, ValueError, sqlite3.Error):
        return None if source else variant
    if not source:
        return current
    if current in (variant, source):
        return None
    # A shell and a GUI can see different decoders. Remember both attempts
    # for this file generation instead of alternating between the two stamps.
    prefix, _, capability = current.rpartition(":")
    previous, _, tried = source.rpartition(":")
    if prefix and previous == prefix:
        if capability in tried.split(","):
            return None
        return source + "," + capability
    return current


def merge_ocr_attempt(source: str, attempt: str | None) -> str:
    """Keep the full attempt history when OCR used the same fallback again."""
    if attempt and source.partition(":")[0] == attempt.partition(":")[0]:
        return attempt
    return source


_ENTRY_COLUMNS = """e.doc_key, e.source_kind, e.session, e.source_id, e.title, e.text,
    e.created_at, e.indexed_at, e.backend, e.metadata_json"""
_BRIEF_COLUMNS = """e.doc_key, e.source_kind, e.session, e.source_id, '' AS title, '' AS text,
    e.created_at, e.indexed_at, '' AS backend, '' AS metadata_json"""
# A favorite saved from a group belongs to both the group and its speaker.
_SESSION_SQL = """(e.session = ? OR CASE WHEN e.source_kind = 'favorite' AND json_valid(e.metadata_json)
    THEN NULLIF(?, '') IN (json_extract(e.metadata_json, '$.from_user'), json_extract(e.metadata_json, '$.chat')) END)"""


class IndexReadError(sqlite3.Error):
    """The index itself could not be read, as opposed to a chat or favorites database."""


class MultimodalIndex:
    """Lazy private SQLite FTS5 trigram index stored in decrypted_dir/multimodal-index.sqlite."""

    def __init__(self, decrypted_or_index_path: Union[str, Path]) -> None:
        p = Path(decrypted_or_index_path)
        self.index_path = p if p.suffix == ".sqlite" or p.name.endswith(".db") else p / INDEX_FILENAME
        self._lock = threading.RLock()

    def exists(self) -> bool:
        return self.index_path.is_file()

    def _connect_rw(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.index_path, timeout=15.0)
        conn.execute("PRAGMA busy_timeout = 15000;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _ensure_schema(self) -> None:
        with self._lock:
            prepare_private_database(self.index_path)
            with contextlib.closing(self._connect_rw()) as conn:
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
                    CREATE TABLE IF NOT EXISTS index_cursors (
                        scope TEXT PRIMARY KEY,
                        last_create_time INTEGER NOT NULL DEFAULT 0,
                        last_local_id INTEGER NOT NULL DEFAULT 0,
                        updated_at INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS index_embeddings (
                        doc_key TEXT PRIMARY KEY,
                        model TEXT NOT NULL,
                        dim INTEGER NOT NULL,
                        content_hash TEXT NOT NULL,
                        vector BLOB NOT NULL,
                        updated_at INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS idx_index_embeddings_model
                        ON index_embeddings(model, dim);
                    CREATE TABLE IF NOT EXISTS index_fts_rowids (
                        doc_key TEXT PRIMARY KEY,
                        fts_rowid INTEGER NOT NULL
                    );
                    """
                )
                conn.execute("BEGIN IMMEDIATE")
                if "ocr_source" not in {row[1] for row in conn.execute("PRAGMA table_info(processed_assets)")}:
                    conn.execute("ALTER TABLE processed_assets ADD COLUMN ocr_source TEXT NOT NULL DEFAULT ''")
                self._backfill_fts_rowid_map(conn)
                conn.commit()

    def _connect_ro(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            f"{self.index_path.resolve().as_uri()}?mode=ro",
            uri=True,
            timeout=15.0,
        )
        conn.execute("PRAGMA busy_timeout = 15000;")
        conn.row_factory = sqlite3.Row
        return conn

    @contextlib.contextmanager
    def snapshot(self, conn: Optional[sqlite3.Connection] = None) -> Iterator[sqlite3.Connection]:
        """Keep several reads on one version of the index; an open snapshot is reused."""
        if conn is not None:
            yield conn
            return
        try:
            own = self._connect_ro()
        except sqlite3.Error as exc:
            raise IndexReadError(str(exc)) from exc
        with contextlib.closing(own):
            own.execute("BEGIN")
            yield own

    @staticmethod
    def _advance_cursor_monotonic(
        conn: sqlite3.Connection,
        scope: str,
        high_ct: int,
        high_lid: int,
    ) -> None:
        """Advance index_cursors monotonically so a slower writer can never regress it."""
        conn.execute(
            """
            INSERT INTO index_cursors(scope, last_create_time, last_local_id, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(scope) DO UPDATE SET
                last_create_time = excluded.last_create_time,
                last_local_id = excluded.last_local_id,
                updated_at = excluded.updated_at
            WHERE excluded.last_create_time > index_cursors.last_create_time
               OR (
                   excluded.last_create_time = index_cursors.last_create_time
                   AND excluded.last_local_id > index_cursors.last_local_id
               );
            """,
            (scope, int(high_ct), int(high_lid), int(time.time())),
        )

    @staticmethod
    def _backfill_fts_rowid_map(conn: sqlite3.Connection) -> None:
        """Keep matching legacy rows and rebuild only missing or inconsistent documents."""
        if conn.execute("SELECT 1 FROM index_fts_rowids LIMIT 1").fetchone():
            return
        # A larger rowid does not imply newer content after a downgrade.
        conn.execute(
            """
            INSERT INTO index_fts_rowids(doc_key, fts_rowid)
            SELECT f.doc_key, MAX(f.rowid)
            FROM index_fts f CROSS JOIN index_entries e ON e.doc_key=f.doc_key
            WHERE f.title=e.title AND f.text=e.text AND f.source_kind=e.source_kind AND f.session=e.session
            GROUP BY f.doc_key
            """
        )
        conn.execute("DELETE FROM index_fts WHERE rowid NOT IN (SELECT fts_rowid FROM index_fts_rowids)")
        # Materialize only missing IDs before modifying the map used for the join.
        conn.execute(
            """
            CREATE TEMP TABLE missing_fts AS
            SELECT e.doc_key FROM index_entries e
            LEFT JOIN index_fts_rowids m ON e.doc_key=m.doc_key WHERE m.doc_key IS NULL
            """
        )
        for (doc_key,) in conn.execute("SELECT doc_key FROM missing_fts"):
            cur = conn.execute(
                "INSERT INTO index_fts(doc_key, source_kind, session, title, text) "
                "SELECT doc_key, source_kind, session, title, text FROM index_entries WHERE doc_key=?",
                (doc_key,),
            )
            conn.execute("INSERT INTO index_fts_rowids VALUES (?, ?)", (doc_key, cur.lastrowid))
        conn.execute("DROP TABLE temp.missing_fts")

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
        # Serialize the existence check with writers that predate the rowid map.
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            """
            SELECT f.rowid FROM index_entries e
            LEFT JOIN index_fts_rowids m ON m.doc_key=e.doc_key
            LEFT JOIN index_fts f ON f.rowid=m.fts_rowid AND f.doc_key=e.doc_key
            WHERE e.doc_key=?
            """,
            (doc_key,),
        ).fetchone()
        rowid = existing[0] if existing else None
        if existing and rowid is None:
            # A legacy writer may have changed a whole batch. Repair once, never
            # scan UNINDEXED doc_key for every stale document in that batch.
            conn.execute("DELETE FROM index_fts_rowids")
            self._backfill_fts_rowid_map(conn)
            rowid = conn.execute(
                "SELECT fts_rowid FROM index_fts_rowids WHERE doc_key=?", (doc_key,)
            ).fetchone()[0]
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
        cur = conn.execute(
            "INSERT OR REPLACE INTO index_fts(rowid, doc_key, source_kind, session, title, text) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rowid, doc_key, source_kind, session, title, text),
        )
        fts_rowid = cur.lastrowid
        conn.execute(
            """
            INSERT INTO index_fts_rowids(doc_key, fts_rowid) VALUES (?, ?)
            ON CONFLICT(doc_key) DO UPDATE SET fts_rowid = excluded.fts_rowid;
            """,
            (doc_key, fts_rowid),
        )
        conn.execute(
            """
            INSERT INTO processed_assets(doc_key, source_kind, processed_at, status)
            VALUES (?, ?, ?, 'indexed')
            ON CONFLICT(doc_key) DO UPDATE SET processed_at=excluded.processed_at, status='indexed', ocr_source='';
            """,
            (doc_key, source_kind, now),
        )

    def _mark_processed(
        self, conn: sqlite3.Connection, doc_key: str, source_kind: str, status: str, ocr_source: str = ""
    ) -> None:
        conn.execute(
            """
            INSERT INTO processed_assets(doc_key, source_kind, processed_at, status, ocr_source)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(doc_key) DO UPDATE SET processed_at=excluded.processed_at, status=excluded.status,
                ocr_source=excluded.ocr_source
            WHERE processed_assets.status != 'indexed';
            """,
            (doc_key, source_kind, int(time.time()), status, ocr_source),
        )

    def _load_processed_keys(self, conn: sqlite3.Connection, source_kind: str) -> set[str]:
        rows = conn.execute(
            "SELECT doc_key FROM processed_assets WHERE source_kind = ?;",
            (source_kind,),
        ).fetchall()
        return {str(r[0]) for r in rows}

    def stats(self) -> Dict[str, Any]:
        """Return index counts without creating index_path if missing."""
        empty_emb = {"total": 0, "models": []}
        if not self.exists():
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "exists": False,
                "index_name": self.index_path.name,
                "total": 0,
                "by_kind": {},
                "embeddings": empty_emb,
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
                        "embeddings": empty_emb,
                        "last_indexed_at": None,
                    }
                rows = conn.execute(
                    "SELECT source_kind, COUNT(*) AS cnt FROM index_entries GROUP BY source_kind;"
                ).fetchall()
                by_kind = {str(r["source_kind"]): int(r["cnt"]) for r in rows}
                last_row = conn.execute("SELECT MAX(indexed_at) FROM index_entries;").fetchone()
                last_indexed = int(last_row[0]) if last_row and last_row[0] is not None else None
                emb_models: List[Dict[str, Any]] = []
                emb_total = 0
                if "index_embeddings" in tables:
                    emb_rows = conn.execute(
                        "SELECT model, dim, COUNT(*) AS cnt FROM index_embeddings "
                        "GROUP BY model, dim ORDER BY cnt DESC, model ASC;"
                    ).fetchall()
                    for er in emb_rows:
                        cnt = int(er["cnt"])
                        emb_total += cnt
                        emb_models.append(
                            {
                                "model": str(er["model"]),
                                "dim": int(er["dim"]),
                                "count": cnt,
                            }
                        )
                return {
                    "schema": "wechat.core.v1",
                    "available": True,
                    "exists": True,
                    "index_name": self.index_path.name,
                    "total": sum(by_kind.values()),
                    "by_kind": by_kind,
                    "embeddings": {"total": emb_total, "models": emb_models},
                    "last_indexed_at": last_indexed,
                }
        except sqlite3.Error as exc:
            logger.debug("Error reading multimodal index stats: %s", exc)
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "exists": True,
                "index_name": self.index_path.name,
                "total": 0,
                "by_kind": {},
                "embeddings": empty_emb,
                "last_indexed_at": None,
                "error": redact_sensitive(str(exc)),
            }

    @staticmethod
    def _row_to_entry(r: sqlite3.Row) -> Dict[str, Any]:
        try:
            meta = json.loads(r["metadata_json"] or "{}")
        except json.JSONDecodeError:
            meta = {}
        return {
            "doc_key": r["doc_key"],
            "source_kind": r["source_kind"],
            "session": r["session"],
            "source_id": r["source_id"],
            "title": r["title"],
            "text": r["text"],
            "created_at": r["created_at"],
            "indexed_at": r["indexed_at"],
            "backend": r["backend"],
            "metadata": meta if isinstance(meta, dict) else {},
        }

    def get_entries_by_keys(self, doc_keys: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        """Batch-fetch index entries by doc_key using chunked parameterized IN queries.

        Fast no-op returning ``{}`` without creating the SQLite file when the index does not exist.
        """
        keys = list(dict.fromkeys(str(k) for k in doc_keys if k))
        if not keys or not self.exists():
            return {}
        try:
            with self.snapshot() as conn:
                return self.read_entries(conn, keys)
        except sqlite3.Error as exc:
            logger.debug("Multimodal batch entry lookup failed: %s", exc)
            return {}

    def read_entries(self, conn: sqlite3.Connection, keys: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for start in range(0, len(keys), _SQLITE_IN_CHUNK_SIZE):
            chunk = keys[start : start + _SQLITE_IN_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            try:
                rows = conn.execute(
                    f"SELECT {_ENTRY_COLUMNS} FROM index_entries e WHERE e.doc_key IN ({placeholders});", chunk
                ).fetchall()
            except sqlite3.Error as exc:
                raise IndexReadError(str(exc)) from exc
            out.update((str(row["doc_key"]), self._row_to_entry(row)) for row in rows)
        return out

    def get_processed_statuses(self, doc_keys: Sequence[str]) -> Dict[str, str]:
        return {key: status for key, (status, _) in self.get_processed_assets(doc_keys).items()}

    def get_processed_assets(self, doc_keys: Sequence[str]) -> Dict[str, tuple[str, str]]:
        """Read status and optional OCR provenance, including before the first schema upgrade."""
        keys = list(dict.fromkeys(str(k) for k in doc_keys if k))
        if not keys or not self.exists():
            return {}

        out: Dict[str, tuple[str, str]] = {}
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                for start in range(0, len(keys), _SQLITE_IN_CHUNK_SIZE):
                    chunk = keys[start : start + _SQLITE_IN_CHUNK_SIZE]
                    placeholders = ",".join("?" for _ in chunk)
                    rows = conn.execute(
                        f"SELECT * FROM processed_assets WHERE doc_key IN ({placeholders});",
                        chunk,
                    ).fetchall()
                    for row in rows:
                        source = row["ocr_source"] if "ocr_source" in row.keys() else ""
                        out[str(row["doc_key"])] = str(row["status"] or ""), str(source or "")
        except sqlite3.Error as exc:
            logger.debug("Multimodal batch processed status lookup failed: %s", exc)
        return out

    def upsert_media_entry(
        self,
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
    ) -> bool:
        """Persist one derived media entry so future cached reads hit the index."""
        try:
            self._ensure_schema()
            with self._lock:
                with contextlib.closing(self._connect_rw()) as conn:
                    self._upsert_entry(
                        conn,
                        doc_key=doc_key,
                        source_kind=source_kind,
                        session=session,
                        source_id=source_id,
                        title=title,
                        text=text,
                        created_at=created_at,
                        backend=backend,
                        metadata=metadata,
                    )
                    conn.commit()
            return True
        except (sqlite3.Error, OSError) as exc:
            logger.debug("Failed to persist derived media entry %s: %s", doc_key, exc)
            return False

    def claim_ocr_retry(self, key: str, source: str, attempt: str) -> bool:
        """Reserve one retry before decoding, including for missing or unreadable files."""
        try:
            self._ensure_schema()
            with self._lock, contextlib.closing(self._connect_rw()) as conn, conn:
                return conn.execute(
                    """UPDATE processed_assets SET ocr_source=?, processed_at=?
                       WHERE doc_key=? AND status='empty_ocr' AND ocr_source=?""",
                    (attempt, int(time.time()), key, source),
                ).rowcount == 1
        except (OSError, sqlite3.Error):
            return False

    def mark_media_processed(
        self, doc_key: str, source_kind: str, status: str, *, ocr_source: str = ""
    ) -> bool:
        """Record a non-text processing status (e.g. empty_ocr, empty_transcript, unsupported)."""
        try:
            self._ensure_schema()
            with self._lock:
                with contextlib.closing(self._connect_rw()) as conn:
                    self._mark_processed(conn, doc_key, source_kind, status, ocr_source)
                    conn.commit()
            return True
        except (sqlite3.Error, OSError) as exc:
            logger.debug("Failed to mark media processed %s: %s", doc_key, exc)
            return False

    def search(
        self,
        query: str,
        *,
        kind: Optional[str] = None,
        exclude_kinds: Optional[Sequence[str]] = None,
        session: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
        brief: bool = False,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Search indexed Favorites, OCR images, and voice transcripts cleanly.

        ``brief`` returns every match without its title, text or metadata.
        """
        limit = 2**63 - 1 if brief else max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        raw_q = (query or "").strip()
        if not raw_q or not self.exists():
            return {
                "schema": "wechat.core.v1",
                "available": self.exists(),
                "mode": "lexical",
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
        if exclude_kinds:
            excluded = [str(k).strip() for k in exclude_kinds if str(k).strip()]
            if excluded:
                where.append(f"e.source_kind NOT IN ({','.join('?' for _ in excluded)})")
                params.extend(excluded)
        if session:
            where.append(_SESSION_SQL)
            params.extend([session.strip()] * 2)

        try:
            with self.snapshot(conn) as conn:
                if use_fts:
                    fts_expr = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
                    # Older writers can leave duplicate and stale shadow rows.
                    # Keep reads read-only and filter before both count and pagination.
                    where_sql = " AND ".join(["f.title=e.title", "f.text=e.text", *where])
                    total = conn.execute(
                        f"""
                        SELECT COUNT(DISTINCT e.doc_key)
                        FROM index_fts f
                        JOIN index_entries e ON e.doc_key = f.doc_key
                        WHERE index_fts MATCH ? AND {where_sql};
                        """,
                        (fts_expr, *params),
                    ).fetchone()[0]
                    rows = conn.execute(
                        f"""
                        SELECT {_BRIEF_COLUMNS if brief else _ENTRY_COLUMNS}
                        FROM index_fts f
                        JOIN index_entries e ON e.doc_key = f.doc_key
                        WHERE index_fts MATCH ? AND {where_sql}
                        GROUP BY e.doc_key
                        ORDER BY e.created_at DESC, e.indexed_at DESC, e.doc_key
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
                        SELECT {_BRIEF_COLUMNS if brief else _ENTRY_COLUMNS}
                        FROM index_entries e
                        {where_sql}
                        ORDER BY e.created_at DESC, e.indexed_at DESC, e.doc_key
                        LIMIT ? OFFSET ?;
                        """,
                        (*all_params, limit, offset),
                    ).fetchall()
        except sqlite3.Error as exc:
            logger.debug("Multimodal index search failed: %s", exc)
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "mode": "lexical",
                "query": query,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
                "error": redact_sensitive(str(exc)),
            }

        results = [self._row_to_entry(r) for r in rows]
        return {
            "schema": "wechat.core.v1",
            "available": True,
            "mode": "lexical",
            "query": query,
            "results": results,
            "total": int(total),
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(results)) < int(total),
        }

    def get_voice_transcript(
        self,
        session: str,
        source_ids: Sequence[str],
    ) -> Optional[str]:
        """Look up an indexed voice transcript by session and candidate IDs without creating the DB."""
        if not self.exists() or not session:
            return None
        candidates: List[str] = []
        seen: set[str] = set()
        for raw_sid in source_ids:
            sid = str(raw_sid or "").strip()
            if not sid or sid == "0":
                continue
            key = f"voice:{session}:{sid}"
            if key not in seen:
                seen.add(key)
                candidates.append(key)
        if not candidates:
            return None
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                placeholders = ",".join("?" for _ in candidates)
                rows = conn.execute(
                    f"SELECT doc_key, text FROM index_entries "
                    f"WHERE source_kind = 'voice' AND doc_key IN ({placeholders});",
                    candidates,
                ).fetchall()
        except sqlite3.Error as exc:
            logger.debug("Voice transcript lookup skipped: %s", exc)
            return None
        by_key = {str(r["doc_key"]): str(r["text"] or "").strip() for r in rows}
        for key in candidates:
            if by_key.get(key):
                return by_key[key]
        return None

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
            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "indexed": 0,
            }
        indexed = 0
        scanned = 0
        with self._lock:
            with contextlib.closing(self._connect_rw()) as conn:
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
                        session=item.get("chat") or item.get("from_user") or "",
                        source_id=str(lid),
                        title=title,
                        text=text,
                        created_at=int(item.get("update_time") or 0),
                        backend="favorite_xml",
                        metadata={
                            "type_name": item.get("type_name"),
                            "tags": item.get("tags", []),
                            "url": item.get("url", ""),
                            "from_user": item.get("from_user", ""),
                            "from_name": item.get("from_name", ""),
                            "chat": item.get("chat", ""),
                            "chat_name": item.get("chat_name", ""),
                            "source_from_users": list(item.get("_source_from_users") or ()),
                            "source_chats": list(item.get("_source_chats") or ()),
                            "has_nested_items": bool(item.get("items")),
                            "sources_complete": True,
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

        keys = [f"image_ocr:{m.get('session') or ''}:{m.get('server_id') or m.get('local_id') or ''}" for m in msgs]
        already = self.get_processed_assets(keys)

        pending_items: List[Tuple[str, Dict[str, Any], Path, str]] = []
        skipped_missing_key = 0
        skipped_unavailable = 0
        scanned = 0

        for m, doc_key in zip(msgs, keys):
            if scanned >= limit:
                break
            sess = str(m.get("session") or "")
            sid = str(m.get("server_id") or m.get("local_id") or "")
            attempt = None
            if doc_key in already:
                status, source = already[doc_key]
                if status != "empty_ocr":
                    continue
                attempt = retry_empty_ocr(media_manager, sess, sid, source)
                if not attempt or not self.claim_ocr_retry(doc_key, source, attempt):
                    continue
            scanned += 1
            try:
                derived = media_manager.derive_image("default", sess, sid)
                img_path = Path(derived.get("image_path") or derived.get("path") or "")
                if img_path.is_file():
                    used = image_ocr_source(media_manager, sess, sid, derived)
                    pending_items.append((doc_key, m, img_path, merge_ocr_attempt(used, attempt)))
                else:
                    skipped_unavailable += 1
            except ImageKeyRequiredError:
                skipped_missing_key += 1
            except (FileNotFoundError, MediaDecodeError, OSError, ValueError) as exc:
                logger.debug("Image decode skipped for %s/%s: %s", sess, sid, exc)
                skipped_unavailable += 1

        ocr_map = backend.extract_batch([item[2] for item in pending_items]) if pending_items else {}
        indexed = 0
        with self._lock:
            with contextlib.closing(self._connect_rw()) as conn:
                for doc_key, m, img_path, source in pending_items:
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
                        self._mark_processed(conn, doc_key, "image_ocr", "empty_ocr", source)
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

        with self._lock:
            with contextlib.closing(self._connect_rw()) as conn:
                already = self._load_processed_keys(conn, "voice")

        scanned = 0
        indexed = 0
        skipped_unavailable = 0
        decoder_missing_reason: Optional[str] = None
        prepared_voice: List[Tuple[str, str, str, int, Optional[str], Dict[str, Any]]] = []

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
            prepared_voice.append(
                (
                    doc_key,
                    sess,
                    sid,
                    int(m.get("create_time") or 0),
                    transcript or None,
                    {"duration_ms": derived.get("duration_ms")},
                )
            )

        if prepared_voice:
            with self._lock:
                with contextlib.closing(self._connect_rw()) as conn:
                    for doc_key, sess, sid, ct, transcript, meta in prepared_voice:
                        if transcript:
                            self._upsert_entry(
                                conn,
                                doc_key=doc_key,
                                source_kind="voice",
                                session=sess,
                                source_id=sid,
                                title=f"Voice {sid}",
                                text=transcript,
                                created_at=ct,
                                backend=stt.name,
                                metadata=meta,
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

    def index_files(
        self,
        reader: Any,
        media_manager: Any,
        *,
        limit: int = 50,
        session: str = "",
        max_chars: int = 20000,
        page_limit: int = 20,
    ) -> Dict[str, Any]:
        """Extract bounded text from local file attachments and index into FTS5."""
        if reader is None or media_manager is None:
            return {
                "status": "skipped",
                "reason": "Reader or MediaManager unavailable",
                "scanned": 0,
                "indexed": 0,
            }

        try:
            self._ensure_schema()
        except (sqlite3.Error, OSError) as exc:
            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "scanned": 0,
                "indexed": 0,
            }

        eff_limit = max(1, int(limit))
        eff_max_chars = max(100, min(int(max_chars), 100_000))
        eff_page_limit = max(1, min(int(page_limit), 50))
        msgs = [
            m
            for m in reader.iter_media_messages(session=session, limit=max(eff_limit * 3, 50))
            if int(m.get("type") or 0) == 49
            and media_manager.parse_media_reference(m).get("media_type") == "file"
        ]

        with self._lock:
            with contextlib.closing(self._connect_rw()) as conn:
                already = self._load_processed_keys(conn, "file")

        scanned = 0
        indexed = 0
        skipped_unavailable = 0
        skipped_unsupported = 0
        skipped_error = 0
        file_ops: List[Tuple[str, Any]] = []

        for m in msgs:
            if scanned >= eff_limit:
                break
            sess = str(m.get("session") or "")
            sid = str(m.get("server_id") or m.get("local_id") or "")
            doc_key = f"file:{sess}:{sid}"
            if doc_key in already:
                continue
            scanned += 1
            ref = media_manager.parse_media_reference(m)
            fallback_title = str(ref.get("title") or sid)

            try:
                res = media_manager.extract_file_text(
                    "default",
                    sess,
                    sid,
                    max_chars=eff_max_chars,
                    page_start=1,
                    page_limit=eff_page_limit,
                )
            except FileNotFoundError:
                skipped_unavailable += 1
                continue
            except (MediaDecodeError, OSError, ValueError) as exc:
                logger.debug("File extract skipped for %s/%s: %s", sess, sid, exc)
                skipped_error += 1
                continue

            status = str(res.get("status") or "")
            if status == "ok":
                doc_text = str(res.get("text") or "").strip()
                if doc_text:
                    fname = str(res.get("file_name") or fallback_title)
                    file_ops.append(
                        (
                            "upsert",
                            {
                                "doc_key": doc_key,
                                "source_kind": "file",
                                "session": sess,
                                "source_id": sid,
                                "title": fname,
                                "text": doc_text,
                                "created_at": int(m.get("create_time") or 0),
                                "backend": str(res.get("backend") or "doc_parser"),
                                "metadata": {
                                    "file_name": fname,
                                    "format": str(res.get("format") or ""),
                                    "total_pages": int(res.get("total_pages") or 0),
                                    "truncated": bool(res.get("truncated", False)),
                                },
                            },
                        )
                    )
                else:
                    file_ops.append(("mark", (doc_key, "empty_text")))
            elif status == "unsupported":
                file_ops.append(("mark", (doc_key, "unsupported")))
                skipped_unsupported += 1
            elif status == "unavailable":
                skipped_unavailable += 1
            else:
                skipped_error += 1

        if file_ops:
            with self._lock:
                with contextlib.closing(self._connect_rw()) as conn:
                    for op_kind, payload in file_ops:
                        if op_kind == "upsert":
                            self._upsert_entry(conn, **payload)
                            indexed += 1
                        else:
                            dk, st = payload
                            self._mark_processed(conn, dk, "file", st)
                    conn.commit()

        return {
            "status": "ok",
            "scanned": scanned,
            "indexed": indexed,
            "skipped_unavailable": skipped_unavailable,
            "skipped_unsupported": skipped_unsupported,
            "skipped_error": skipped_error,
        }

    def index_chats(
        self,
        reader: Any,
        *,
        session: str = "",
        limit: Optional[int] = None,
        batch_size: int = 500,
    ) -> Dict[str, Any]:
        """Opt-in incremental FTS5 indexing of chat messages using per-table cursors."""
        if reader is None:
            return {"status": "skipped", "reason": "Reader unavailable", "scanned": 0, "indexed": 0}

        try:
            self._ensure_schema()
        except (sqlite3.Error, OSError) as exc:
            return {
                "status": "error",
                "reason": redact_sensitive(str(exc)),
                "scanned": 0,
                "indexed": 0,
            }

        batch_size = max(1, int(batch_size))
        if limit is not None and int(limit) <= 0:
            return {"status": "ok", "tables": 0, "scanned": 0, "indexed": 0}
        row_limit = int(limit) if limit is not None else None

        table_to_session: Dict[str, str] = {}
        if session:
            table_to_session[md5_table(session)] = session
        else:
            for db_path, sql in (
                (getattr(reader, "session_db", None), "SELECT username FROM SessionTable;"),
                (getattr(reader, "contact_db", None), "SELECT username FROM contact;"),
            ):
                if db_path is not None and Path(db_path).is_file():
                    try:
                        with contextlib.closing(
                            sqlite3.connect(
                                f"{Path(db_path).resolve().as_uri()}?mode=ro",
                                uri=True,
                                timeout=15.0,
                            )
                        ) as meta_conn:
                            meta_conn.execute("PRAGMA busy_timeout = 15000;")
                            for (uname,) in meta_conn.execute(sql).fetchall():
                                if uname:
                                    table_to_session.setdefault(md5_table(str(uname)), str(uname))
                    except sqlite3.Error:
                        pass

        # Phase 1: discover target tables briefly under reader.shards.pinned(), then release.
        with reader.shards.pinned():
            if not reader.shards.discover_shards():
                return {"status": "ok", "tables": 0, "scanned": 0, "indexed": 0}
            if session:
                tname = md5_table(session)
                target_tables = [tname] if reader.shards.table_exists_anywhere(tname) else []
            else:
                target_tables = list(reader.shards.list_all_chat_tables())

        if not target_tables:
            return {"status": "ok", "tables": 0, "scanned": 0, "indexed": 0}

        # Load current cursors once under index lock.
        with self._lock:
            with contextlib.closing(self._connect_rw()) as idx_conn:
                cursor_rows = idx_conn.execute(
                    "SELECT scope, last_create_time, last_local_id FROM index_cursors;"
                ).fetchall()
                cursors: Dict[str, Tuple[int, int]] = {
                    str(r[0]): (int(r[1]), int(r[2])) for r in cursor_rows
                }

        def _fetch_table_chunk(
            tname: str,
            after_ct: int,
            after_lid: int,
            chunk_limit: int,
            *,
            strict_cap: bool,
            refresh_before: Optional[Tuple[int, int]],
        ) -> Tuple[List[Tuple[int, int, Tuple[Any, ...], Optional[str]]], bool]:
            """Fetch one bounded chunk from shards under a short reader.shards.pinned() hold."""
            safe_tname = tname.replace('"', '""')
            # A later process may have service messages disabled. Keep these
            # opt-in rows out of the persistent personal chat index and its cursors.
            where_sql = "WHERE (create_time > ? OR (create_time = ? AND local_id > ?))"
            order_sql = "ORDER BY create_time ASC, local_id ASC"
            params = (after_ct, after_ct, after_lid, chunk_limit)
            if refresh_before and (after_ct, after_lid) < refresh_before:
                # Weixin fills or clears the cache in place, without advancing the message cursor.
                where_sql = (
                    "WHERE (create_time, local_id) > (?, ?) AND "
                    "((local_type & 4294967295) = 34 OR (create_time, local_id) > (?, ?))"
                )
                params = (after_ct, after_lid, *refresh_before, chunk_limit)

            with reader.shards.pinned():
                conn = reader.shards.get_connection()
                attached_tables = set(reader.shards.list_chat_tables())
                overflow_tables = reader.shards.get_overflow_tables()
                overflow_entries = [
                    (label, db) for label, db in overflow_tables.get(tname, ()) if not label.startswith("biz_")
                ]
                in_attached = tname in attached_tables and reader.shards.ensure_table_view(tname)

                packed = voice_column(conn, f'"v_{safe_tname}"') if in_attached else "NULL"
                if not overflow_entries and in_attached:
                    try:
                        cur = conn.cursor()
                        cur.row_factory = None
                        cur.execute(
                            f"""
                            SELECT local_id, server_id, local_type, create_time,
                                   message_content, compress_content, WCDB_CT_message_content,
                                   _shard, real_sender_id, {packed}
                            FROM "v_{safe_tname}"
                            {where_sql} AND _shard NOT GLOB 'biz_*'
                            {order_sql} LIMIT ?;
                            """,
                            params,
                        )
                        with contextlib.closing(cur):
                            rows = cur.fetchall()
                    except sqlite3.OperationalError:
                        return [], False
                    chunk = [(int(r[3] or 0), int(r[0] or 0), tuple(r), None) for r in rows]
                    return chunk, len(rows) >= chunk_limit

                merged: List[Tuple[int, int, Tuple[Any, ...], Optional[str]]] = []
                any_source_full = False
                if in_attached:
                    try:
                        cur = conn.cursor()
                        cur.row_factory = None
                        cur.execute(
                            f"""
                            SELECT local_id, server_id, local_type, create_time,
                                   message_content, compress_content, WCDB_CT_message_content,
                                   _shard, real_sender_id, {packed}
                            FROM "v_{safe_tname}"
                            {where_sql} AND _shard NOT GLOB 'biz_*'
                            {order_sql} LIMIT ?;
                            """,
                            params,
                        )
                        with contextlib.closing(cur):
                            a_rows = cur.fetchall()
                        if len(a_rows) >= chunk_limit:
                            any_source_full = True
                        merged.extend(
                            (int(r[3] or 0), int(r[0] or 0), tuple(r), None) for r in a_rows
                        )
                    except sqlite3.OperationalError:
                        pass

                for shard_tag, oconn in overflow_entries:
                    try:
                        cur = oconn.cursor()
                        cur.row_factory = None
                        cur.execute(
                            f"""
                            SELECT local_id, server_id, local_type, create_time,
                                   message_content, compress_content, WCDB_CT_message_content,
                                   NULL, real_sender_id, {voice_column(oconn, f'"{safe_tname}"')}
                            FROM "{safe_tname}"
                            {where_sql}
                            {order_sql} LIMIT ?;
                            """,
                            params,
                        )
                        with contextlib.closing(cur):
                            o_rows = cur.fetchall()
                        if len(o_rows) >= chunk_limit:
                            any_source_full = True
                        merged.extend(
                            (int(r[3] or 0), int(r[0] or 0), tuple(r), shard_tag)
                            for r in o_rows
                        )
                    except sqlite3.OperationalError:
                        pass

                if not merged:
                    return [], False
                merged.sort(key=lambda item: (item[0], item[1]))
                if len(merged) <= chunk_limit:
                    return merged, any_source_full
                cut = chunk_limit
                if not strict_cap:
                    boundary_key = (merged[cut - 1][0], merged[cut - 1][1])
                    while cut < len(merged) and (merged[cut][0], merged[cut][1]) == boundary_key:
                        cut += 1
                has_more = (cut < len(merged)) or any_source_full
                return merged[:cut], has_more

        def _load_table_chunk(*args: Any, **kwargs: Any) -> Tuple[List[Tuple[Any, ...]], bool]:
            """Fetch a chunk with its senders, which are only valid for the same shard version."""
            rows, has_more = _fetch_table_chunk(*args, **kwargs)
            loaded: List[Tuple[Any, ...]] = []
            for ct, lid, r, forced_shard in rows:
                shard_tag = forced_shard or r[7] or "main"
                text = (decompress_content(r[4], r[6], r[5]) or "").strip()
                if r[9] and (transcript := extract_voice_transcript(r[9])):
                    text = f"{text}\n{transcript}".strip()
                sender = reader.sender.resolve_message(shard_tag, r[8] or 0, r[2] or 0, text) if text else ("", "")
                loaded.append((ct, lid, r, shard_tag, text, *sender))
            return loaded, has_more

        scanned = 0
        indexed = 0

        # Phase 2: chunked per-table indexing releasing shard lock and committing incrementally.
        for tname in target_tables:
            if row_limit is not None and scanned >= row_limit:
                break

            scope = f"chat:{tname}"
            # A limited run is an append-only batch. A full update also reconciles older voice rows.
            refresh_before = cursors.get(scope) if row_limit is None else None
            cur_ct, cur_lid = (0, 0) if refresh_before else cursors.get(scope, (0, 0))
            sess_label = session or table_to_session.get(tname, tname)

            while True:
                if row_limit is not None and scanned >= row_limit:
                    break
                remaining = (row_limit - scanned) if row_limit is not None else None
                chunk_limit = min(batch_size, remaining) if remaining is not None else batch_size

                chunk, has_more = reader.read_consistently(
                    lambda: _load_table_chunk(
                        tname,
                        cur_ct,
                        cur_lid,
                        chunk_limit,
                        strict_cap=(remaining is not None),
                        refresh_before=refresh_before,
                    )
                )
                if not chunk:
                    break

                prepared_entries: List[Dict[str, Any]] = []
                high_ct, high_lid = cur_ct, cur_lid
                for ct, lid, r, shard_tag, text, sender_wxid, sender_name in chunk:
                    if row_limit is not None and scanned >= row_limit:
                        break
                    scanned += 1
                    sid = r[1]
                    if text or (r[2] or 0) & 0xFFFFFFFF == 34:
                        raw_type = r[2] or 0
                        base_type = (
                            raw_type & 0xFFFFFFFF
                            if raw_type > 0xFFFFFFFF
                            else raw_type
                        )
                        doc_key = f"chat:{tname}:{shard_tag}:{lid}"
                        prepared_entries.append(
                            {
                                "doc_key": doc_key,
                                "source_kind": "chat",
                                "session": sess_label,
                                "source_id": str(sid or lid),
                                "title": sender_name,
                                "text": text,
                                "created_at": ct,
                                "backend": "chat_history",
                                "metadata": {
                                    "table": tname,
                                    "local_id": lid,
                                    "server_id": sid,
                                    "shard": shard_tag,
                                    "sender": sender_name,
                                    "sender_wxid": sender_wxid,
                                    "type": base_type,
                                    "sub_type": raw_type >> 32,
                                },
                            }
                        )
                    if (ct, lid) > (high_ct, high_lid):
                        high_ct, high_lid = ct, lid

                # Commit chunk and advance cursor monotonically under self._lock only.
                if prepared_entries or (high_ct, high_lid) > (cur_ct, cur_lid):
                    with self._lock:
                        with contextlib.closing(self._connect_rw()) as idx_conn:
                            for entry in prepared_entries:
                                if refresh_before and entry["metadata"]["type"] == 34:
                                    key = (entry["doc_key"],)
                                    existing = idx_conn.execute(
                                        "SELECT text, title, session, metadata_json FROM index_entries WHERE doc_key=?", key
                                    ).fetchone()
                                    if existing == (entry["text"], entry["title"], entry["session"],
                                                    json.dumps(entry["metadata"], ensure_ascii=False)):
                                        continue
                                    idx_conn.execute("DELETE FROM index_embeddings WHERE doc_key=?", key)
                                self._upsert_entry(idx_conn, **entry)
                                indexed += 1
                            if (high_ct, high_lid) > (refresh_before or (cur_ct, cur_lid)):
                                self._advance_cursor_monotonic(idx_conn, scope, high_ct, high_lid)
                            idx_conn.commit()

                if (high_ct, high_lid) <= (cur_ct, cur_lid):
                    break
                cur_ct, cur_lid = high_ct, high_lid
                cursors[scope] = (cur_ct, cur_lid)
                if not has_more:
                    break

        return {
            "status": "ok",
            "tables": len(target_tables),
            "scanned": scanned,
            "indexed": indexed,
        }

    def index_embeddings(
        self,
        client: LocalEmbeddingClient,
        *,
        kind: Optional[str] = None,
        session: Optional[str] = None,
        batch_size: int = 32,
        limit: int = 500,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Compute and persist L2-normalized float32 embeddings for indexed entries."""
        if not self.exists():
            return {
                "status": "skipped",
                "reason": "index_not_initialized",
                "model": client.model,
                "dim": 0,
                "embedded": 0,
                "skipped": 0,
                "errors": 0,
            }

        self._ensure_schema()
        eff_batch = max(1, min(int(batch_size), 128))
        eff_limit = max(1, min(int(limit), 10000))

        where: List[str] = []
        params: List[Any] = []
        if kind:
            where.append("source_kind = ?")
            params.append(kind.strip())
        if session:
            where.append("session = ?")
            params.append(session.strip())
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        pending: List[Tuple[str, str, str]] = []
        skipped = 0
        dim_seen = 0
        embedded = 0
        errors = 0
        last_error: Optional[str] = None

        with self._lock:
            with contextlib.closing(self._connect_rw()) as conn:
                conn.row_factory = sqlite3.Row
                existing = {
                    str(r["doc_key"]): (str(r["model"]), str(r["content_hash"]), int(r["dim"]))
                    for r in conn.execute(
                        "SELECT doc_key, model, content_hash, dim FROM index_embeddings;"
                    ).fetchall()
                }
                rows = conn.execute(
                    f"""
                    SELECT doc_key, title, text
                    FROM index_entries
                    {where_sql}
                    ORDER BY created_at DESC, indexed_at DESC
                    LIMIT ?;
                    """,
                    (*params, eff_limit),
                ).fetchall()

        for row in rows:
            doc_key = str(row["doc_key"])
            body = f"{row['title'] or ''}\n{row['text'] or ''}".strip()[:4000]
            if not body:
                skipped += 1
                continue
            content_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
            prev = existing.get(doc_key)
            if not force and prev and prev[0] == client.model and prev[1] == content_hash:
                dim_seen = dim_seen or prev[2]
                skipped += 1
                continue
            pending.append((doc_key, body, content_hash))

        now_ts = int(time.time())
        for start in range(0, len(pending), eff_batch):
            chunk = pending[start : start + eff_batch]
            try:
                vectors = client.embed_texts([item[1] for item in chunk])
                if len(vectors) != len(chunk):
                    raise ValueError(
                        f"Embedding batch mismatch: expected {len(chunk)}, got {len(vectors)}"
                    )
                packed_rows = []
                for (doc_key, _, content_hash), vec in zip(chunk, vectors):
                    blob = pack_vector(vec)
                    dim = len(blob) // 4
                    dim_seen = dim_seen or dim
                    packed_rows.append((doc_key, client.model, dim, content_hash, blob, now_ts))
                with self._lock:
                    with contextlib.closing(self._connect_rw()) as conn:
                        conn.executemany(
                            """
                            INSERT INTO index_embeddings(
                                doc_key, model, dim, content_hash, vector, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(doc_key) DO UPDATE SET
                                model=excluded.model,
                                dim=excluded.dim,
                                content_hash=excluded.content_hash,
                                vector=excluded.vector,
                                updated_at=excluded.updated_at;
                            """,
                            packed_rows,
                        )
                        conn.commit()
                embedded += len(packed_rows)
            except Exception as exc:
                errors += len(chunk)
                last_error = redact_sensitive(str(exc))
                logger.debug("Embedding batch failed: %s", last_error)

        status = "ok" if errors == 0 else ("partial" if embedded > 0 else "error")
        out: Dict[str, Any] = {
            "status": status,
            "model": client.model,
            "dim": dim_seen,
            "embedded": embedded,
            "skipped": skipped,
            "errors": errors,
        }
        if last_error:
            out["error"] = last_error
        return out

    def search_semantic(
        self,
        query: str,
        client: LocalEmbeddingClient,
        *,
        kind: Optional[str] = None,
        session: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
        min_score: float = 0.15,
        brief: bool = False,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Perform dense cosine-similarity search against stored float32 embeddings."""
        limit = 2**63 - 1 if brief else max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        raw_q = (query or "").strip()
        if not raw_q or not self.exists():
            return {
                "schema": "wechat.core.v1",
                "available": self.exists(),
                "mode": "semantic",
                "model": client.model,
                "query": query,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
                **({"fallback_reason": "index_not_initialized"} if not self.exists() else {}),
            }

        where: List[str] = ["emb.model = ?"]
        params: List[Any] = [client.model]
        if kind:
            where.append("e.source_kind = ?")
            params.append(kind.strip())
        if session:
            where.append(_SESSION_SQL)
            params.extend([session.strip()] * 2)
        where_sql = "WHERE " + " AND ".join(where)

        def _unavailable(reason: str, exc: Optional[Exception] = None) -> Dict[str, Any]:
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "mode": "semantic",
                "model": client.model,
                "query": query,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
                **({"error": redact_sensitive(str(exc))} if exc is not None else {}),
                "fallback_reason": reason,
            }

        scored: List[Tuple[float, int, int, str, Dict[str, Any]]] = []
        eff_min = float(min_score)
        try:
            with self.snapshot(conn) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';")}
                if "index_embeddings" not in tables or "index_entries" not in tables:
                    return _unavailable("no_embeddings_table")
                source = f"FROM index_embeddings emb JOIN index_entries e ON e.doc_key = emb.doc_key {where_sql}"
                if not conn.execute(f"SELECT EXISTS(SELECT 1 {source});", params).fetchone()[0]:
                    return _unavailable("no_embeddings_for_model")
                try:
                    q_vecs = client.embed_texts([raw_q])
                    if not q_vecs or not q_vecs[0]:
                        raise ValueError("Empty query embedding returned")
                    q_norm = unpack_vector(pack_vector(q_vecs[0]))
                except Exception as exc:
                    return _unavailable("embedding_request_failed", exc)
                q_dim = len(q_norm)
                # Score while reading, so the stored vectors never sit in memory together.
                for row in conn.execute(
                    f"SELECT {_BRIEF_COLUMNS if brief else _ENTRY_COLUMNS}, emb.dim, emb.vector {source};", params
                ):
                    if int(row["dim"]) != q_dim:
                        continue
                    try:
                        vec = unpack_vector(bytes(row["vector"]))
                    except ValueError:
                        continue
                    score = cosine_similarity_unit(q_norm, vec)
                    if score < eff_min:
                        continue
                    entry = self._row_to_entry(row)
                    entry["semantic_score"] = round(score, 4)
                    scored.append(
                        (
                            score,
                            int(row["created_at"] or 0),
                            int(row["indexed_at"] or 0),
                            str(row["doc_key"]),
                            entry,
                        )
                    )
        except sqlite3.Error as exc:
            return _unavailable("sqlite_error", exc)

        scored.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))
        total = len(scored)
        paged = [item[4] for item in scored[offset : offset + limit]]
        return {
            "schema": "wechat.core.v1",
            "available": True,
            "mode": "semantic",
            "model": client.model,
            "query": query,
            "results": paged,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(paged)) < total,
        }

    def search_hybrid(
        self,
        query: str,
        *,
        client: Optional[LocalEmbeddingClient] = None,
        mode: str = "hybrid",
        kind: Optional[str] = None,
        session: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
        min_score: float = 0.15,
    ) -> Dict[str, Any]:
        """Search the multimodal index in lexical, semantic, or RRF hybrid mode."""
        norm_mode = (mode or "hybrid").strip().lower()
        if norm_mode == "lexical":
            return self.search(query, kind=kind, session=session, limit=limit, offset=offset)

        if norm_mode == "semantic":
            if client is None:
                return {
                    "schema": "wechat.core.v1",
                    "available": False,
                    "mode": "semantic",
                    "requested_mode": "semantic",
                    "query": query,
                    "results": [],
                    "total": 0,
                    "offset": offset,
                    "limit": limit,
                    "has_more": False,
                    "fallback_reason": "embedding_client_unconfigured",
                }
            res = self.search_semantic(
                query,
                client,
                kind=kind,
                session=session,
                limit=limit,
                offset=offset,
                min_score=min_score,
            )
            res["requested_mode"] = "semantic"
            return res

        # Hybrid: fuse lexical + semantic via RRF, falling back gracefully to lexical
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        raw_q = (query or "").strip()
        if not raw_q or not self.exists():
            res = self.search(query, kind=kind, session=session, limit=limit, offset=offset)
            res["requested_mode"] = "hybrid"
            return res

        def _lexical_fallback(reason: str, err: Optional[str] = None) -> Dict[str, Any]:
            fb = self.search(query, kind=kind, session=session, limit=limit, offset=offset)
            fb["requested_mode"] = "hybrid"
            fb["fallback_reason"] = reason
            if err:
                fb["semantic_error"] = err
            return fb

        if client is None:
            return _lexical_fallback("embedding_client_unconfigured")

        cand_limit = min(200, max(limit + offset, 50))
        lex_res = self.search(query, kind=kind, session=session, limit=cand_limit, offset=0)
        sem_res = self.search_semantic(
            query,
            client,
            kind=kind,
            session=session,
            limit=cand_limit,
            offset=0,
            min_score=min_score,
        )
        if not sem_res.get("available"):
            return _lexical_fallback(
                str(sem_res.get("fallback_reason") or "semantic_unavailable"),
                err=sem_res.get("error"),
            )

        lex_items = list(lex_res.get("results") or [])
        sem_items = list(sem_res.get("results") or [])
        by_key: Dict[str, Dict[str, Any]] = {}
        lex_rank_map: Dict[str, int] = {}
        sem_score_map: Dict[str, float] = {}
        lex_ids: List[str] = []
        sem_ids: List[str] = []

        for rank, item in enumerate(lex_items, start=1):
            dk = str(item["doc_key"])
            lex_ids.append(dk)
            lex_rank_map.setdefault(dk, rank)
            by_key.setdefault(dk, dict(item))
        for item in sem_items:
            dk = str(item["doc_key"])
            sem_ids.append(dk)
            if "semantic_score" in item:
                sem_score_map[dk] = float(item["semantic_score"])
            by_key.setdefault(dk, dict(item))

        fused = rrf_fuse(lex_ids, sem_ids)
        combined: List[Dict[str, Any]] = []
        for dk, score in fused:
            entry = dict(by_key[dk])
            entry["rrf_score"] = round(score, 6)
            if dk in lex_rank_map:
                entry["lexical_rank"] = lex_rank_map[dk]
            if dk in sem_score_map:
                entry["semantic_score"] = sem_score_map[dk]
            combined.append(entry)

        total = len(combined)
        paged = combined[offset : offset + limit]
        return {
            "schema": "wechat.core.v1",
            "available": True,
            "mode": "hybrid",
            "requested_mode": "hybrid",
            "model": client.model,
            "query": query,
            "results": paged,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(paged)) < total,
        }
