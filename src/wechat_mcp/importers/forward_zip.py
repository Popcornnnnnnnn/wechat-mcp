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

"""Zero-SIP WeChat 4.1.13+ Merge-Forward ZIP transcript & attachment importer."""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
from typing import Any, BinaryIO, Dict, List, Optional, Tuple
import zipfile
import zlib

from wechat_mcp.db.doc_parser import (
    ZipSafetyError,
    is_zip_entry_dir,
    read_zip_member_bounded,
    validate_zip_archive,
    validate_zip_entry_name,
)
from wechat_mcp.private_files import (
    _make_private_directory,
    prepare_private_database,
    private_output,
)

MAX_FILES = 2000
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024  # 256 MiB
MAX_COMPRESSION_RATIO = 100

_TS_PATTERN = r"\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?\s+\d{1,2}:\d{2}(?::\d{2})?"

# Format B: 2026-12-01 10:20:30 Sender: [optional inline body]
_HDR_TS_FIRST_RE = re.compile(
    rf"^[\[\(]?(?P<ts>{_TS_PATTERN})[\]\)]?\s+(?P<sender>[^\n:：]{{1,80}}?)\s*[:：]\s*(?P<body>.*)$"
)
# Format A1: Sender 2026-12-01 10:20:30 (with optional trailing colon)
_HDR_SENDER_FIRST_EOL_RE = re.compile(
    rf"^(?P<sender>[^\n]{{1,80}}?)\s+[\[\(]?(?P<ts>{_TS_PATTERN})[\]\)]?\s*[:：]?\s*$"
)
# Format A2: Sender 2026-12-01 10:20:30: inline body
_HDR_SENDER_FIRST_COLON_RE = re.compile(
    rf"^(?P<sender>[^\n]{{1,80}}?)\s+[\[\(]?(?P<ts>{_TS_PATTERN})[\]\)]?\s*[:：]\s*(?P<body>.+)$"
)

_SESSION_HEADER_PATTERNS = (
    re.compile(r"^与\s*(?P<name>.+?)\s*的聊天记录$"),
    re.compile(r"^Chat History with\s+(?P<name>.+?)\s*$", re.IGNORECASE),
    re.compile(r"^(?:群聊|Group Chat|Session)\s*[:：]\s*(?P<name>.+?)\s*$", re.IGNORECASE),
)

_MARKER_TAG_KIND: Dict[str, str] = {
    "图片": "image",
    "图像": "image",
    "照片": "image",
    "image": "image",
    "photo": "image",
    "视频": "video",
    "video": "video",
    "文件": "file",
    "file": "file",
    "attachment": "file",
    "语音": "voice",
    "voice": "voice",
    "audio": "voice",
}

_MARKER_BRACKET_RE = re.compile(
    r"\[(?P<tag>图片|图像|照片|Image|Photo|视频|Video|文件|File|Attachment|语音|Voice|Audio)"
    r"(?:\s*[:：]\s*(?P<ref>[^\]\n]+))?\]",
    re.IGNORECASE,
)
_MARKER_NEXT_TOKEN_RE = re.compile(
    r"\[(?P<tag>图片|图像|照片|Image|Photo|视频|Video|文件|File|Attachment|语音|Voice|Audio)\]"
    r"\s+(?P<ref>[^\s\[\]\n]+\.[A-Za-z0-9]{1,10})",
    re.IGNORECASE,
)

_GENERIC_TXT_STEMS = frozenset(
    {"chat", "chathistory", "chat_history", "messages", "message", "transcript", "聊天记录", "record"}
)


class ZipImportError(ValueError):
    """Raised when an exported WeChat ZIP fails security validation or parsing."""


def _escape_like(token: str) -> str:
    return token.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _open_zip_nofollow(zip_path: Path) -> BinaryIO:
    try:
        st = os.lstat(zip_path)
    except FileNotFoundError as exc:
        raise ZipImportError(f"ZIP file not found: {zip_path.name}") from exc
    except OSError as exc:
        raise ZipImportError(f"Cannot inspect ZIP file: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ZipImportError(f"Refusing symlink ZIP path: {zip_path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ZipImportError(f"Refusing non-regular ZIP path: {zip_path.name}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(zip_path, flags)
    except OSError as exc:
        raise ZipImportError(f"Refusing or unable to open ZIP safely: {exc}") from exc

    try:
        fh = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise

    try:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ZipImportError(f"Refusing non-regular ZIP path: {zip_path.name}")
        return fh
    except Exception:
        fh.close()
        raise


def _decode_transcript_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _parse_timestamp(raw_ts: str) -> Optional[Tuple[int, str]]:
    norm = (
        raw_ts.strip()
        .replace("年", "-")
        .replace("月", "-")
        .replace("日", "")
        .replace("/", "-")
    )
    norm = re.sub(r"\s+", " ", norm)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.datetime.strptime(norm, fmt)
            return int(dt.timestamp()), dt.strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return None


def _match_header_line(line: str) -> Optional[Tuple[int, str, str, str]]:
    for regex in (_HDR_TS_FIRST_RE, _HDR_SENDER_FIRST_EOL_RE, _HDR_SENDER_FIRST_COLON_RE):
        m = regex.match(line)
        if not m:
            continue
        sender = m.group("sender").strip()
        if not sender or sender.startswith(("-", "*", ">", "#")):
            continue
        low_sender = sender.lower()
        if "http://" in low_sender or "https://" in low_sender:
            continue
        ts_parsed = _parse_timestamp(m.group("ts"))
        if ts_parsed is None:
            continue
        ts_epoch, time_str = ts_parsed
        body_part = m.groupdict().get("body") or ""
        if body_part.startswith("//") and low_sender in ("http", "https", "ftp"):
            continue
        return ts_epoch, time_str, sender, body_part
    return None


def _body_mentions_ref(body_lower: str, ref_lower: str) -> bool:
    if not ref_lower:
        return False
    pattern = rf"(?<![A-Za-z0-9_.-]){re.escape(ref_lower)}(?![A-Za-z0-9_.-])"
    return re.search(pattern, body_lower) is not None


def _infer_session_title(preamble_lines: List[str], txt_rel: str, zip_path: Path) -> str:
    for line in preamble_lines:
        clean = line.strip("= -:\t")
        if not clean:
            continue
        for pat in _SESSION_HEADER_PATTERNS:
            m = pat.match(clean)
            if m:
                candidate = m.group("name").strip()
                if candidate:
                    return candidate
    stem = Path(txt_rel).stem
    if stem and stem.lower() not in _GENERIC_TXT_STEMS:
        return stem
    return zip_path.stem or "imported_chat"


def _extract_body_markers(body: str) -> List[Dict[str, str]]:
    markers: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    for m in _MARKER_NEXT_TOKEN_RE.finditer(body):
        kind = _MARKER_TAG_KIND.get(m.group("tag").lower(), "file")
        ref = m.group("ref").strip()
        key = (kind, ref)
        if key not in seen:
            seen.add(key)
            markers.append({"kind": kind, "ref": ref})

    for m in _MARKER_BRACKET_RE.finditer(body):
        kind = _MARKER_TAG_KIND.get(m.group("tag").lower(), "file")
        raw_ref = (m.group("ref") or "").strip()
        # Strip trailing size annotations such as "report.pdf (120 KB)"
        ref = re.sub(r"\s*\(\s*\d+(?:\.\d+)?\s*(?:B|KB|MB|GB)\s*\)$", "", raw_ref, flags=re.I).strip()
        if not ref and any(existing["kind"] == kind and existing["ref"] for existing in markers):
            continue
        key = (kind, ref)
        if key not in seen:
            seen.add(key)
            markers.append({"kind": kind, "ref": ref})

    return markers


def _parse_transcript_text(text: str) -> Tuple[List[str], List[Dict[str, Any]]]:
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    preamble: List[str] = []
    messages: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for line in lines:
        hdr = _match_header_line(line)
        if hdr is not None:
            if current is not None:
                body_str = "\n".join(current["body_lines"]).strip()
                messages.append(
                    {
                        "ts": current["ts"],
                        "time_str": current["time_str"],
                        "sender": current["sender"],
                        "body": body_str,
                        "markers": _extract_body_markers(body_str),
                    }
                )
            ts_epoch, time_str, sender, inline_body = hdr
            body_lines = [inline_body] if inline_body else []
            current = {
                "ts": ts_epoch,
                "time_str": time_str,
                "sender": sender,
                "body_lines": body_lines,
            }
        elif current is not None:
            current["body_lines"].append(line)
        else:
            if line.strip():
                preamble.append(line.strip())

    if current is not None:
        body_str = "\n".join(current["body_lines"]).strip()
        messages.append(
            {
                "ts": current["ts"],
                "time_str": current["time_str"],
                "sender": current["sender"],
                "body": body_str,
                "markers": _extract_body_markers(body_str),
            }
        )

    return preamble, messages


def _ensure_private_dir_tree(target_dir: Path, root_dir: Path) -> None:
    """Create directories up to target_dir with strict 0700 permissions on root_dir and children."""
    if root_dir.is_symlink():
        raise ZipImportError(f"Refusing symlink media directory: {root_dir.name}")
    _make_private_directory(root_dir, None)
    rel_parts = target_dir.relative_to(root_dir).parts if target_dir != root_dir else ()
    for cur in [root_dir, *(root_dir.joinpath(*rel_parts[: i + 1]) for i in range(len(rel_parts)))]:
        if cur.is_symlink():
            raise ZipImportError(f"Refusing symlink inside media directory: {cur.name}")
        if not cur.exists():
            cur.mkdir(mode=0o700, parents=False, exist_ok=True)
        if not cur.is_dir():
            raise ZipImportError(f"Media directory path is not a directory: {cur.name}")
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise ZipImportError(f"Refusing symlink media directory: {cur.name}")
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None and st.st_uid == geteuid():
            os.chmod(cur, 0o700)


def _ensure_archive_schema(conn: sqlite3.Connection, *, prefer_trigram: bool = True) -> str:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS imported_sessions (
            session TEXT PRIMARY KEY,
            source_zip TEXT NOT NULL DEFAULT '',
            message_count INTEGER NOT NULL DEFAULT 0,
            first_ts INTEGER NOT NULL DEFAULT 0,
            last_ts INTEGER NOT NULL DEFAULT 0,
            imported_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS imported_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dedup_key TEXT NOT NULL UNIQUE,
            session TEXT NOT NULL,
            ts INTEGER NOT NULL,
            time_str TEXT NOT NULL DEFAULT '',
            sender TEXT NOT NULL DEFAULT '',
            msg_type TEXT NOT NULL DEFAULT 'text',
            body TEXT NOT NULL DEFAULT '',
            attachments_json TEXT NOT NULL DEFAULT '[]',
            source_file TEXT NOT NULL DEFAULT '',
            imported_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_imported_messages_session_ts
            ON imported_messages(session, ts, id);
        CREATE TABLE IF NOT EXISTS archive_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )

    existing_fts = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='imported_messages_fts';"
    ).fetchone()
    if existing_fts and existing_fts[0]:
        tokenizer = "trigram" if "trigram" in existing_fts[0].lower() else "unicode61"
        conn.execute(
            "INSERT OR REPLACE INTO archive_meta(key, value) VALUES ('fts_tokenizer', ?);",
            (tokenizer,),
        )
        conn.commit()
        return tokenizer

    tokenizers = ("trigram", "unicode61") if prefer_trigram else ("unicode61",)
    chosen = "unicode61"
    last_err: Optional[Exception] = None
    for tok in tokenizers:
        try:
            conn.execute(
                f"""
                CREATE VIRTUAL TABLE IF NOT EXISTS imported_messages_fts USING fts5(
                    message_id UNINDEXED,
                    session UNINDEXED,
                    sender,
                    body,
                    tokenize='{tok}'
                );
                """
            )
            chosen = tok
            break
        except sqlite3.OperationalError as exc:
            last_err = exc
            continue
    else:
        raise ZipImportError(f"Unable to create FTS5 table: {last_err}")

    conn.execute(
        "INSERT OR REPLACE INTO archive_meta(key, value) VALUES ('fts_tokenizer', ?);",
        (chosen,),
    )
    conn.commit()
    return chosen


def compute_dedup_key(
    session: str, ts: int, sender: str, body: str, *, occurrence: int = 0
) -> str:
    """Compute deterministic SHA-256 deduplication key for an imported message."""
    base = f"{session}\x1f{int(ts)}\x1f{sender}\x1f{body}"
    if occurrence > 0:
        base = f"{base}\x1f#{int(occurrence)}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def _validate_media_targets(mdir: Path, attachment_rels: List[str]) -> None:
    """Ensure media_dir and attachment destination paths have no symlinks or file/dir collisions."""
    try:
        st_root = os.lstat(mdir)
    except FileNotFoundError:
        st_root = None
    if st_root is not None:
        if stat.S_ISLNK(st_root.st_mode):
            raise ZipImportError(f"Refusing symlink media_dir: {mdir.name}")
        if not stat.S_ISDIR(st_root.st_mode):
            raise ZipImportError(f"media_dir collides with existing non-directory file: {mdir.name}")

    for rel_name in attachment_rels:
        parts = rel_name.split("/")
        # Verify ancestor segments do not collide with existing regular files or symlinks.
        for i in range(1, len(parts)):
            anc = mdir.joinpath(*parts[:i])
            try:
                st_anc = os.lstat(anc)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st_anc.st_mode):
                raise ZipImportError(f"Refusing symlink inside media_dir: {anc.name}")
            if not stat.S_ISDIR(st_anc.st_mode):
                raise ZipImportError(
                    f"Directory path collides with existing file in media_dir: {'/'.join(parts[:i])}"
                )

        dest = mdir / rel_name
        try:
            st_dest = os.lstat(dest)
        except FileNotFoundError:
            st_dest = None
        if st_dest is not None:
            if stat.S_ISLNK(st_dest.st_mode):
                raise ZipImportError(f"Refusing symlink destination: {dest.name}")
            if stat.S_ISDIR(st_dest.st_mode):
                raise ZipImportError(
                    f"Attachment path collides with existing directory: {rel_name}"
                )


def import_forward_zip(
    zip_path: Path | str,
    archive_db_path: Path | str,
    *,
    media_dir: Optional[Path | str] = None,
    session_label: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely validate and import a WeChat 4.1.13+ merge-forward ZIP into SQLite + FTS5."""
    zp = Path(zip_path)
    dbp = Path(archive_db_path)
    mdir = Path(media_dir) if media_dir is not None else None

    if (
        dbp.parent.name
        and str(dbp.parent) not in {"/tmp", "/var", "/etc"}
        and dbp.parent.is_symlink()
    ):
        raise ZipImportError(f"Refusing symlink archive directory: {dbp.parent.name}")
    try:
        st_db = os.lstat(dbp)
    except FileNotFoundError:
        st_db = None
    if st_db is not None:
        if stat.S_ISLNK(st_db.st_mode):
            raise ZipImportError(f"Refusing symlink archive_db_path: {dbp.name}")
        if not stat.S_ISREG(st_db.st_mode):
            raise ZipImportError(f"archive_db_path must be a regular file: {dbp.name}")
    if mdir is not None and mdir.is_symlink():
        raise ZipImportError(f"Refusing symlink media_dir: {mdir.name}")

    zip_fh = _open_zip_nofollow(zp)
    try:
        try:
            with zipfile.ZipFile(zip_fh, "r") as zf:
                infos = validate_zip_archive(
                    zf,
                    max_files=MAX_FILES,
                    max_total_uncompressed=MAX_TOTAL_UNCOMPRESSED,
                    max_compression_ratio=MAX_COMPRESSION_RATIO,
                )

                # Read entries into bounded memory budget only after full directory validation passes.
                remaining_budget = MAX_TOTAL_UNCOMPRESSED
                raw_files: Dict[str, bytes] = {}
                for info in infos:
                    if is_zip_entry_dir(info):
                        continue
                    rel_name = validate_zip_entry_name(info.filename)
                    data = read_zip_member_bounded(
                        zf,
                        info,
                        max_bytes=remaining_budget,
                        max_compression_ratio=MAX_COMPRESSION_RATIO,
                    )
                    remaining_budget -= len(data)
                    raw_files[rel_name] = data
        except (
            zipfile.BadZipFile,
            ZipSafetyError,
            RuntimeError,
            NotImplementedError,
            zlib.error,
            EOFError,
            OSError,
        ) as exc:
            raise ZipImportError(f"Failed reading ZIP archive: {exc}") from exc
    finally:
        zip_fh.close()

    # Classify .txt files as transcripts vs attachments.
    txt_parsed: Dict[str, Tuple[List[str], List[Dict[str, Any]]]] = {}
    referenced_refs: set[str] = set()
    for rel_name, raw_bytes in raw_files.items():
        if Path(rel_name).suffix.lower() != ".txt":
            continue
        preamble, parsed_msgs = _parse_transcript_text(_decode_transcript_bytes(raw_bytes))
        if parsed_msgs:
            txt_parsed[rel_name] = (preamble, parsed_msgs)
            for msg in parsed_msgs:
                for marker in msg["markers"]:
                    if marker["ref"]:
                        referenced_refs.add(marker["ref"].lower())

    transcript_files = {
        rel_name: parsed
        for rel_name, parsed in txt_parsed.items()
        if rel_name.lower() not in referenced_refs
        and Path(rel_name).name.lower() not in referenced_refs
    }
    if not transcript_files and txt_parsed:
        transcript_files = txt_parsed

    attachment_entries = {
        rel_name: raw_bytes
        for rel_name, raw_bytes in raw_files.items()
        if rel_name not in transcript_files
    }

    # Validate media targets upfront before staging or mutating disk/DB.
    extracted_by_rel: Dict[str, Dict[str, Any]] = {}
    extracted_by_name: Dict[str, List[Dict[str, Any]]] = {}
    sorted_attachments = sorted(attachment_entries.items())

    if mdir is not None and sorted_attachments:
        _validate_media_targets(mdir, [rel for rel, _ in sorted_attachments])

    for rel_name, raw_bytes in sorted_attachments:
        extracted_path_str = str(mdir / rel_name) if mdir is not None else None
        info_rec = {
            "zip_entry": rel_name,
            "name": Path(rel_name).name,
            "extracted_path": extracted_path_str,
            "size": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
        extracted_by_rel[rel_name.lower()] = info_rec
        extracted_by_name.setdefault(Path(rel_name).name.lower(), []).append(info_rec)

    # Resolve inline markers and prepare database rows.
    prepared_rows: List[Dict[str, Any]] = []
    sessions_touched: List[str] = []
    batch_counts: Dict[Tuple[str, int, str, str], int] = {}

    for rel_name in sorted(transcript_files):
        preamble, parsed_msgs = transcript_files[rel_name]
        sess_name = (
            session_label.strip()
            if session_label and session_label.strip()
            else _infer_session_title(preamble, rel_name, zp)
        )
        if sess_name not in sessions_touched:
            sessions_touched.append(sess_name)

        for msg in parsed_msgs:
            resolved_attachments: List[Dict[str, Any]] = []
            kinds: set[str] = set()
            for marker in msg["markers"]:
                kinds.add(marker["kind"])
                ref = marker["ref"]
                matched: Optional[Dict[str, Any]] = None
                if ref:
                    ref_norm = ref.replace("\\", "/").lstrip("./").lower()
                    matched = extracted_by_rel.get(ref_norm)
                    if matched is None:
                        cands = extracted_by_name.get(Path(ref_norm).name.lower(), [])
                        if cands:
                            matched = cands[0]
                elif attachment_entries:
                    body_lower = msg["body"].lower()
                    for att_rel, att_meta in extracted_by_rel.items():
                        if _body_mentions_ref(body_lower, att_rel) or _body_mentions_ref(
                            body_lower, att_meta["name"].lower()
                        ):
                            matched = att_meta
                            ref = att_meta["name"]
                            break
                att_entry: Dict[str, Any] = {"kind": marker["kind"], "ref": ref}
                if matched is not None:
                    att_entry.update(matched)
                resolved_attachments.append(att_entry)

            # Fallback: match bare attachment paths mentioned directly in message body
            if not resolved_attachments and attachment_entries:
                body_lower = msg["body"].lower()
                for att_rel, att_meta in extracted_by_rel.items():
                    if _body_mentions_ref(body_lower, att_rel) or _body_mentions_ref(
                        body_lower, att_meta["name"].lower()
                    ):
                        ext = Path(att_rel).suffix.lower()
                        inferred_kind = (
                            "image"
                            if ext in {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}
                            else "video"
                            if ext in {".mp4", ".mov", ".m4v", ".avi"}
                            else "voice"
                            if ext in {".silk", ".opus", ".mp3", ".wav", ".m4a"}
                            else "file"
                        )
                        kinds.add(inferred_kind)
                        resolved_attachments.append({"kind": inferred_kind, "ref": att_meta["name"], **att_meta})

            if not kinds:
                msg_type = "text"
            elif len(kinds) == 1:
                msg_type = next(iter(kinds))
            else:
                msg_type = "mixed"

            msg_sig = (sess_name, msg["ts"], msg["sender"], msg["body"])
            occ = batch_counts.get(msg_sig, 0)
            batch_counts[msg_sig] = occ + 1
            dedup_key = compute_dedup_key(
                sess_name, msg["ts"], msg["sender"], msg["body"], occurrence=occ
            )
            prepared_rows.append(
                {
                    "dedup_key": dedup_key,
                    "session": sess_name,
                    "ts": msg["ts"],
                    "time_str": msg["time_str"],
                    "sender": msg["sender"],
                    "msg_type": msg_type,
                    "body": msg["body"],
                    "attachments": resolved_attachments,
                    "source_file": rel_name,
                }
            )

    now = int(time.time())
    inserted = 0
    deduplicated = 0

    with contextlib.ExitStack() as stack:
        staged_moves: List[Tuple[Path, Path]] = []
        if mdir is not None:
            _ensure_private_dir_tree(mdir, mdir)
            if sorted_attachments:
                resolved_media_root = mdir.resolve()
                stage_root = Path(
                    stack.enter_context(
                        tempfile.TemporaryDirectory(prefix=".wechat-zip-stage-", dir=mdir)
                    )
                )
                os.chmod(stage_root, 0o700)
                for idx, (rel_name, raw_bytes) in enumerate(sorted_attachments):
                    dest = mdir / rel_name
                    if not dest.resolve().is_relative_to(resolved_media_root):
                        raise ZipImportError(f"Attachment escapes media_dir: {rel_name}")
                    staged_file = stage_root / f"item_{idx}"
                    with private_output(staged_file, "wb") as out_fh:
                        out_fh.write(raw_bytes)
                    staged_moves.append((staged_file, dest))

        prepare_private_database(dbp)
        conn = stack.enter_context(contextlib.closing(sqlite3.connect(dbp)))
        tokenizer = _ensure_archive_schema(conn)
        for row in prepared_rows:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO imported_messages (
                    dedup_key, session, ts, time_str, sender, msg_type,
                    body, attachments_json, source_file, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    row["dedup_key"],
                    row["session"],
                    row["ts"],
                    row["time_str"],
                    row["sender"],
                    row["msg_type"],
                    row["body"],
                    json.dumps(row["attachments"], ensure_ascii=False),
                    row["source_file"],
                    now,
                ),
            )
            if cur.rowcount == 1:
                inserted += 1
                msg_id = cur.lastrowid
                conn.execute(
                    """
                    INSERT INTO imported_messages_fts(message_id, session, sender, body)
                    VALUES (?, ?, ?, ?);
                    """,
                    (msg_id, row["session"], row["sender"], row["body"]),
                )
            else:
                deduplicated += 1

        for sess_name in sessions_touched:
            agg = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(MIN(ts), 0) AS min_ts, COALESCE(MAX(ts), 0) AS max_ts
                FROM imported_messages WHERE session = ?;
                """,
                (sess_name,),
            ).fetchone()
            conn.execute(
                """
                INSERT INTO imported_sessions (
                    session, source_zip, message_count, first_ts, last_ts, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(session) DO UPDATE SET
                    source_zip=excluded.source_zip,
                    message_count=excluded.message_count,
                    first_ts=excluded.first_ts,
                    last_ts=excluded.last_ts,
                    imported_at=excluded.imported_at;
                """,
                (sess_name, zp.name, int(agg[0]), int(agg[1]), int(agg[2]), now),
            )

        if mdir is not None and staged_moves:
            for staged_file, dest in staged_moves:
                _ensure_private_dir_tree(dest.parent, mdir)
                os.replace(staged_file, dest)
                os.chmod(dest, 0o600)

        conn.commit()

    return {
        "status": "ok",
        "zip_path": str(zp),
        "archive_db_path": str(dbp),
        "media_dir": str(mdir) if mdir is not None else None,
        "sessions": sessions_touched,
        "imported": inserted,
        "deduplicated": deduplicated,
        "total_parsed": inserted + deduplicated,
        "attachments_extracted": len(attachment_entries) if mdir is not None else 0,
        "attachments": [
            {
                "zip_entry": v["zip_entry"],
                "name": v["name"],
                "extracted_path": v["extracted_path"],
                "size": v["size"],
                "sha256": v["sha256"],
            }
            for v in sorted(extracted_by_rel.values(), key=lambda x: x["zip_entry"])
        ],
        "fts_tokenizer": tokenizer,
    }


class ImportedArchiveReader:
    """Read-only query reader for imported WeChat forward-ZIP SQLite archives."""

    def __init__(self, archive_db_path: Path | str) -> None:
        self.db_path = Path(archive_db_path)

    def available(self) -> bool:
        """Return True when a non-symlink archive SQLite file exists in a non-symlink dir."""
        if self.db_path.parent.name and str(self.db_path.parent) not in {"/tmp", "/var", "/etc"}:
            if self.db_path.parent.is_symlink():
                return False
        return self.db_path.is_file() and not self.db_path.is_symlink()

    def _connect_ro(self) -> sqlite3.Connection:
        if self.db_path.is_symlink() or (
            self.db_path.parent.name
            and str(self.db_path.parent) not in {"/tmp", "/var", "/etc"}
            and self.db_path.parent.is_symlink()
        ):
            raise ZipImportError(f"Refusing symlink archive path: {self.db_path.name}")
        conn = sqlite3.connect(
            f"{self.db_path.resolve().as_uri()}?mode=ro",
            uri=True,
        )
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> Dict[str, Any]:
        try:
            attachments = json.loads(row["attachments_json"] or "[]")
        except json.JSONDecodeError:
            attachments = []
        return {
            "id": int(row["id"]),
            "dedup_key": row["dedup_key"],
            "session": row["session"],
            "ts": int(row["ts"]),
            "time": row["time_str"],
            "sender": row["sender"],
            "msg_type": row["msg_type"],
            "body": row["body"],
            "attachments": attachments,
            "source_file": row["source_file"],
        }

    @staticmethod
    def _detect_tokenizer(conn: sqlite3.Connection) -> str:
        try:
            row = conn.execute(
                "SELECT value FROM archive_meta WHERE key = 'fts_tokenizer' LIMIT 1;"
            ).fetchone()
            if row and row[0]:
                return str(row[0])
        except sqlite3.Error:
            pass
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='imported_messages_fts';"
        ).fetchone()
        if row and row[0] and "trigram" in str(row[0]).lower():
            return "trigram"
        return "unicode61"

    def list_sessions(self) -> List[Dict[str, Any]]:
        """List imported archive sessions ordered by latest message timestamp."""
        if not self.available():
            return []
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                rows = conn.execute(
                    """
                    SELECT session, source_zip, message_count, first_ts, last_ts, imported_at
                    FROM imported_sessions
                    ORDER BY last_ts DESC, session ASC;
                    """
                ).fetchall()
                return [
                    {
                        "session": r["session"],
                        "source_zip": r["source_zip"],
                        "message_count": int(r["message_count"]),
                        "first_ts": int(r["first_ts"]),
                        "last_ts": int(r["last_ts"]),
                        "imported_at": int(r["imported_at"]),
                    }
                    for r in rows
                ]
        except sqlite3.Error:
            return []

    def get_messages(
        self,
        session: str,
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Fetch chronological messages for one imported session."""
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        empty = {
            "schema": "wechat.core.v1",
            "session": session,
            "messages": [],
            "count": 0,
            "total": 0,
            "offset": offset,
            "limit": limit,
            "has_more": False,
        }
        if not session or not self.available():
            return empty

        where = ["session = ?"]
        params: List[Any] = [session]
        if since and int(since) > 0:
            where.append("ts >= ?")
            params.append(int(since))
        if until is not None:
            where.append("ts <= ?")
            params.append(int(until))
        where_sql = " AND ".join(where)

        try:
            with contextlib.closing(self._connect_ro()) as conn:
                total = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM imported_messages WHERE {where_sql};",
                        params,
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    f"""
                    SELECT id, dedup_key, session, ts, time_str, sender, msg_type,
                           body, attachments_json, source_file
                    FROM imported_messages
                    WHERE {where_sql}
                    ORDER BY ts ASC, id ASC
                    LIMIT ? OFFSET ?;
                    """,
                    (*params, limit, offset),
                ).fetchall()
                msgs = [self._row_to_message(r) for r in rows]
                return {
                    "schema": "wechat.core.v1",
                    "session": session,
                    "messages": msgs,
                    "count": len(msgs),
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                    "has_more": (offset + len(msgs)) < total,
                }
        except sqlite3.Error:
            return empty

    def search(
        self,
        query: str,
        session: Optional[str] = None,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Full-text search imported messages via FTS5 (trigram/unicode61) with LIKE fallback."""
        limit = max(1, min(int(limit), 500))
        raw_q = (query or "").strip()
        empty = {
            "schema": "wechat.core.v1",
            "query": query,
            "session": session,
            "results": [],
            "total": 0,
            "limit": limit,
            "tokenizer": None,
        }
        if not raw_q or not self.available():
            return empty

        tokens = [t for t in raw_q.split() if t]
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                tokenizer = self._detect_tokenizer(conn)
                can_use_trigram_fts = (
                    tokenizer == "trigram" and bool(tokens) and all(len(t) >= 3 for t in tokens)
                )
                can_use_unicode_fts = (
                    tokenizer == "unicode61"
                    and bool(tokens)
                    and all(t.isascii() and len(t) >= 1 for t in tokens)
                )

                rows: List[sqlite3.Row] = []
                total = 0

                if can_use_trigram_fts or can_use_unicode_fts:
                    fts_expr = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
                    sess_sql = "AND m.session = ?" if session else ""
                    sess_params: Tuple[Any, ...] = (session,) if session else ()
                    total = int(
                        conn.execute(
                            f"""
                            SELECT COUNT(*)
                            FROM imported_messages_fts f
                            JOIN imported_messages m ON m.id = f.message_id
                            WHERE imported_messages_fts MATCH ? {sess_sql};
                            """,
                            (fts_expr, *sess_params),
                        ).fetchone()[0]
                    )
                    if total > 0 or can_use_trigram_fts:
                        rows = conn.execute(
                            f"""
                            SELECT m.id, m.dedup_key, m.session, m.ts, m.time_str, m.sender,
                                   m.msg_type, m.body, m.attachments_json, m.source_file
                            FROM imported_messages_fts f
                            JOIN imported_messages m ON m.id = f.message_id
                            WHERE imported_messages_fts MATCH ? {sess_sql}
                            ORDER BY m.ts DESC, m.id DESC
                            LIMIT ?;
                            """,
                            (fts_expr, *sess_params, limit),
                        ).fetchall()
                        return {
                            "schema": "wechat.core.v1",
                            "query": query,
                            "session": session,
                            "results": [self._row_to_message(r) for r in rows],
                            "total": total,
                            "limit": limit,
                            "tokenizer": tokenizer,
                        }

                clauses: List[str] = []
                like_params: List[Any] = []
                for tok in (tokens or [raw_q]):
                    pat = f"%{_escape_like(tok)}%"
                    clauses.append("(sender LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')")
                    like_params.extend([pat, pat])
                if session:
                    clauses.append("session = ?")
                    like_params.append(session)
                where_sql = "WHERE " + " AND ".join(clauses)
                total = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM imported_messages {where_sql};",
                        like_params,
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    f"""
                    SELECT id, dedup_key, session, ts, time_str, sender, msg_type,
                           body, attachments_json, source_file
                    FROM imported_messages
                    {where_sql}
                    ORDER BY ts DESC, id DESC
                    LIMIT ?;
                    """,
                    (*like_params, limit),
                ).fetchall()

                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "session": session,
                    "results": [self._row_to_message(r) for r in rows],
                    "total": total,
                    "limit": limit,
                    "tokenizer": tokenizer,
                }
        except sqlite3.Error:
            return empty
