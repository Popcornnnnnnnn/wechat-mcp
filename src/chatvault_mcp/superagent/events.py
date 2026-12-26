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

"""SuperAgent durable event store, canonical event generation, and untrusted-data framing."""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from chatvault_mcp.db.doc_parser import MAX_MESSAGE_XML_BYTES, safe_xml_fromstring
from chatvault_mcp.db.dossier import _QUESTION_RE
from chatvault_mcp.db.open_loops import (
    canonical_self_wxids,
    extract_at_userlist,
    message_mentions_self,
)
from chatvault_mcp.mcp.spotlighting import (
    DATA_ORIGIN_UNTRUSTED_CHAT,
    apply_spotlighting,
)
from chatvault_mcp.privacy import strip_invisible_controls
from chatvault_mcp.private_files import _reject_path_symlinks, prepare_private_database

EVENT_SCHEMA = "chatvault.superagent.event.v1"
INGEST_SCHEMA = "chatvault.superagent.ingest.v1"

EVENT_MESSAGE_ARRIVED = "message_arrived"
EVENT_MENTION_OR_IMPLICIT_ASK = "mention_or_implicit_ask"
EVENT_FILE_RECEIVED = "file_received"
EVENT_THREAD_HEATED_UP = "thread_heated_up"
EVENT_TYPES: Tuple[str, ...] = (
    EVENT_MESSAGE_ARRIVED,
    EVENT_MENTION_OR_IMPLICIT_ASK,
    EVENT_FILE_RECEIVED,
    EVENT_THREAD_HEATED_UP,
)

_GROUP_SUFFIXES = ("@chatroom", "@im.chatroom")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_MAX_TIMESTAMP = 2**63 - 1
_MAX_CONTENT_CHARS = 4000


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _clean_identifier(value: Any, *, max_len: int = 200) -> str:
    cleaned = strip_invisible_controls(_text(value))
    cleaned = _CTRL_RE.sub("", cleaned).strip()
    return cleaned[:max_len]


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None or value == "":
        return default
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _parse_timestamp(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        ts = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped.isdigit():
            return None
        ts = int(stripped)
    else:
        return None
    if 0 < ts <= _MAX_TIMESTAMP:
        return ts
    return None


def _session_is_group(session: str, explicit: Optional[bool]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return session.casefold().endswith(_GROUP_SUFFIXES)


def _is_self_message(
    sender_wxid: str,
    sender_name: str,
    *,
    self_wxid: str,
    self_names: Sequence[str],
) -> bool:
    if sender_wxid and self_wxid:
        self_lows = {w.lower() for w in canonical_self_wxids(self_wxid)}
        if sender_wxid.lower() in self_lows:
            return True
    if sender_name:
        sender_cf = sender_name.casefold()
        for name in self_names:
            clean = str(name or "").strip().casefold()
            if clean and clean == sender_cf:
                return True
    return False


def _extract_file_attachment(message_type: int, content: str) -> Optional[Dict[str, str]]:
    if message_type != 49 or not content:
        return None
    raw = content.strip()
    start = raw.find("<")
    if start < 0:
        return None
    try:
        root = safe_xml_fromstring(raw[start:], max_bytes=MAX_MESSAGE_XML_BYTES)
    except Exception:
        return None

    def _first(tags: Tuple[str, ...]) -> str:
        for elem in root.iter():
            if not isinstance(elem.tag, str):
                continue
            tag = elem.tag.rsplit("}", 1)[-1].lower()
            if tag in tags and elem.text and elem.text.strip():
                return elem.text.strip()
        return ""

    app_type = _first(("type",))
    fileext = _first(("fileext",))
    if app_type != "6" and not fileext:
        return None
    title = _first(("title", "datatitle"))
    return {"file_name": title or fileext or "file", "file_ext": fileext}


def _detect_ask(
    source_xml: str,
    content: str,
    *,
    self_wxid: str,
    self_names: Sequence[str],
) -> Optional[Dict[str, Any]]:
    self_wxids = {w.lower() for w in canonical_self_wxids(self_wxid)}
    at_users = {u.lower() for u in extract_at_userlist(source_xml)}
    if self_wxids & at_users:
        return {
            "ask_kind": "direct_mention",
            "mention_via": "atuserlist",
            "direct_mention": True,
        }
    probe = {"source": source_xml, "content": content}
    if message_mentions_self(probe, self_wxid=self_wxid, self_names=self_names):
        return {
            "ask_kind": "direct_mention",
            "mention_via": "text",
            "direct_mention": True,
        }
    if content and _QUESTION_RE.search(content):
        return {
            "ask_kind": "implicit_question",
            "mention_via": None,
            "direct_mention": False,
        }
    return None


@dataclass(frozen=True)
class _NormalizedMessage:
    session: str
    session_display_name: str
    occurred_at: int
    message_type: int
    server_id: int
    local_id: int
    shard: str
    sender: str
    sender_wxid: str
    content: str
    source: str
    is_group: bool
    message_key: str


def _message_key_for(
    *,
    session: str,
    server_id: int,
    local_id: int,
    shard: str,
    occurred_at: int,
    sender_wxid: str,
    message_type: int,
    content: str,
) -> str:
    if server_id > 0:
        return f"m:{session}:s:{server_id}"
    if local_id > 0:
        return f"m:{session}:l:{shard}:{local_id}:{occurred_at}"
    digest = hashlib.blake2b(
        f"{sender_wxid}|{message_type}|{occurred_at}|{content}".encode("utf-8"),
        digest_size=16,
    ).hexdigest()
    return f"m:{session}:h:{digest}"


def _normalize_message(
    msg: Any,
    *,
    session: Optional[str] = None,
    session_display_name: Optional[str] = None,
    is_group: Optional[bool] = None,
    self_wxid: str = "",
    self_names: Sequence[str] = (),
) -> Tuple[Optional[_NormalizedMessage], str]:
    if not isinstance(msg, Mapping):
        return None, "invalid"
    raw_session = session if session is not None else (msg.get("session") or msg.get("username") or "")
    sess = _clean_identifier(raw_session)
    occurred_at = _parse_timestamp(msg.get("create_time"))
    if not sess or occurred_at is None:
        return None, "invalid"
    group = _session_is_group(sess, is_group)
    sender_wxid = _clean_identifier(msg.get("sender_wxid"))
    sender = _clean_identifier(msg.get("sender"))
    if not sender_wxid and not group:
        sender_wxid = sess
    if _is_self_message(sender_wxid, sender, self_wxid=self_wxid, self_names=self_names):
        return None, "self"
    message_type = _safe_int(msg.get("type"), default=1)
    if message_type <= 0:
        message_type = 1
    server_id = max(0, _safe_int(msg.get("server_id"), default=0))
    local_id = max(0, _safe_int(msg.get("local_id"), default=0))
    shard = _clean_identifier(msg.get("shard"), max_len=64)
    content = _text(msg.get("content"))[:_MAX_CONTENT_CHARS]
    source = _text(msg.get("source"))[:_MAX_CONTENT_CHARS]
    display_source = (
        session_display_name
        if session_display_name is not None
        else (msg.get("session_display_name") or sess)
    )
    display = _clean_identifier(display_source, max_len=120) or sess
    message_key = _message_key_for(
        session=sess,
        server_id=server_id,
        local_id=local_id,
        shard=shard,
        occurred_at=occurred_at,
        sender_wxid=sender_wxid,
        message_type=message_type,
        content=content,
    )
    return (
        _NormalizedMessage(
            session=sess,
            session_display_name=display,
            occurred_at=occurred_at,
            message_type=message_type,
            server_id=server_id,
            local_id=local_id,
            shard=shard,
            sender=sender,
            sender_wxid=sender_wxid,
            content=content,
            source=source,
            is_group=group,
            message_key=message_key,
        ),
        "ok",
    )


def _frame_untrusted(raw_data: Mapping[str, Any], *, spotlight_mode: str) -> Dict[str, Any]:
    payload = {k: v for k, v in raw_data.items() if isinstance(v, str) and v != ""}
    if "content" not in payload:
        payload["content"] = ""
    framed = apply_spotlighting(
        payload,
        enabled=True,
        mode=spotlight_mode,
        data_origin=DATA_ORIGIN_UNTRUSTED_CHAT,
    )
    data: Dict[str, Any] = {"trust": DATA_ORIGIN_UNTRUSTED_CHAT}
    data.update(framed)
    return data


def _build_event(
    *,
    event_type: str,
    message_key: str,
    message: _NormalizedMessage,
    details: Mapping[str, Any],
    raw_data: Mapping[str, Any],
    spotlight_mode: str,
) -> Dict[str, Any]:
    dedup_key = f"{event_type}:{message_key}"
    event_id = hashlib.blake2b(dedup_key.encode("utf-8"), digest_size=16).hexdigest()
    return {
        "schema": EVENT_SCHEMA,
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": message.occurred_at,
        "session": message.session,
        "sender_wxid": message.sender_wxid,
        "is_group": message.is_group,
        "message_type": message.message_type,
        "server_id": message.server_id,
        "dedup_key": dedup_key,
        "details": dict(details),
        "data": _frame_untrusted(raw_data, spotlight_mode=spotlight_mode),
    }


def _event_data_fields(message: _NormalizedMessage) -> Dict[str, Any]:
    return {
        "content": message.content,
        "sender": message.sender,
        "session_display_name": message.session_display_name,
    }


def _base_events_for_message(
    message: _NormalizedMessage,
    *,
    self_wxid: str,
    self_names: Sequence[str],
    spotlight_mode: str,
) -> List[Dict[str, Any]]:
    raw_data = _event_data_fields(message)
    events = [
        _build_event(
            event_type=EVENT_MESSAGE_ARRIVED,
            message_key=message.message_key,
            message=message,
            details={},
            raw_data=raw_data,
            spotlight_mode=spotlight_mode,
        )
    ]
    ask = _detect_ask(
        message.source,
        message.content,
        self_wxid=self_wxid,
        self_names=self_names,
    )
    if ask is not None:
        events.append(
            _build_event(
                event_type=EVENT_MENTION_OR_IMPLICIT_ASK,
                message_key=message.message_key,
                message=message,
                details=ask,
                raw_data=raw_data,
                spotlight_mode=spotlight_mode,
            )
        )
    file_info = _extract_file_attachment(message.message_type, message.content)
    if file_info is not None:
        file_raw = dict(raw_data)
        file_raw["file_name"] = file_info["file_name"]
        events.append(
            _build_event(
                event_type=EVENT_FILE_RECEIVED,
                message_key=message.message_key,
                message=message,
                details={"attachment_kind": "file"},
                raw_data=file_raw,
                spotlight_mode=spotlight_mode,
            )
        )
    return events


def generate_message_events(
    msg: Mapping[str, Any],
    *,
    session: Optional[str] = None,
    session_display_name: Optional[str] = None,
    is_group: Optional[bool] = None,
    self_wxid: str = "",
    self_names: Sequence[str] = (),
    spotlight_mode: str = "delimited",
) -> List[Dict[str, Any]]:
    """Generate canonical events for one message without touching the database."""
    message, _ = _normalize_message(
        msg,
        session=session,
        session_display_name=session_display_name,
        is_group=is_group,
        self_wxid=self_wxid,
        self_names=self_names,
    )
    if message is None:
        return []
    return _base_events_for_message(
        message,
        self_wxid=self_wxid,
        self_names=self_names,
        spotlight_mode=spotlight_mode,
    )


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    session TEXT NOT NULL,
    sender_wxid TEXT NOT NULL,
    is_group INTEGER NOT NULL,
    message_type INTEGER NOT NULL,
    server_id INTEGER NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    ingested_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session_type_time
    ON events(session, event_type, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_occurred ON events(occurred_at, seq);

CREATE TABLE IF NOT EXISTS event_cursors (
    consumer TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS source_watermarks (
    source TEXT NOT NULL,
    session TEXT NOT NULL,
    watermark_ts INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (source, session)
);

CREATE TABLE IF NOT EXISTS message_activity (
    session TEXT NOT NULL,
    message_key TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    sender_key TEXT NOT NULL,
    PRIMARY KEY (session, message_key)
);
CREATE INDEX IF NOT EXISTS idx_activity_session_ts
    ON message_activity(session, occurred_at);
"""


class EventStore:
    """Durable SQLite WAL event queue with idempotent dedup, cursors, and source watermarks."""

    def __init__(self, db_path: Union[str, Path], *, busy_timeout_ms: int = 5000) -> None:
        raw_path = Path(db_path).expanduser()
        _reject_path_symlinks(raw_path, check_leaf=True)
        self.db_path = raw_path.resolve()
        self.busy_timeout_ms = max(1, int(busy_timeout_ms))
        prepare_private_database(self.db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path.is_symlink():
            raise sqlite3.OperationalError("Symlinked superagent database is not permitted")
        conn = sqlite3.connect(self.db_path, timeout=self.busy_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(_SCHEMA_SQL)
            conn.commit()

    @staticmethod
    def _load_watermarks(
        conn: sqlite3.Connection,
        source: str,
        sessions: Sequence[str],
    ) -> Dict[str, int]:
        unique_sessions = sorted(set(sessions))
        if not unique_sessions:
            return {}
        placeholders = ",".join("?" for _ in unique_sessions)
        rows = conn.execute(
            f"SELECT session, watermark_ts FROM source_watermarks "
            f"WHERE source = ? AND session IN ({placeholders})",
            (source, *unique_sessions),
        ).fetchall()
        return {str(r["session"]): int(r["watermark_ts"]) for r in rows}

    @staticmethod
    def _insert_event(conn: sqlite3.Connection, event: Mapping[str, Any]) -> Optional[int]:
        payload = {k: v for k, v in event.items() if k != "seq"}
        cur = conn.execute(
            "INSERT OR IGNORE INTO events ("
            "event_id, event_type, occurred_at, session, sender_wxid, is_group, "
            "message_type, server_id, dedup_key, payload_json, ingested_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event["event_id"],
                event["event_type"],
                int(event["occurred_at"]),
                event["session"],
                event["sender_wxid"],
                1 if event["is_group"] else 0,
                int(event["message_type"]),
                int(event["server_id"]),
                event["dedup_key"],
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                time.time(),
            ),
        )
        if cur.rowcount == 0:
            return None
        return int(cur.lastrowid or 0)

    def _maybe_heat_event(
        self,
        conn: sqlite3.Connection,
        message: _NormalizedMessage,
        *,
        heat_threshold: int,
        heat_min_senders: int,
        heat_window_seconds: int,
        heat_cooldown_seconds: int,
        spotlight_mode: str,
    ) -> Optional[Dict[str, Any]]:
        if heat_threshold <= 1 or heat_min_senders <= 0:
            return None
        window_start = max(0, message.occurred_at - max(0, int(heat_window_seconds)))
        row = conn.execute(
            "SELECT COUNT(*) AS cnt, COUNT(DISTINCT sender_key) AS people "
            "FROM message_activity WHERE session = ? AND occurred_at >= ? AND occurred_at <= ?",
            (message.session, window_start, message.occurred_at),
        ).fetchone()
        if row is None:
            return None
        count = int(row["cnt"])
        people = int(row["people"])
        if count < heat_threshold or people < heat_min_senders:
            return None
        cooldown = max(0, int(heat_cooldown_seconds))
        if cooldown > 0:
            recent = conn.execute(
                "SELECT 1 FROM events WHERE session = ? AND event_type = ? AND occurred_at >= ? LIMIT 1",
                (message.session, EVENT_THREAD_HEATED_UP, message.occurred_at - cooldown),
            ).fetchone()
            if recent is not None:
                return None
        return _build_event(
            event_type=EVENT_THREAD_HEATED_UP,
            message_key=message.message_key,
            message=message,
            details={
                "message_count": count,
                "participant_count": people,
                "window_seconds": max(0, int(heat_window_seconds)),
            },
            raw_data=_event_data_fields(message),
            spotlight_mode=spotlight_mode,
        )

    def ingest_messages(
        self,
        messages: Iterable[Any],
        *,
        session: Optional[str] = None,
        session_display_name: Optional[str] = None,
        is_group: Optional[bool] = None,
        source: str = "default",
        self_wxid: str = "",
        self_names: Sequence[str] = (),
        spotlight_mode: str = "delimited",
        heat_threshold: int = 4,
        heat_min_senders: int = 2,
        heat_window_seconds: int = 120,
        heat_cooldown_seconds: int = 300,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "schema": INGEST_SCHEMA,
            "inserted": 0,
            "duplicates": 0,
            "skipped_invalid": 0,
            "skipped_self": 0,
            "skipped_watermark": 0,
            "events": [],
            "watermarks": {},
            "sessions": [],
        }
        raw_items = list(messages) if messages is not None else []
        normalized: List[_NormalizedMessage] = []
        for item in raw_items:
            message, reason = _normalize_message(
                item,
                session=session,
                session_display_name=session_display_name,
                is_group=is_group,
                self_wxid=self_wxid,
                self_names=self_names,
            )
            if message is None:
                if reason == "self":
                    result["skipped_self"] += 1
                else:
                    result["skipped_invalid"] += 1
                continue
            normalized.append(message)
        if not normalized:
            return result

        src = _clean_identifier(source) or "default"
        normalized.sort(
            key=lambda m: (
                m.occurred_at,
                m.server_id,
                m.local_id,
                m.session,
                m.message_key,
            )
        )
        with contextlib.closing(self._connect()) as conn:
            with conn:
                watermarks = self._load_watermarks(
                    conn,
                    src,
                    [m.session for m in normalized],
                )
                for message in normalized:
                    existing_wm = watermarks.get(message.session)
                    if existing_wm is not None and message.occurred_at < existing_wm:
                        result["skipped_watermark"] += 1
                        continue
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO message_activity "
                        "(session, message_key, occurred_at, sender_key) VALUES (?, ?, ?, ?)",
                        (
                            message.session,
                            message.message_key,
                            message.occurred_at,
                            message.sender_wxid or message.sender or "unknown",
                        ),
                    )
                    if cur.rowcount == 0:
                        result["duplicates"] += 1
                        new_watermark = max(existing_wm or 0, message.occurred_at)
                        if watermarks.get(message.session) != new_watermark:
                            watermarks[message.session] = new_watermark
                            conn.execute(
                                "INSERT INTO source_watermarks "
                                "(source, session, watermark_ts, updated_at) VALUES (?, ?, ?, ?) "
                                "ON CONFLICT(source, session) DO UPDATE SET "
                                "watermark_ts = MAX(source_watermarks.watermark_ts, excluded.watermark_ts), "
                                "updated_at = excluded.updated_at",
                                (src, message.session, new_watermark, time.time()),
                            )
                        continue

                    base_events = _base_events_for_message(
                        message,
                        self_wxid=self_wxid,
                        self_names=self_names,
                        spotlight_mode=spotlight_mode,
                    )
                    for event in base_events:
                        seq = self._insert_event(conn, event)
                        if seq is None:
                            result["duplicates"] += 1
                            continue
                        event_with_seq = dict(event)
                        event_with_seq["seq"] = seq
                        result["events"].append(event_with_seq)
                        result["inserted"] += 1

                    heat_event = self._maybe_heat_event(
                        conn,
                        message,
                        heat_threshold=max(0, int(heat_threshold)),
                        heat_min_senders=max(0, int(heat_min_senders)),
                        heat_window_seconds=max(0, int(heat_window_seconds)),
                        heat_cooldown_seconds=max(0, int(heat_cooldown_seconds)),
                        spotlight_mode=spotlight_mode,
                    )
                    if heat_event is not None:
                        seq = self._insert_event(conn, heat_event)
                        if seq is not None:
                            heat_event["seq"] = seq
                            result["events"].append(heat_event)
                            result["inserted"] += 1

                    new_watermark = max(existing_wm or 0, message.occurred_at)
                    watermarks[message.session] = new_watermark
                    conn.execute(
                        "INSERT INTO source_watermarks "
                        "(source, session, watermark_ts, updated_at) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(source, session) DO UPDATE SET "
                        "watermark_ts = MAX(source_watermarks.watermark_ts, excluded.watermark_ts), "
                        "updated_at = excluded.updated_at",
                        (src, message.session, new_watermark, time.time()),
                    )
                result["watermarks"] = dict(watermarks)
                result["sessions"] = sorted(watermarks)
        return result

    def ingest_from_reader(
        self,
        reader: Any,
        *,
        source: str = "reader",
        chat_limit: int = 30,
        messages_per_session: int = 40,
        self_wxid: str = "",
        self_names: Sequence[str] = (),
        spotlight_mode: str = "delimited",
        heat_threshold: int = 4,
        heat_min_senders: int = 2,
        heat_window_seconds: int = 120,
        heat_cooldown_seconds: int = 300,
        sessions: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "schema": INGEST_SCHEMA,
            "inserted": 0,
            "duplicates": 0,
            "skipped_invalid": 0,
            "skipped_self": 0,
            "skipped_watermark": 0,
            "events": [],
            "watermarks": {},
            "sessions": [],
            "sessions_scanned": 0,
            "read_errors": 0,
        }
        try:
            raw_chats = reader.list_chats(limit=max(1, int(chat_limit))) or []
        except Exception:
            result["read_errors"] += 1
            return result
        allowed = (
            {str(s).strip() for s in sessions if str(s).strip()}
            if sessions
            else None
        )
        for chat in raw_chats:
            if not isinstance(chat, Mapping):
                continue
            sess = _clean_identifier(chat.get("username") or chat.get("session") or "")
            if not sess or (allowed is not None and sess not in allowed):
                continue
            display = _clean_identifier(
                chat.get("display_name") or sess,
                max_len=120,
            ) or sess
            group = (
                bool(chat.get("is_group"))
                if isinstance(chat.get("is_group"), bool)
                else _session_is_group(sess, None)
            )
            since = self.source_watermark(source, sess) or 0
            try:
                resp = reader.get_messages(
                    sess,
                    limit=max(1, int(messages_per_session)),
                    since_time=since,
                    order="asc",
                    latest=False,
                    compact=True,
                )
            except Exception:
                result["read_errors"] += 1
                continue
            result["sessions_scanned"] += 1
            raw_msgs: Any = []
            if isinstance(resp, Mapping):
                raw_msgs = resp.get("messages") or []
            if not isinstance(raw_msgs, list):
                raw_msgs = []
            sub = self.ingest_messages(
                raw_msgs,
                session=sess,
                session_display_name=display,
                is_group=group,
                source=source,
                self_wxid=self_wxid,
                self_names=self_names,
                spotlight_mode=spotlight_mode,
                heat_threshold=heat_threshold,
                heat_min_senders=heat_min_senders,
                heat_window_seconds=heat_window_seconds,
                heat_cooldown_seconds=heat_cooldown_seconds,
            )
            for key in (
                "inserted",
                "duplicates",
                "skipped_invalid",
                "skipped_self",
                "skipped_watermark",
            ):
                result[key] += int(sub.get(key, 0))
            result["events"].extend(sub.get("events") or [])
            result["watermarks"].update(sub.get("watermarks") or {})
            result["sessions"].append(sess)
        result["sessions"] = sorted(set(result["sessions"]))
        return result

    def drain(
        self,
        after_seq: Optional[int] = None,
        *,
        consumer: Optional[str] = None,
        limit: int = 100,
        event_types: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        if after_seq is None:
            after_seq = self.cursor(consumer) if consumer is not None else 0
        try:
            effective_after = max(0, int(after_seq))
        except (TypeError, ValueError):
            effective_after = 0
        try:
            effective_limit = max(1, min(int(limit), 1000))
        except (TypeError, ValueError):
            effective_limit = 100
        query = "SELECT seq, payload_json FROM events WHERE seq > ?"
        params: List[Any] = [effective_after]
        if event_types:
            allowed = [str(t) for t in event_types if str(t)]
            if allowed:
                query += f" AND event_type IN ({','.join('?' for _ in allowed)})"
                params.extend(allowed)
        query += " ORDER BY seq ASC LIMIT ?"
        params.append(effective_limit)
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
        events: List[Dict[str, Any]] = []
        for row in rows:
            payload = json.loads(row["payload_json"])
            event = dict(payload)
            event["seq"] = int(row["seq"])
            events.append(event)
        return events

    def ack(self, consumer: str, seq: int) -> int:
        name = _clean_identifier(consumer, max_len=100)
        if not name:
            raise ValueError("consumer must be non-empty")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ValueError("seq must be a non-negative integer")
        with contextlib.closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO event_cursors (consumer, last_seq, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(consumer) DO UPDATE SET "
                    "last_seq = MAX(event_cursors.last_seq, excluded.last_seq), "
                    "updated_at = excluded.updated_at",
                    (name, seq, time.time()),
                )
                row = conn.execute(
                    "SELECT last_seq FROM event_cursors WHERE consumer = ?",
                    (name,),
                ).fetchone()
        return int(row["last_seq"]) if row is not None else seq

    def cursor(self, consumer: str) -> int:
        name = _clean_identifier(consumer, max_len=100)
        if not name:
            return 0
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT last_seq FROM event_cursors WHERE consumer = ?",
                (name,),
            ).fetchone()
        return int(row["last_seq"]) if row is not None else 0

    def source_watermark(self, source: str, session: str) -> Optional[int]:
        src = _clean_identifier(source) or "default"
        sess = _clean_identifier(session)
        if not sess:
            return None
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT watermark_ts FROM source_watermarks WHERE source = ? AND session = ?",
                (src, sess),
            ).fetchone()
        return int(row["watermark_ts"]) if row is not None else None
