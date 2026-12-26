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

"""Private SQLite bi-temporal knowledge graph store with evidence and privacy filtering."""
from __future__ import annotations

import contextlib
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union
import uuid

from chatvault_mcp.memory.extract import (
    FACT_KINDS,
    FACT_RELATIONS,
    RELATION_BY_KIND,
    TOPIC_KINDS,
    DeterministicExtractor,
    FactCandidate,
    FactExtractor,
    kind_for_relation,
)
from chatvault_mcp.privacy import PrivacyPolicy
from chatvault_mcp.privacy_scope import is_session_excluded, is_target_excluded
from chatvault_mcp.private_files import prepare_private_database

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(kind, canonical_key)
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id TEXT PRIMARY KEY,
    src_id TEXT NOT NULL REFERENCES graph_nodes(id),
    relation TEXT NOT NULL,
    dst_id TEXT NOT NULL REFERENCES graph_nodes(id),
    subject_key TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    attributes_json TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.8,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER,
    superseded_by TEXT,
    recorded_at INTEGER NOT NULL,
    batch_id TEXT NOT NULL DEFAULT '',
    extractor TEXT NOT NULL DEFAULT '',
    CHECK (valid_to IS NULL OR valid_to >= valid_from)
);

CREATE INDEX IF NOT EXISTS idx_graph_edges_active
    ON graph_edges(valid_to, src_id, relation);
CREATE INDEX IF NOT EXISTS idx_graph_edges_subject
    ON graph_edges(subject_key, valid_from);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst
    ON graph_edges(dst_id, relation);

CREATE TABLE IF NOT EXISTS graph_evidence (
    id TEXT PRIMARY KEY,
    edge_id TEXT NOT NULL REFERENCES graph_edges(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    local_id TEXT NOT NULL DEFAULT '',
    sender_wxid TEXT NOT NULL DEFAULT '',
    sender TEXT NOT NULL DEFAULT '',
    create_time INTEGER NOT NULL DEFAULT 0,
    snippet TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_graph_evidence_edge ON graph_evidence(edge_id);

CREATE TABLE IF NOT EXISTS memory_batches (
    id TEXT PRIMARY KEY,
    extractor TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    completed_at INTEGER NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    processed INTEGER NOT NULL DEFAULT 0,
    skipped_existing INTEGER NOT NULL DEFAULT 0,
    skipped_invalid INTEGER NOT NULL DEFAULT 0,
    extractor_errors INTEGER NOT NULL DEFAULT 0,
    facts_created INTEGER NOT NULL DEFAULT 0,
    facts_superseded INTEGER NOT NULL DEFAULT 0,
    facts_rejected INTEGER NOT NULL DEFAULT 0,
    evidence_added INTEGER NOT NULL DEFAULT 0,
    watermark_ts INTEGER NOT NULL DEFAULT 0,
    watermark_server_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS memory_processed_messages (
    extractor TEXT NOT NULL,
    session_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    processed_at INTEGER NOT NULL,
    PRIMARY KEY(extractor, session_id, server_id)
);

CREATE TABLE IF NOT EXISTS memory_watermarks (
    extractor TEXT NOT NULL,
    session_id TEXT NOT NULL,
    last_create_time INTEGER NOT NULL DEFAULT 0,
    last_server_id TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(extractor, session_id)
);
"""


class MemoryGraphError(RuntimeError):
    """Raised when the memory graph database cannot be opened or is corrupt."""


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _load_json_object(raw: Any) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        loaded = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _normalize_attributes(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        return {}
    out: Dict[str, Any] = {}
    for key, value in raw.items():
        clean_key = str(key).strip()
        if not clean_key:
            continue
        out[clean_key] = json.loads(_json_dumps(value))
    return out


def _hash_id(prefix: str, *parts: Any) -> str:
    raw = "\x1f".join(str(part) for part in parts).encode("utf-8")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:20]}"


def _node_id(kind: str, canonical_key: str) -> str:
    digest = hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()[:16]
    return f"n_{kind}_{digest}"


def _text(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="replace").strip()
        except Exception:
            return ""
    return str(value).strip()


def _trim(text: str, limit: int = 240) -> str:
    single = " ".join(text.split())
    if len(single) <= limit:
        return single
    return single[: limit - 1] + "…"


def _parse_server_id(raw: Any) -> Tuple[str, int]:
    if raw is None or isinstance(raw, bool):
        return "", 0
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, float):
        if not raw.is_integer():
            return "", 0
        raw = int(raw)
    if isinstance(raw, int):
        if raw <= 0:
            return "", 0
        return str(raw), raw
    text = str(raw).strip()
    if not text or text.startswith("-") or not text.isdigit():
        return "", 0
    value = int(text)
    if value <= 0:
        return "", 0
    return str(value), value


def _parse_timestamp(raw: Any) -> int:
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if isinstance(raw, (int, float)):
        value = float(raw)
    else:
        text = str(raw).strip()
        if not text:
            return 0
        try:
            value = float(text)
        except ValueError:
            return 0
    if value <= 0:
        return 0
    if value > 10_000_000_000:
        value /= 1000.0
    return int(value)


def _parse_message(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, Mapping):
        return None
    session_id = _text(
        raw.get("session")
        or raw.get("session_id")
        or raw.get("chat")
        or raw.get("username")
        or raw.get("chatroom")
        or raw.get("chatroom_id")
    )
    if not session_id:
        return None
    server_raw = raw.get("server_id")
    if server_raw is None:
        server_raw = raw.get("source_server_id")
    server_id, server_id_int = _parse_server_id(server_raw)
    if not server_id:
        return None
    content_raw = raw.get("content")
    if content_raw is None:
        content_raw = raw.get("text")
    content = _text(content_raw)
    if not content:
        return None
    create_time = _parse_timestamp(
        raw.get("create_time")
        if raw.get("create_time") is not None
        else raw.get("timestamp")
        if raw.get("timestamp") is not None
        else raw.get("ts")
    )
    if create_time <= 0:
        return None
    sender_wxid = _text(raw.get("sender_wxid") or raw.get("from_user"))
    sender = _text(raw.get("sender") or raw.get("sender_name") or raw.get("from_name"))
    if not sender_wxid and not sender:
        sender_wxid = session_id
        sender = session_id
    elif not sender:
        sender = sender_wxid
    return {
        "session_id": session_id,
        "server_id": server_id,
        "server_id_int": server_id_int,
        "local_id": _text(raw.get("local_id") or raw.get("msg_id")),
        "sender_wxid": sender_wxid,
        "sender": sender,
        "create_time": create_time,
        "content": content,
        "content_hash": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }


def _coerce_candidate(raw: Any) -> Optional[FactCandidate]:
    if isinstance(raw, FactCandidate):
        kind = raw.kind
        relation = raw.relation or RELATION_BY_KIND.get(kind, "")
        attributes = _normalize_attributes(raw.attributes)
        summary = _trim(str(raw.summary or ""), 240)
        topics = list(raw.topics)
        correction = bool(raw.correction)
        correction_field = raw.correction_field
        old_value = raw.old_value
        new_value = raw.new_value
        confidence = raw.confidence
    elif isinstance(raw, Mapping):
        kind = str(raw.get("kind") or "").strip().lower()
        relation = str(raw.get("relation") or RELATION_BY_KIND.get(kind, ""))
        attributes = _normalize_attributes(raw.get("attributes") or {})
        summary = _trim(str(raw.get("summary") or raw.get("text") or ""), 240)
        topics = []
        raw_topics = raw.get("topics") or []
        if isinstance(raw_topics, (list, tuple)):
            for item in raw_topics:
                if isinstance(item, Mapping):
                    topics.append(
                        (str(item.get("kind") or "project"), str(item.get("name") or ""))
                    )
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    topics.append((str(item[0]), str(item[1])))
        correction = bool(raw.get("correction"))
        correction_field = raw.get("correction_field")
        old_value = raw.get("old_value")
        new_value = raw.get("new_value")
        try:
            confidence = float(raw.get("confidence", 0.8))
        except (TypeError, ValueError):
            confidence = 0.8
    else:
        return None
    kind = kind.strip().lower()
    if kind not in FACT_KINDS:
        return None
    if relation not in FACT_RELATIONS and relation != RELATION_BY_KIND.get(kind):
        relation = RELATION_BY_KIND[kind]
    clean_topics: List[Tuple[str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for topic_kind, topic_name in topics:
        tk = str(topic_kind or "").strip().lower()
        tn = _trim(str(topic_name or ""), 120)
        if tk not in TOPIC_KINDS or not tn:
            continue
        key = (tk, tn.casefold())
        if key not in seen:
            seen.add(key)
            clean_topics.append((tk, tn))
    try:
        confidence_value = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        confidence_value = 0.8
    return FactCandidate(
        kind=kind,
        attributes=attributes,
        summary=summary,
        topics=clean_topics,
        correction=correction,
        correction_field=str(correction_field).strip().lower() if correction_field else None,
        old_value=old_value,
        new_value=new_value,
        confidence=confidence_value,
        relation=relation,
    )


def _values_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return float(left) == float(right)
    if isinstance(left, (int, float)) or isinstance(right, (int, float)):
        try:
            return float(left) == float(right)
        except (TypeError, ValueError):
            pass
    return str(left).strip().casefold() == str(right).strip().casefold()


class MemoryGraphStore:
    """SQLite-backed typed knowledge graph with bi-temporal fact edges and evidence."""

    def __init__(
        self,
        path: Union[str, Path],
        *,
        extractor: Optional[FactExtractor] = None,
    ) -> None:
        self.db_path = Path(path)
        self.extractor: FactExtractor = extractor or DeterministicExtractor()
        self._lock = threading.RLock()
        try:
            prepare_private_database(self.db_path)
            with contextlib.closing(self._connect()) as conn:
                conn.executescript(_SCHEMA_SQL)
        except sqlite3.Error as exc:
            raise MemoryGraphError("Memory graph database is unreadable or corrupt") from exc
        except OSError as exc:
            raise MemoryGraphError(
                f"Memory graph database could not be prepared: {type(exc).__name__}"
            ) from exc

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.isolation_level = None
        conn.execute("PRAGMA busy_timeout = 15000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    # ------------------------------------------------------------------
    # Ingest
    # ------------------------------------------------------------------

    def ingest(
        self,
        messages: Iterable[Any],
        *,
        batch_key: Optional[str] = None,
        extractor: Optional[FactExtractor] = None,
    ) -> Dict[str, Any]:
        """Extract and merge facts from messages incrementally and idempotently.

        Messages are processed chronologically. A message is identified by
        ``(extractor, session, server_id)``; re-ingesting it is a no-op. Facts
        without an exact positive ``server_id`` or timestamp are skipped.
        """
        ext = extractor or self.extractor
        ext_id = f"{getattr(ext, 'name', 'unknown')}@{getattr(ext, 'version', '0')}"
        if messages is None:
            raw_messages: List[Any] = []
        elif isinstance(messages, (str, bytes, Mapping)):
            raw_messages = [messages]
        else:
            try:
                raw_messages = list(messages)
            except TypeError:
                raw_messages = []
        received = len(raw_messages)
        skipped_invalid = 0
        skipped_existing = 0
        extractor_errors = 0
        processed = 0
        facts_created = 0
        facts_superseded = 0
        facts_rejected = 0
        evidence_added = 0
        started_at = int(time.time())
        batch_id = batch_key or uuid.uuid4().hex

        parsed_items: List[Tuple[Dict[str, Any], int]] = []
        for index, item in enumerate(raw_messages):
            parsed = _parse_message(item)
            if parsed is None:
                skipped_invalid += 1
                continue
            parsed_items.append((parsed, index))
        parsed_items.sort(
            key=lambda pair: (
                pair[0]["create_time"],
                pair[0]["server_id_int"],
                pair[0]["local_id"],
                pair[1],
            )
        )
        watermark_ts = 0
        watermark_sid = ""
        watermarks_by_session: Dict[str, Tuple[int, str, int]] = {}

        with self._lock:
            with contextlib.closing(self._connect()) as conn:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for msg, _index in parsed_items:
                        existing = conn.execute(
                            "SELECT 1 FROM memory_processed_messages "
                            "WHERE extractor=? AND session_id=? AND server_id=?",
                            (ext_id, msg["session_id"], msg["server_id"]),
                        ).fetchone()
                        if existing is not None:
                            skipped_existing += 1
                            continue
                        try:
                            raw_candidates = list(ext.extract(msg) or [])
                        except Exception:
                            extractor_errors += 1
                            continue
                        candidates: List[FactCandidate] = []
                        for raw_candidate in raw_candidates:
                            candidate = _coerce_candidate(raw_candidate)
                            if candidate is None:
                                facts_rejected += 1
                                continue
                            candidates.append(candidate)
                        processed += 1
                        now = int(time.time())
                        for fact_index, fact in enumerate(candidates):
                            result = self._apply_fact(
                                conn, msg, fact, fact_index, batch_id, ext_id, now
                            )
                            facts_created += result["created"]
                            facts_superseded += result["superseded"]
                            evidence_added += result["evidence_added"]
                        conn.execute(
                            "INSERT INTO memory_processed_messages"
                            "(extractor, session_id, server_id, content_hash, batch_id, processed_at) "
                            "VALUES(?,?,?,?,?,?)",
                            (
                                ext_id,
                                msg["session_id"],
                                msg["server_id"],
                                msg["content_hash"],
                                batch_id,
                                now,
                            ),
                        )
                        current = watermarks_by_session.get(msg["session_id"])
                        if current is None or (
                            msg["create_time"],
                            msg["server_id_int"],
                        ) > (current[0], int(current[1] or 0)):
                            watermarks_by_session[msg["session_id"]] = (
                                msg["create_time"],
                                msg["server_id"],
                                now,
                            )
                        if (
                            msg["create_time"],
                            msg["server_id_int"],
                        ) > (watermark_ts, int(watermark_sid or 0)):
                            watermark_ts = msg["create_time"]
                            watermark_sid = msg["server_id"]
                    completed_at = int(time.time())
                    for session_id, (wm_ts, wm_sid, wm_at) in watermarks_by_session.items():
                        previous = conn.execute(
                            "SELECT last_create_time, last_server_id FROM memory_watermarks "
                            "WHERE extractor=? AND session_id=?",
                            (ext_id, session_id),
                        ).fetchone()
                        if previous is not None:
                            prev_pair = (
                                int(previous["last_create_time"]),
                                int(str(previous["last_server_id"] or "0") or "0"),
                            )
                            if prev_pair >= (wm_ts, int(wm_sid or "0")):
                                continue
                        conn.execute(
                            "INSERT INTO memory_watermarks"
                            "(extractor, session_id, last_create_time, last_server_id, updated_at) "
                            "VALUES(?,?,?,?,?) "
                            "ON CONFLICT(extractor, session_id) DO UPDATE SET "
                            "last_create_time=excluded.last_create_time, "
                            "last_server_id=excluded.last_server_id, "
                            "updated_at=excluded.updated_at",
                            (ext_id, session_id, wm_ts, wm_sid, wm_at),
                        )
                    metadata = {"batch_key": batch_key} if batch_key else {}
                    conn.execute(
                        "INSERT INTO memory_batches"
                        "(id, extractor, started_at, completed_at, received, processed, "
                        "skipped_existing, skipped_invalid, extractor_errors, facts_created, "
                        "facts_superseded, facts_rejected, evidence_added, watermark_ts, "
                        "watermark_server_id, metadata_json) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            batch_id,
                            ext_id,
                            started_at,
                            completed_at,
                            received,
                            processed,
                            skipped_existing,
                            skipped_invalid,
                            extractor_errors,
                            facts_created,
                            facts_superseded,
                            facts_rejected,
                            evidence_added,
                            watermark_ts,
                            watermark_sid,
                            _json_dumps(metadata),
                        ),
                    )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
        return {
            "schema": "wechat.memory.ingest.v1",
            "batch_id": batch_id,
            "extractor": ext_id,
            "received": received,
            "processed": processed,
            "skipped_existing": skipped_existing,
            "skipped_invalid": skipped_invalid,
            "extractor_errors": extractor_errors,
            "facts_created": facts_created,
            "facts_superseded": facts_superseded,
            "facts_rejected": facts_rejected,
            "evidence_added": evidence_added,
            "watermark": {"last_create_time": watermark_ts, "last_server_id": watermark_sid},
        }

    def _ensure_node(
        self,
        conn: sqlite3.Connection,
        kind: str,
        name: str,
        canonical_key: str,
        attributes: Mapping[str, Any],
        now: int,
    ) -> str:
        existing = conn.execute(
            "SELECT id FROM graph_nodes WHERE kind=? AND canonical_key=?",
            (kind, canonical_key),
        ).fetchone()
        if existing is not None:
            return str(existing["id"])
        node_id = _node_id(kind, canonical_key)
        conn.execute(
            "INSERT OR IGNORE INTO graph_nodes"
            "(id, kind, name, canonical_key, attributes_json, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (node_id, kind, name, canonical_key, _json_dumps(attributes), now, now),
        )
        return node_id

    def _insert_evidence(
        self, conn: sqlite3.Connection, edge_id: str, msg: Mapping[str, Any]
    ) -> bool:
        evidence_id = _hash_id(
            "ev",
            edge_id,
            msg["session_id"],
            msg["server_id"],
            msg["local_id"],
            msg["content_hash"],
        )
        cursor = conn.execute(
            "INSERT OR IGNORE INTO graph_evidence"
            "(id, edge_id, session_id, server_id, local_id, sender_wxid, sender, "
            "create_time, snippet, content_hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                evidence_id,
                edge_id,
                msg["session_id"],
                msg["server_id"],
                msg["local_id"],
                msg["sender_wxid"],
                msg["sender"],
                msg["create_time"],
                _trim(msg["content"]),
                msg["content_hash"],
            ),
        )
        return bool(cursor.rowcount)

    def _find_supersede_target(
        self,
        conn: sqlite3.Connection,
        actor_id: str,
        msg: Mapping[str, Any],
        fact: FactCandidate,
    ) -> Optional[sqlite3.Row]:
        placeholders = ",".join("?" for _ in FACT_RELATIONS)
        rows = conn.execute(
            f"SELECT * FROM graph_edges WHERE src_id=? AND valid_to IS NULL "
            f"AND superseded_by IS NULL AND relation IN ({placeholders}) "
            f"ORDER BY valid_from DESC, recorded_at DESC, id DESC",
            (actor_id, *sorted(FACT_RELATIONS)),
        ).fetchall()
        if not rows:
            return None
        if fact.old_value is not None:
            field = fact.correction_field
            for row in rows:
                attributes = _load_json_object(row["attributes_json"])
                if field and field in attributes:
                    if _values_equal(attributes.get(field), fact.old_value):
                        return row
                elif any(_values_equal(value, fact.old_value) for value in attributes.values()):
                    return row
            return None
        relation = RELATION_BY_KIND.get(fact.kind)
        candidates = [row for row in rows if not relation or row["relation"] == relation]
        if not candidates:
            return None
        same_session = []
        for row in candidates:
            hit = conn.execute(
                "SELECT 1 FROM graph_evidence WHERE edge_id=? AND session_id=? LIMIT 1",
                (row["id"], msg["session_id"]),
            ).fetchone()
            if hit is not None:
                same_session.append(row)
        return (same_session or candidates)[0]

    def _topic_rows_for_fact_node(
        self, conn: sqlite3.Connection, fact_node_id: str
    ) -> List[Tuple[str, str, str, sqlite3.Row]]:
        rows = conn.execute(
            "SELECT e.*, n.kind AS topic_kind, n.name AS topic_name "
            "FROM graph_edges e JOIN graph_nodes n ON n.id=e.dst_id "
            "WHERE e.src_id=? AND e.relation='about' ORDER BY e.id",
            (fact_node_id,),
        ).fetchall()
        return [
            (str(row["dst_id"]), str(row["topic_kind"]), str(row["topic_name"]), row)
            for row in rows
        ]

    def _apply_fact(
        self,
        conn: sqlite3.Connection,
        msg: Mapping[str, Any],
        fact: FactCandidate,
        fact_index: int,
        batch_id: str,
        ext_id: str,
        now: int,
    ) -> Dict[str, int]:
        actor_key = msg["sender_wxid"] or msg["sender"] or msg["session_id"]
        actor_id = self._ensure_node(
            conn,
            "person",
            msg["sender"] or actor_key,
            f"person:{actor_key.casefold()}",
            {},
            now,
        )
        if fact.correction:
            target = self._find_supersede_target(conn, actor_id, msg, fact)
            if target is not None:
                old_attributes = _load_json_object(target["attributes_json"])
                merged = dict(old_attributes)
                if fact.attributes:
                    merged.update(fact.attributes)
                elif fact.correction_field and fact.new_value is not None:
                    merged[fact.correction_field] = fact.new_value
                inherited = self._topic_rows_for_fact_node(conn, str(target["dst_id"]))
                return self._create_fact(
                    conn,
                    msg,
                    fact,
                    fact_index,
                    batch_id,
                    ext_id,
                    now,
                    actor_id=actor_id,
                    supersede_row=target,
                    attributes_override=merged,
                    inherited_topics=inherited,
                )
        return self._create_fact(
            conn,
            msg,
            fact,
            fact_index,
            batch_id,
            ext_id,
            now,
            actor_id=actor_id,
        )

    def _default_subject_key(
        self,
        kind: str,
        actor_key: str,
        session_id: str,
        topics: List[Tuple[str, str]],
    ) -> str:
        if topics:
            topic_kind, topic_name = topics[0]
            return f"{kind}:{actor_key.casefold()}:{topic_kind}:{topic_name.casefold()}"
        return f"{kind}:{actor_key.casefold()}:session:{session_id.casefold()}"

    def _create_fact(
        self,
        conn: sqlite3.Connection,
        msg: Mapping[str, Any],
        fact: FactCandidate,
        fact_index: int,
        batch_id: str,
        ext_id: str,
        now: int,
        *,
        actor_id: str,
        supersede_row: Optional[sqlite3.Row] = None,
        attributes_override: Optional[Mapping[str, Any]] = None,
        inherited_topics: Optional[List[Tuple[str, str, str, sqlite3.Row]]] = None,
    ) -> Dict[str, int]:
        kind = (
            kind_for_relation(str(supersede_row["relation"])) if supersede_row is not None else ""
        ) or fact.kind
        if supersede_row is not None:
            relation = str(supersede_row["relation"])
        else:
            relation = fact.relation or RELATION_BY_KIND.get(kind, "made_decision")
        if attributes_override is not None:
            attributes = _normalize_attributes(attributes_override)
        else:
            attributes = _normalize_attributes(fact.attributes)
            if not attributes and fact.correction_field and fact.new_value is not None:
                attributes[fact.correction_field] = fact.new_value
        summary = _trim(
            fact.summary
            or (str(supersede_row["summary"]) if supersede_row is not None else "")
            or kind
        )
        actor_key = msg["sender_wxid"] or msg["sender"] or msg["session_id"]
        subject_key = ""
        if supersede_row is not None and supersede_row["subject_key"]:
            subject_key = str(supersede_row["subject_key"])
        if not subject_key:
            subject_key = self._default_subject_key(kind, actor_key, msg["session_id"], fact.topics)
        edge_id = _hash_id(
            "e",
            ext_id,
            msg["session_id"],
            msg["server_id"],
            str(fact_index),
            "sup" if supersede_row is not None else "new",
            kind,
            relation,
            subject_key,
            summary,
            _json_dumps(attributes),
            str(supersede_row["id"]) if supersede_row is not None else "",
        )
        existing_edge = conn.execute(
            "SELECT 1 FROM graph_edges WHERE id=?", (edge_id,)
        ).fetchone()
        if existing_edge is not None:
            return {"created": 0, "superseded": 0, "evidence_added": 0}
        timestamp = int(msg["create_time"])
        fact_node_id = self._ensure_node(
            conn,
            kind,
            summary,
            f"fact:{edge_id}",
            attributes,
            now,
        )
        conn.execute(
            "INSERT INTO graph_edges"
            "(id, src_id, relation, dst_id, subject_key, summary, attributes_json, confidence, "
            "valid_from, valid_to, superseded_by, recorded_at, batch_id, extractor) "
            "VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?)",
            (
                edge_id,
                actor_id,
                relation,
                fact_node_id,
                subject_key,
                summary,
                _json_dumps(attributes),
                float(fact.confidence),
                timestamp,
                now,
                batch_id,
                ext_id,
            ),
        )
        evidence_added = 1 if self._insert_evidence(conn, edge_id, msg) else 0
        superseded = 0
        if supersede_row is not None:
            old_valid_from = int(supersede_row["valid_from"])
            cursor = conn.execute(
                "UPDATE graph_edges SET valid_to=?, superseded_by=? "
                "WHERE id=? AND valid_to IS NULL",
                (max(timestamp, old_valid_from), edge_id, supersede_row["id"]),
            )
            superseded = 1 if cursor.rowcount else 0
        topic_entries: List[Tuple[str, str, str, Optional[sqlite3.Row]]] = []
        seen_topic_nodes: set[str] = set()
        if inherited_topics:
            for node_id, topic_kind, topic_name, old_about in inherited_topics:
                if node_id in seen_topic_nodes:
                    continue
                seen_topic_nodes.add(node_id)
                topic_entries.append((node_id, topic_kind, topic_name, old_about))
        for topic_kind, topic_name in fact.topics:
            tk = topic_kind if topic_kind in TOPIC_KINDS else "project"
            canonical = f"{tk}:{topic_name.casefold()}"
            node_id = _node_id(tk, canonical)
            if node_id in seen_topic_nodes:
                continue
            seen_topic_nodes.add(node_id)
            topic_entries.append((node_id, tk, topic_name, None))
        for node_id, topic_kind, topic_name, old_about in topic_entries:
            self._ensure_node(
                conn,
                topic_kind,
                topic_name,
                f"{topic_kind}:{topic_name.casefold()}",
                {},
                now,
            )
            about_edge_id = _hash_id("e", edge_id, "about", node_id)
            if conn.execute(
                "SELECT 1 FROM graph_edges WHERE id=?", (about_edge_id,)
            ).fetchone() is None:
                conn.execute(
                    "INSERT INTO graph_edges"
                    "(id, src_id, relation, dst_id, subject_key, summary, attributes_json, "
                    "confidence, valid_from, valid_to, superseded_by, recorded_at, batch_id, "
                    "extractor) VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?)",
                    (
                        about_edge_id,
                        fact_node_id,
                        "about",
                        node_id,
                        subject_key,
                        topic_name,
                        "{}",
                        float(fact.confidence),
                        timestamp,
                        now,
                        batch_id,
                        ext_id,
                    ),
                )
                if self._insert_evidence(conn, about_edge_id, msg):
                    evidence_added += 1
            if old_about is not None:
                old_from = int(old_about["valid_from"])
                conn.execute(
                    "UPDATE graph_edges SET valid_to=?, superseded_by=? "
                    "WHERE id=? AND valid_to IS NULL",
                    (max(timestamp, old_from), about_edge_id, old_about["id"]),
                )
        return {"created": 1, "superseded": superseded, "evidence_added": evidence_added}

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def _evidence_visible(
        self,
        row: sqlite3.Row,
        policy: Optional[PrivacyPolicy],
        meta: Any,
    ) -> bool:
        if policy is None or policy.is_empty:
            return True
        meta_map = meta if meta is not None else {}
        session_id = str(row["session_id"] or "")
        if session_id and is_session_excluded(policy, session_id, meta_map):
            return False
        sender_wxid = str(row["sender_wxid"] or "")
        sender = str(row["sender"] or "")
        if sender_wxid:
            if is_session_excluded(
                policy, sender_wxid, meta_map, extra_display=sender, is_group=False
            ):
                return False
        elif sender and is_target_excluded(policy, sender, meta_map, is_group=False):
            return False
        return True

    @staticmethod
    def _evidence_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "session_id": str(row["session_id"]),
            "server_id": str(row["server_id"]),
            "local_id": str(row["local_id"]),
            "sender_wxid": str(row["sender_wxid"]),
            "sender": str(row["sender"]),
            "create_time": int(row["create_time"] or 0),
            "snippet": str(row["snippet"] or ""),
        }

    def _edge_to_fact(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        policy: Optional[PrivacyPolicy],
        meta: Any,
    ) -> Optional[Dict[str, Any]]:
        dst = conn.execute(
            "SELECT * FROM graph_nodes WHERE id=?", (row["dst_id"],)
        ).fetchone()
        src = conn.execute(
            "SELECT * FROM graph_nodes WHERE id=?", (row["src_id"],)
        ).fetchone()
        if dst is None or src is None:
            return None
        evidence_rows = conn.execute(
            "SELECT * FROM graph_evidence WHERE edge_id=? "
            "ORDER BY create_time ASC, CAST(server_id AS INTEGER) ASC, id ASC",
            (row["id"],),
        ).fetchall()
        if not evidence_rows:
            return None
        visible_evidence = [
            self._evidence_dict(ev)
            for ev in evidence_rows
            if self._evidence_visible(ev, policy, meta)
        ]
        if not visible_evidence:
            return None
        topic_rows = conn.execute(
            "SELECT e.id AS edge_id, e.valid_from, e.valid_to, n.id AS node_id, n.kind, n.name "
            "FROM graph_edges e JOIN graph_nodes n ON n.id=e.dst_id "
            "WHERE e.src_id=? AND e.relation='about' ORDER BY n.kind, n.name, e.id",
            (row["dst_id"],),
        ).fetchall()
        topics = [
            {
                "id": str(t["node_id"]),
                "kind": str(t["kind"]),
                "name": str(t["name"]),
                "edge_id": str(t["edge_id"]),
                "valid_from": int(t["valid_from"]),
                "valid_to": int(t["valid_to"]) if t["valid_to"] is not None else None,
            }
            for t in topic_rows
        ]
        previous = conn.execute(
            "SELECT id FROM graph_edges WHERE superseded_by=? "
            "ORDER BY valid_from DESC, id DESC LIMIT 1",
            (row["id"],),
        ).fetchone()
        valid_to = int(row["valid_to"]) if row["valid_to"] is not None else None
        superseded_by = str(row["superseded_by"]) if row["superseded_by"] else None
        return {
            "edge_id": str(row["id"]),
            "subject_key": str(row["subject_key"] or ""),
            "kind": str(dst["kind"] if dst["kind"] in FACT_KINDS else kind_for_relation(row["relation"])),
            "relation": str(row["relation"]),
            "summary": str(row["summary"] or ""),
            "attributes": _load_json_object(row["attributes_json"]),
            "valid_from": int(row["valid_from"]),
            "valid_to": valid_to,
            "superseded_by": superseded_by,
            "supersedes": str(previous["id"]) if previous is not None else None,
            "current": valid_to is None and superseded_by is None,
            "recorded_at": int(row["recorded_at"]),
            "confidence": float(row["confidence"] or 0.0),
            "actor": {
                "id": str(src["id"]),
                "kind": str(src["kind"]),
                "name": str(src["name"]),
                "key": str(src["canonical_key"]),
            },
            "topics": topics,
            "evidence": visible_evidence,
        }

    @staticmethod
    def _matches_contact(fact: Mapping[str, Any], token: str) -> bool:
        needle = token.strip().casefold()
        if not needle:
            return True
        actor = fact.get("actor") if isinstance(fact.get("actor"), Mapping) else {}
        values = [actor.get("name"), actor.get("key"), actor.get("id")]
        for ev in fact.get("evidence") or []:
            values.extend(
                [ev.get("session_id"), ev.get("sender_wxid"), ev.get("sender"), ev.get("server_id")]
            )
        return any(needle in str(value).casefold() for value in values if value)

    @staticmethod
    def _matches_topic(fact: Mapping[str, Any], token: str) -> bool:
        needle = token.strip().casefold()
        if not needle:
            return True
        values = [fact.get("summary"), fact.get("subject_key")]
        for topic in fact.get("topics") or []:
            values.extend([topic.get("name"), topic.get("kind"), topic.get("id")])
        for value in (fact.get("attributes") or {}).values():
            values.append(value if isinstance(value, str) else _json_dumps(value))
        return any(needle in str(value).casefold() for value in values if value)

    def _fetch_edges(
        self,
        conn: sqlite3.Connection,
        *,
        kind: Optional[str],
        at: Optional[int],
        active_only: bool,
        subject_key: Optional[str],
    ) -> List[sqlite3.Row]:
        clauses = [f"relation IN ({','.join('?' for _ in FACT_RELATIONS)})"]
        params: List[Any] = list(sorted(FACT_RELATIONS))
        if kind:
            resolved = kind.strip().lower()
            relation = RELATION_BY_KIND.get(resolved) or (
                resolved if resolved in FACT_RELATIONS else ""
            )
            if not relation:
                return []
            clauses.append("relation = ?")
            params.append(relation)
        if subject_key:
            clauses.append("subject_key = ?")
            params.append(subject_key)
        if active_only:
            clauses.append("valid_to IS NULL AND superseded_by IS NULL")
        elif at is not None:
            clauses.append("valid_from <= ? AND (valid_to IS NULL OR valid_to > ?)")
            params.extend([int(at), int(at)])
        order = "valid_from DESC, recorded_at DESC, id DESC" if active_only else "valid_from ASC, recorded_at ASC, id ASC"
        rows = conn.execute(
            f"SELECT * FROM graph_edges WHERE {' AND '.join(clauses)} ORDER BY {order}",
            params,
        ).fetchall()
        return list(rows)

    def query_facts(
        self,
        *,
        contact: Optional[str] = None,
        topic: Optional[str] = None,
        kind: Optional[str] = None,
        at: Optional[int] = None,
        policy: Optional[PrivacyPolicy] = None,
        meta: Any = None,
    ) -> List[Dict[str, Any]]:
        """Return currently valid facts, or facts valid at timestamp ``at``."""
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = self._fetch_edges(
                conn,
                kind=kind,
                at=at,
                active_only=at is None,
                subject_key=None,
            )
            out: List[Dict[str, Any]] = []
            for row in rows:
                fact = self._edge_to_fact(conn, row, policy=policy, meta=meta)
                if fact is None:
                    continue
                if contact and not self._matches_contact(fact, contact):
                    continue
                if topic and not self._matches_topic(fact, topic):
                    continue
                out.append(fact)
            return out

    def history(
        self,
        *,
        contact: Optional[str] = None,
        topic: Optional[str] = None,
        kind: Optional[str] = None,
        subject_key: Optional[str] = None,
        policy: Optional[PrivacyPolicy] = None,
        meta: Any = None,
    ) -> List[Dict[str, Any]]:
        """Return all fact versions in chronological order, including superseded ones."""
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = self._fetch_edges(
                conn,
                kind=kind,
                at=None,
                active_only=False,
                subject_key=subject_key,
            )
            out: List[Dict[str, Any]] = []
            for row in rows:
                fact = self._edge_to_fact(conn, row, policy=policy, meta=meta)
                if fact is None:
                    continue
                if contact and not self._matches_contact(fact, contact):
                    continue
                if topic and not self._matches_topic(fact, topic):
                    continue
                out.append(fact)
            return out

    @staticmethod
    def _search_haystack(fact: Mapping[str, Any]) -> str:
        parts: List[str] = [
            fact.get("summary") or "",
            fact.get("kind") or "",
            fact.get("relation") or "",
            fact.get("subject_key") or "",
        ]
        actor = fact.get("actor") if isinstance(fact.get("actor"), Mapping) else {}
        parts.extend([actor.get("name") or "", actor.get("key") or ""])
        for topic in fact.get("topics") or []:
            parts.extend([topic.get("name") or "", topic.get("kind") or ""])
        for value in (fact.get("attributes") or {}).values():
            parts.append(value if isinstance(value, str) else _json_dumps(value))
        for ev in fact.get("evidence") or []:
            parts.extend(
                [
                    ev.get("snippet") or "",
                    ev.get("sender") or "",
                    ev.get("session_id") or "",
                    ev.get("server_id") or "",
                ]
            )
        return "\n".join(str(part) for part in parts).casefold()

    def search(
        self,
        query: str,
        *,
        contact: Optional[str] = None,
        topic: Optional[str] = None,
        kind: Optional[str] = None,
        at: Optional[int] = None,
        include_history: bool = False,
        policy: Optional[PrivacyPolicy] = None,
        meta: Any = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Simple cross-contact/topic substring search over visible graph facts."""
        needle = (query or "").strip().casefold()
        if not needle:
            return []
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = self._fetch_edges(
                conn,
                kind=kind,
                at=None if include_history else at,
                active_only=not include_history and at is None,
                subject_key=None,
            )
            scored: List[Tuple[int, int, str, Dict[str, Any]]] = []
            for row in rows:
                fact = self._edge_to_fact(conn, row, policy=policy, meta=meta)
                if fact is None:
                    continue
                if contact and not self._matches_contact(fact, contact):
                    continue
                if topic and not self._matches_topic(fact, topic):
                    continue
                haystack = self._search_haystack(fact)
                count = haystack.count(needle)
                if count == 0:
                    continue
                scored.append(
                    (-count, -int(fact["valid_from"]), str(fact["edge_id"]), fact)
                )
            scored.sort(key=lambda item: (item[0], item[1], item[2]))
            try:
                cap = max(1, int(limit))
            except (TypeError, ValueError):
                cap = 50
            return [item[3] for item in scored[:cap]]

    def evidence(
        self,
        edge_id: str,
        *,
        policy: Optional[PrivacyPolicy] = None,
        meta: Any = None,
    ) -> List[Dict[str, Any]]:
        """Return policy-visible evidence rows for one edge."""
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM graph_evidence WHERE edge_id=? "
                "ORDER BY create_time ASC, CAST(server_id AS INTEGER) ASC, id ASC",
                (str(edge_id),),
            ).fetchall()
            return [
                self._evidence_dict(row)
                for row in rows
                if self._evidence_visible(row, policy, meta)
            ]

    def watermarks(self, *, extractor: Optional[FactExtractor] = None) -> List[Dict[str, Any]]:
        ext = extractor or self.extractor
        ext_id = f"{getattr(ext, 'name', 'unknown')}@{getattr(ext, 'version', '0')}"
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM memory_watermarks WHERE extractor=? ORDER BY session_id",
                (ext_id,),
            ).fetchall()
            return [
                {
                    "extractor": str(row["extractor"]),
                    "session_id": str(row["session_id"]),
                    "last_create_time": int(row["last_create_time"] or 0),
                    "last_server_id": str(row["last_server_id"] or ""),
                    "updated_at": int(row["updated_at"] or 0),
                }
                for row in rows
            ]

    def stats(self) -> Dict[str, Any]:
        with self._lock, contextlib.closing(self._connect()) as conn:
            nodes_by_kind: Dict[str, int] = {}
            for row in conn.execute(
                "SELECT kind, COUNT(*) AS count FROM graph_nodes GROUP BY kind ORDER BY kind"
            ).fetchall():
                nodes_by_kind[str(row["kind"])] = int(row["count"])
            edges_total = int(
                conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
            )
            edges_active = int(
                conn.execute(
                    "SELECT COUNT(*) FROM graph_edges WHERE valid_to IS NULL "
                    "AND superseded_by IS NULL AND relation IN (?,?,?)",
                    tuple(sorted(FACT_RELATIONS)),
                ).fetchone()[0]
            )
            edges_superseded = int(
                conn.execute(
                    "SELECT COUNT(*) FROM graph_edges WHERE superseded_by IS NOT NULL"
                ).fetchone()[0]
            )
            evidence_total = int(
                conn.execute("SELECT COUNT(*) FROM graph_evidence").fetchone()[0]
            )
            batches = int(
                conn.execute("SELECT COUNT(*) FROM memory_batches").fetchone()[0]
            )
            processed_messages = int(
                conn.execute("SELECT COUNT(*) FROM memory_processed_messages").fetchone()[0]
            )
            return {
                "schema": "wechat.memory.stats.v1",
                "nodes": sum(nodes_by_kind.values()),
                "nodes_by_kind": nodes_by_kind,
                "edges_total": edges_total,
                "edges_active": edges_active,
                "edges_superseded": edges_superseded,
                "evidence": evidence_total,
                "batches": batches,
                "processed_messages": processed_messages,
            }

    def batches(self) -> List[Dict[str, Any]]:
        with self._lock, contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM memory_batches ORDER BY started_at ASC, rowid ASC"
            ).fetchall()
            return [
                {
                    "id": str(row["id"]),
                    "extractor": str(row["extractor"]),
                    "started_at": int(row["started_at"]),
                    "completed_at": int(row["completed_at"]),
                    "received": int(row["received"]),
                    "processed": int(row["processed"]),
                    "skipped_existing": int(row["skipped_existing"]),
                    "skipped_invalid": int(row["skipped_invalid"]),
                    "extractor_errors": int(row["extractor_errors"]),
                    "facts_created": int(row["facts_created"]),
                    "facts_superseded": int(row["facts_superseded"]),
                    "facts_rejected": int(row["facts_rejected"]),
                    "evidence_added": int(row["evidence_added"]),
                    "watermark_ts": int(row["watermark_ts"]),
                    "watermark_server_id": str(row["watermark_server_id"]),
                }
                for row in rows
            ]
