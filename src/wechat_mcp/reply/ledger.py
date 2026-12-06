# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Durable, idempotent outbound ledger for replies awaiting delivery."""
from __future__ import annotations

import contextlib
import json
import logging
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from wechat_mcp.private_files import prepare_private_database
from wechat_mcp.reply.models import DeliveryState, OutboundRequest

logger = logging.getLogger("wechat_mcp.reply.ledger")

_DELIVERABLE = (DeliveryState.PENDING.value, DeliveryState.UNWIRED.value)


class OutboundLedger:
    """SQLite-backed outbound queue keyed by an idempotency key.

    States: pending -> sent | unwired | failed. ``unwired`` means the reply was
    validated and queued but no real transport exists yet; a later ``flush`` with
    a configured transport will deliver it.
    """

    def __init__(self, db_path: Union[str, Path], busy_timeout_ms: int = 5000):
        self.db_path = Path(db_path)
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=self.busy_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _immediate_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    def _init_db(self) -> None:
        prepare_private_database(self.db_path)
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS outbound_ledger (
                    idempotency_key TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    body TEXT NOT NULL,
                    source_msg_id INTEGER,
                    reply_to TEXT,
                    state TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    metadata TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ledger_state ON outbound_ledger(state, created_at);"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queue_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    paused INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute("INSERT OR IGNORE INTO queue_state (id, paused) VALUES (1, 0);")
            conn.commit()

    def enqueue(self, req: OutboundRequest) -> bool:
        """Insert a reply once. Returns True if newly queued, False if already present."""
        now = time.time()
        meta = json.dumps(req.metadata, ensure_ascii=False) if req.metadata else None
        with self._conn() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO outbound_ledger
                    (idempotency_key, target, body, source_msg_id, reply_to,
                     state, attempts, last_error, metadata, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?);
                """,
                (
                    req.idempotency_key,
                    req.target,
                    req.body,
                    req.source_msg_id,
                    req.reply_to,
                    DeliveryState.PENDING.value,
                    meta,
                    now,
                    now,
                ),
            )
            conn.commit()
            return cur.rowcount == 1

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
            ).fetchone()
            return dict(row) if row else None

    def deliverable(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, int(limit))
        with self._conn() as conn:
            cur = conn.execute(
                "SELECT * FROM outbound_ledger WHERE state IN (?, ?) "
                "ORDER BY created_at ASC LIMIT ?;",
                (*_DELIVERABLE, limit),
            )
            return [dict(r) for r in cur.fetchall()]

    def claim_deliverable(
        self, limit: int = 100, lease_seconds: float = 300.0
    ) -> List[Dict[str, Any]]:
        """Atomically claim deliverable rows as ``sending`` so concurrent flushes never double-send."""
        limit = max(1, int(limit))
        now = time.time()
        stale_cutoff = now - max(1.0, float(lease_seconds))
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                paused_row = conn.execute(
                    "SELECT paused FROM queue_state WHERE id = 1;"
                ).fetchone()
                if paused_row and paused_row["paused"]:
                    conn.execute("ROLLBACK;")
                    return []

                rows = conn.execute(
                    "SELECT * FROM outbound_ledger "
                    "WHERE state IN (?, ?) OR (state = ? AND updated_at <= ?) "
                    "ORDER BY created_at ASC LIMIT ?;",
                    (*_DELIVERABLE, DeliveryState.SENDING.value, stale_cutoff, limit),
                ).fetchall()
                if not rows:
                    conn.execute("ROLLBACK;")
                    return []

                keys = [r["idempotency_key"] for r in rows]
                placeholders = ",".join("?" for _ in keys)
                conn.execute(
                    f"UPDATE outbound_ledger SET state = ?, updated_at = ? "
                    f"WHERE idempotency_key IN ({placeholders});",
                    (DeliveryState.SENDING.value, now, *keys),
                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

        claimed: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["state"] = DeliveryState.SENDING.value
            item["updated_at"] = now
            claimed.append(item)
        return claimed

    def claim_for_send(
        self, req: OutboundRequest, lease_seconds: float = 300.0
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Atomically insert or transition one key to ``sending`` for single-shot send."""
        now = time.time()
        meta = json.dumps(req.metadata, ensure_ascii=False) if req.metadata else None
        lease = max(1.0, float(lease_seconds))
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                    (req.idempotency_key,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO outbound_ledger
                            (idempotency_key, target, body, source_msg_id, reply_to,
                             state, attempts, last_error, metadata, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?);
                        """,
                        (
                            req.idempotency_key,
                            req.target,
                            req.body,
                            req.source_msg_id,
                            req.reply_to,
                            DeliveryState.SENDING.value,
                            meta,
                            now,
                            now,
                        ),
                    )
                    created = dict(
                        conn.execute(
                            "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                            (req.idempotency_key,),
                        ).fetchone()
                    )
                    conn.execute("COMMIT;")
                    return "claimed", created

                existing = dict(row)
                if existing["target"] != req.target or existing["body"] != req.body:
                    conn.execute("ROLLBACK;")
                    return "conflict", existing
                if existing["state"] == DeliveryState.SENT.value:
                    conn.execute("ROLLBACK;")
                    return "sent", existing
                if (
                    existing["state"] == DeliveryState.SENDING.value
                    and (now - float(existing.get("updated_at") or 0.0)) < lease
                ):
                    conn.execute("ROLLBACK;")
                    return "in_flight", existing

                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, updated_at = ? WHERE idempotency_key = ?;",
                    (DeliveryState.SENDING.value, now, req.idempotency_key),
                )
                updated = dict(
                    conn.execute(
                        "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                        (req.idempotency_key,),
                    ).fetchone()
                )
                conn.execute("COMMIT;")
                return "claimed", updated
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def _mark(self, key: str, state: str, error: Optional[str]) -> None:
        now = time.time()
        with self._conn() as conn:
            conn.execute(
                "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                "last_error = ?, updated_at = ? WHERE idempotency_key = ?;",
                (state, error, now, key),
            )
            conn.commit()

    def mark_sent(self, key: str) -> None:
        self._mark(key, DeliveryState.SENT.value, None)

    def mark_failed(self, key: str, error: str = "") -> None:
        self._mark(key, DeliveryState.FAILED.value, error)

    def mark_unwired(self, key: str, detail: str = "") -> None:
        self._mark(key, DeliveryState.UNWIRED.value, detail)

    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {
            "pending": 0,
            "sending": 0,
            "unwired": 0,
            "sent": 0,
            "failed": 0,
        }
        with self._conn() as conn:
            for row in conn.execute(
                "SELECT state, COUNT(*) AS n FROM outbound_ledger GROUP BY state;"
            ).fetchall():
                counts[row["state"]] = counts.get(row["state"], 0) + row["n"]
        counts["processed"] = counts["sent"] + counts["failed"]
        return counts

    def set_paused(self, paused: bool) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE queue_state SET paused = ? WHERE id = 1;", (1 if paused else 0,)
            )
            conn.commit()

    def is_paused(self) -> bool:
        with self._conn() as conn:
            row = conn.execute("SELECT paused FROM queue_state WHERE id = 1;").fetchone()
            return bool(row and row["paused"])

    def reconcile(self, key: str, confirm: bool = False) -> Dict[str, Any]:
        rec = self.get(key)
        result: Dict[str, Any] = {
            "idempotency_key": key,
            "record": rec,
            "state_confirmed_from_local_proof": False,
        }
        if rec is None:
            result["status"] = "not_found"
            return result
        result["status"] = rec["state"]
        if confirm and rec["state"] == DeliveryState.SENT.value:
            result["state_confirmed_from_local_proof"] = True
        return result
