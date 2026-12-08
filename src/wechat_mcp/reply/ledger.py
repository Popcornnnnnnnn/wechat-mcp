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
import threading
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

from wechat_mcp.private_files import prepare_private_database
from wechat_mcp.reply.models import DeliveryState, OutboundRequest
from wechat_mcp.send_policy import (
    SendSafetyPolicy,
    is_group_target,
    is_in_quiet_hours,
    is_xml_payload,
    normalize_body_hash,
)

logger = logging.getLogger("wechat_mcp.reply.ledger")

_DELIVERABLE = (DeliveryState.PENDING.value, DeliveryState.UNWIRED.value)
_INIT_LOCK = threading.Lock()


def _local_midnight_ts(
    now_ts: float, local_tm: Optional[time.struct_time] = None
) -> float:
    """Return epoch seconds for local midnight corresponding to ``now_ts``."""
    if local_tm is not None:
        elapsed = (
            local_tm.tm_hour * 3600 + local_tm.tm_min * 60 + local_tm.tm_sec
        )
        return float(now_ts) - float(elapsed)
    tm = time.localtime(now_ts)
    return float(
        time.mktime((tm.tm_year, tm.tm_mon, tm.tm_mday, 0, 0, 0, 0, 0, -1))
    )


def _parse_metadata_dict(raw_meta: Any) -> Dict[str, Any]:
    if isinstance(raw_meta, dict):
        return dict(raw_meta)
    if isinstance(raw_meta, str) and raw_meta.strip():
        try:
            parsed = json.loads(raw_meta)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


def _check_existing_claim(
    existing: Dict[str, Any],
    *,
    target: str,
    body: str,
    is_draft: bool,
    now_ts: float,
    lease: float,
    check_approval: bool = False,
    bypass_approval: bool = False,
) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Validate an existing ledger row before claiming or re-claiming a key."""
    if existing["target"] != target or existing["body"] != body:
        return "conflict", existing
    if existing["state"] == DeliveryState.SENT.value:
        return "sent", existing

    existing_meta = _parse_metadata_dict(existing.get("metadata"))
    mode_mismatch = bool(existing_meta.get("draft_only")) != is_draft

    if existing["state"] == DeliveryState.STAGED.value:
        if "draft_only" in existing_meta:
            return ("staged_conflict", existing) if mode_mismatch else ("staged", existing)
        return ("staged", existing) if is_draft else ("staged_conflict", existing)
    if (
        existing["state"] == DeliveryState.SENDING.value
        and (now_ts - float(existing.get("updated_at") or 0.0)) < lease
    ):
        return ("staged_conflict", existing) if mode_mismatch else ("in_flight", existing)
    if check_approval and existing["state"] == DeliveryState.REJECTED.value:
        return "rejected", existing
    if existing["state"] == DeliveryState.AWAITING_APPROVAL.value:
        if mode_mismatch:
            return "staged_conflict", existing
        if check_approval and existing_meta.get("bridge_approval_required"):
            if bypass_approval:
                return "bridge_approval_required", existing
            existing["deduplicated"] = True
            return "awaiting_approval", existing
        if not bypass_approval:
            existing["deduplicated"] = True
            return "awaiting_approval", existing
    elif mode_mismatch:
        return "staged_conflict", existing
    return None


class OutboundLedger:
    """SQLite-backed outbound queue keyed by an idempotency key.

    States: pending -> sending -> sent | staged | unwired | failed | awaiting_approval | rejected.
    ``unwired`` means the reply was validated and queued but no real transport exists
    yet; a later ``flush`` with a configured transport will deliver it.
    """

    def __init__(self, db_path: Union[str, Path], busy_timeout_ms: int = 5000):
        self.db_path = Path(db_path)
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=self.busy_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    @contextlib.contextmanager
    def _open_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._conn()
        try:
            yield conn
        finally:
            conn.close()

    def _immediate_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table});").fetchall()
        return {str(r["name"]) for r in rows}

    def _init_db(self) -> None:
        with _INIT_LOCK:
            prepare_private_database(self.db_path)
            deadline = time.monotonic() + max(1.0, self.busy_timeout_ms / 1000.0)
            while True:
                try:
                    with contextlib.closing(self._immediate_conn()) as conn:
                        mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                        if not mode_row or str(mode_row[0]).lower() != "wal":
                            conn.execute("PRAGMA journal_mode = WAL;")
                        conn.execute("BEGIN IMMEDIATE;")
                        try:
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
                                    updated_at REAL NOT NULL,
                                    body_hash TEXT,
                                    sent_at REAL
                                );
                                """
                            )
                            ledger_cols = self._table_columns(conn, "outbound_ledger")
                            if "body_hash" not in ledger_cols:
                                conn.execute("ALTER TABLE outbound_ledger ADD COLUMN body_hash TEXT;")
                            if "sent_at" not in ledger_cols:
                                conn.execute("ALTER TABLE outbound_ledger ADD COLUMN sent_at REAL;")

                            conn.execute(
                                "CREATE INDEX IF NOT EXISTS idx_ledger_state ON outbound_ledger(state, created_at);"
                            )
                            conn.execute(
                                "CREATE INDEX IF NOT EXISTS idx_ledger_state_sent ON outbound_ledger(state, sent_at);"
                            )
                            conn.execute(
                                "CREATE INDEX IF NOT EXISTS idx_ledger_target_sent ON outbound_ledger(target, sent_at);"
                            )
                            conn.execute(
                                "CREATE INDEX IF NOT EXISTS idx_ledger_body_sent ON outbound_ledger(body_hash, sent_at);"
                            )

                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS queue_state (
                                    id INTEGER PRIMARY KEY CHECK (id = 1),
                                    paused INTEGER NOT NULL DEFAULT 0,
                                    paused_reason TEXT,
                                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                                    last_failure_at REAL,
                                    last_sent_at REAL
                                );
                                """
                            )
                            qs_cols = self._table_columns(conn, "queue_state")
                            if "paused_reason" not in qs_cols:
                                conn.execute("ALTER TABLE queue_state ADD COLUMN paused_reason TEXT;")
                            if "consecutive_failures" not in qs_cols:
                                conn.execute(
                                    "ALTER TABLE queue_state ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;"
                                )
                            if "last_failure_at" not in qs_cols:
                                conn.execute("ALTER TABLE queue_state ADD COLUMN last_failure_at REAL;")
                            if "last_sent_at" not in qs_cols:
                                conn.execute("ALTER TABLE queue_state ADD COLUMN last_sent_at REAL;")

                            conn.execute("INSERT OR IGNORE INTO queue_state (id, paused) VALUES (1, 0);")
                            conn.execute("COMMIT;")
                        except Exception:
                            try:
                                conn.execute("ROLLBACK;")
                            except sqlite3.Error:
                                pass
                            raise
                    return
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and time.monotonic() < deadline:
                        time.sleep(0.01)
                        continue
                    raise

    def enqueue(self, req: OutboundRequest) -> bool:
        """Insert a reply once. Returns True if newly queued, False if already present."""
        now = time.time()
        meta = json.dumps(req.metadata, ensure_ascii=False) if req.metadata else None
        body_hash = normalize_body_hash(req.body)
        with self._open_conn() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO outbound_ledger
                    (idempotency_key, target, body, source_msg_id, reply_to,
                     state, attempts, last_error, metadata, created_at, updated_at, body_hash)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?);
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
                    body_hash,
                ),
            )
            conn.commit()
            return cur.rowcount == 1

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        with self._open_conn() as conn:
            row = conn.execute(
                "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
            ).fetchone()
            return dict(row) if row else None

    def deliverable(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, int(limit))
        with self._open_conn() as conn:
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
        self,
        req: OutboundRequest,
        lease_seconds: float = 300.0,
        *,
        draft_only: Optional[bool] = None,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Atomically insert or transition one key to ``sending`` for single-shot send."""
        now = time.time()
        req_meta = _parse_metadata_dict(req.metadata)
        is_draft = bool(req_meta.get("draft_only")) if draft_only is None else bool(draft_only)
        req_meta["draft_only"] = is_draft
        meta = json.dumps(req_meta, ensure_ascii=False)
        body_hash = normalize_body_hash(req.body)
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
                             state, attempts, last_error, metadata, created_at, updated_at, body_hash)
                        VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?);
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
                            body_hash,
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
                existing_outcome = _check_existing_claim(
                    existing,
                    target=req.target,
                    body=req.body,
                    is_draft=is_draft,
                    now_ts=now,
                    lease=lease,
                )
                if existing_outcome is not None:
                    conn.execute("ROLLBACK;")
                    return existing_outcome

                existing_meta = _parse_metadata_dict(existing.get("metadata"))
                merged_meta = {**existing_meta, **req_meta}
                meta_json = json.dumps(merged_meta, ensure_ascii=False)
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, body_hash = ?, metadata = ?, updated_at = ? "
                    "WHERE idempotency_key = ?;",
                    (DeliveryState.SENDING.value, body_hash, meta_json, now, req.idempotency_key),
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

    @staticmethod
    def _check_delivery_rate_and_dedupe(
        conn: sqlite3.Connection,
        *,
        target: str,
        body: str,
        body_hash: str,
        policy: SendSafetyPolicy,
        now_ts: float,
        tm: time.struct_time,
        local_tm: Optional[time.struct_time],
        lease: float,
    ) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Evaluate quiet hours, rate limits, quotas, and dedupe for actual outbound sends."""
        if policy.quiet_hours and not (
            policy.quiet_hours_exempt_self and target == "filehelper"
        ):
            if is_in_quiet_hours(policy.quiet_hours, tm):
                return "quiet_hours", {
                    "code": "quiet_hours",
                    "reason": (
                        f"Outbound sending paused during quiet hours ({policy.quiet_hours})"
                    ),
                    "quiet_hours": policy.quiet_hours,
                }

        stale_cutoff = now_ts - lease
        midnight_ts = _local_midnight_ts(now_ts, local_tm)
        active_rows = conn.execute(
            """
            SELECT idempotency_key, target, body, body_hash,
                   COALESCE(sent_at, updated_at, created_at) AS effective_ts
            FROM outbound_ledger
            WHERE state = 'sent'
               OR (state = 'sending' AND updated_at > ?);
            """,
            (stale_cutoff,),
        ).fetchall()

        if policy.min_target_interval_seconds > 0:
            target_times = [
                float(r["effective_ts"])
                for r in active_rows
                if r["target"] == target
            ]
            if target_times:
                elapsed = now_ts - max(target_times)
                if elapsed < policy.min_target_interval_seconds:
                    retry_after = max(0.0, policy.min_target_interval_seconds - elapsed)
                    return "rate_limited", {
                        "code": "min_target_interval",
                        "reason": (
                            f"Target send interval ({policy.min_target_interval_seconds}s) "
                            f"not elapsed for '{target}'"
                        ),
                        "retry_after": round(retry_after, 3),
                        "target": target,
                    }

        if policy.min_global_interval_seconds > 0 and active_rows:
            last_global = max(float(r["effective_ts"]) for r in active_rows)
            elapsed = now_ts - last_global
            if elapsed < policy.min_global_interval_seconds:
                retry_after = max(0.0, policy.min_global_interval_seconds - elapsed)
                return "rate_limited", {
                    "code": "min_global_interval",
                    "reason": (
                        f"Global send interval ({policy.min_global_interval_seconds}s) "
                        "not elapsed"
                    ),
                    "retry_after": round(retry_after, 3),
                }

        if policy.max_per_minute > 0:
            minute_cutoff = now_ts - 60.0
            minute_times = [
                float(r["effective_ts"])
                for r in active_rows
                if float(r["effective_ts"]) > minute_cutoff
            ]
            if len(minute_times) >= policy.max_per_minute:
                retry_after = max(0.0, min(minute_times) + 60.0 - now_ts)
                return "rate_limited", {
                    "code": "max_per_minute",
                    "reason": (
                        f"Per-minute rate limit ({policy.max_per_minute}/min) exceeded"
                    ),
                    "limit": policy.max_per_minute,
                    "used": len(minute_times),
                    "retry_after": round(retry_after, 3),
                }

        if policy.max_per_hour > 0:
            hour_cutoff = now_ts - 3600.0
            hour_times = [
                float(r["effective_ts"])
                for r in active_rows
                if float(r["effective_ts"]) > hour_cutoff
            ]
            if len(hour_times) >= policy.max_per_hour:
                retry_after = max(0.0, min(hour_times) + 3600.0 - now_ts)
                return "quota_exceeded", {
                    "code": "max_per_hour",
                    "reason": (
                        f"Hourly send quota ({policy.max_per_hour}/hr) exceeded"
                    ),
                    "limit": policy.max_per_hour,
                    "used": len(hour_times),
                    "retry_after": round(retry_after, 3),
                }

        if policy.max_per_day > 0:
            day_times = [
                float(r["effective_ts"])
                for r in active_rows
                if float(r["effective_ts"]) >= midnight_ts
            ]
            if len(day_times) >= policy.max_per_day:
                retry_after = max(0.0, midnight_ts + 86400.0 - now_ts)
                return "quota_exceeded", {
                    "code": "max_per_day",
                    "reason": f"Daily send quota ({policy.max_per_day}/day) exceeded",
                    "limit": policy.max_per_day,
                    "used": len(day_times),
                    "retry_after": round(retry_after, 3),
                }

        if policy.dedupe_window_seconds > 0:
            dedupe_cutoff = now_ts - policy.dedupe_window_seconds
            matching_body = [
                r
                for r in active_rows
                if float(r["effective_ts"]) > dedupe_cutoff
                and (r["body_hash"] or normalize_body_hash(r["body"] or "")) == body_hash
            ]
            same_target_hits = [r for r in matching_body if r["target"] == target]
            if same_target_hits:
                oldest = min(float(r["effective_ts"]) for r in same_target_hits)
                retry_after = max(0.0, oldest + policy.dedupe_window_seconds - now_ts)
                return "content_blocked", {
                    "code": "duplicate_body",
                    "reason": (
                        f"Identical message already sent to '{target}' within "
                        f"{policy.dedupe_window_seconds}s dedupe window"
                    ),
                    "target": target,
                    "retry_after": round(retry_after, 3),
                }
            if policy.max_identical_targets_in_window > 0:
                other_targets = {r["target"] for r in matching_body if r["target"] != target}
                if len(other_targets) >= policy.max_identical_targets_in_window:
                    oldest = min(float(r["effective_ts"]) for r in matching_body)
                    retry_after = max(0.0, oldest + policy.dedupe_window_seconds - now_ts)
                    return "content_blocked", {
                        "code": "broadcast_dedupe",
                        "reason": (
                            f"Identical message already sent to {len(other_targets)} "
                            f"other target(s) within {policy.dedupe_window_seconds}s window"
                        ),
                        "distinct_targets": len(other_targets),
                        "retry_after": round(retry_after, 3),
                    }
        return None

    def claim_for_send_guarded(
        self,
        req: OutboundRequest,
        policy: SendSafetyPolicy,
        *,
        now: Optional[float] = None,
        local_tm: Optional[time.struct_time] = None,
        bypass_approval: bool = False,
        lease_seconds: float = 300.0,
        draft_only: Optional[bool] = None,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Atomically evaluate ``SendSafetyPolicy`` and claim ``req`` inside ``BEGIN IMMEDIATE``."""
        target = (req.target or "").strip() if isinstance(req.target, str) else ""
        if not target:
            raise ValueError("target is required")
        if now is not None:
            now_ts = float(now)
        elif local_tm is not None:
            now_ts = float(time.mktime(local_tm))
        else:
            now_ts = time.time()
        tm = local_tm if local_tm is not None else time.localtime(now_ts)
        lease = max(1.0, float(lease_seconds))
        body_hash = normalize_body_hash(req.body)
        req_meta = _parse_metadata_dict(req.metadata)
        is_draft = bool(req_meta.get("draft_only")) if draft_only is None else bool(draft_only)
        req_meta["draft_only"] = is_draft
        meta = json.dumps(req_meta, ensure_ascii=False)

        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                # 1. Existing idempotency record checks
                row = conn.execute(
                    "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                    (req.idempotency_key,),
                ).fetchone()
                existing: Optional[Dict[str, Any]] = dict(row) if row is not None else None
                if existing is not None:
                    existing_outcome = _check_existing_claim(
                        existing,
                        target=target,
                        body=req.body,
                        is_draft=is_draft,
                        now_ts=now_ts,
                        lease=lease,
                        check_approval=True,
                        bypass_approval=bypass_approval,
                    )
                    if existing_outcome is not None:
                        conn.execute("ROLLBACK;")
                        return existing_outcome

                # 2. Check queue_state.paused
                q_row = conn.execute(
                    "SELECT paused, paused_reason, consecutive_failures FROM queue_state WHERE id = 1;"
                ).fetchone()
                if q_row and q_row["paused"]:
                    conn.execute("ROLLBACK;")
                    return "paused", {
                        "reason": q_row["paused_reason"] or "Outbound send queue is paused",
                        "paused_reason": q_row["paused_reason"],
                        "consecutive_failures": int(q_row["consecutive_failures"] or 0),
                    }

                # 3. Check target blocklist and group target restriction
                blocked = set(policy.blocked_targets)
                if target in blocked:
                    conn.execute("ROLLBACK;")
                    return "target_blocked", {
                        "code": "target_blocked",
                        "reason": f"Outbound target '{target}' is in blocked_targets",
                        "target": target,
                    }
                if not policy.allow_groups and is_group_target(target):
                    conn.execute("ROLLBACK;")
                    return "group_disabled", {
                        "code": "group_disabled",
                        "reason": f"Group target '{target}' is disabled when allow_groups=False",
                        "target": target,
                    }

                # 4. Check body content length & XML payloads
                if policy.max_body_length > 0 and len(req.body) > policy.max_body_length:
                    conn.execute("ROLLBACK;")
                    return "content_blocked", {
                        "code": "body_too_long",
                        "reason": (
                            f"Message length {len(req.body)} exceeds "
                            f"max_body_length={policy.max_body_length}"
                        ),
                        "length": len(req.body),
                        "max_body_length": policy.max_body_length,
                    }
                if policy.block_xml_payloads and is_xml_payload(req.body):
                    conn.execute("ROLLBACK;")
                    return "content_blocked", {
                        "code": "xml_blocked",
                        "reason": "XML/appmsg outbound payloads are blocked by policy",
                    }

                # 5. Check approval / allowlist
                effective_allowlist = policy.effective_allowlist()
                existing_meta = (
                    _parse_metadata_dict(existing.get("metadata"))
                    if existing is not None
                    else {}
                )
                existing_was_awaiting = existing is not None and (
                    existing["state"] == DeliveryState.AWAITING_APPROVAL.value
                    or bool(existing_meta.get("approved"))
                )

                def _store_awaiting_approval() -> Tuple[str, Dict[str, Any]]:
                    if existing is None:
                        conn.execute(
                            """
                            INSERT INTO outbound_ledger
                                (idempotency_key, target, body, source_msg_id, reply_to,
                                 state, attempts, last_error, metadata, created_at, updated_at, body_hash)
                            VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?);
                            """,
                            (
                                req.idempotency_key,
                                target,
                                req.body,
                                req.source_msg_id,
                                req.reply_to,
                                DeliveryState.AWAITING_APPROVAL.value,
                                meta,
                                now_ts,
                                now_ts,
                                body_hash,
                            ),
                        )
                    else:
                        merged_await_meta = {**existing_meta, **req_meta}
                        conn.execute(
                            "UPDATE outbound_ledger SET state = ?, body_hash = ?, metadata = ?, updated_at = ? "
                            "WHERE idempotency_key = ?;",
                            (
                                DeliveryState.AWAITING_APPROVAL.value,
                                body_hash,
                                json.dumps(merged_await_meta, ensure_ascii=False),
                                now_ts,
                                req.idempotency_key,
                            ),
                        )
                    stored = dict(
                        conn.execute(
                            "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                            (req.idempotency_key,),
                        ).fetchone()
                    )
                    conn.execute("COMMIT;")
                    stored["deduplicated"] = False
                    return "awaiting_approval", stored

                if (
                    policy.approval_mode == "all"
                    and not is_draft
                    and not bypass_approval
                    and not bool(existing_meta.get("approved"))
                ):
                    return _store_awaiting_approval()

                if target not in effective_allowlist:
                    if (
                        policy.approval_mode == "non_allowlist"
                        and not is_draft
                        and not bypass_approval
                        and not bool(existing_meta.get("approved"))
                    ):
                        return _store_awaiting_approval()
                    approval_override = bypass_approval and (
                        existing_was_awaiting
                        or policy.approval_mode in ("non_allowlist", "all")
                    )
                    if policy.require_allowlist and not approval_override:
                        conn.execute("ROLLBACK;")
                        return "not_allowlisted", {
                            "code": "not_allowlisted",
                            "reason": f"Outbound target '{target}' is not in allowed_targets",
                            "target": target,
                        }

                # 6-7. Quiet hours, rate limits, quotas & dedupe (real sends only)
                if not is_draft:
                    gate = self._check_delivery_rate_and_dedupe(
                        conn,
                        target=target,
                        body=req.body,
                        body_hash=body_hash,
                        policy=policy,
                        now_ts=now_ts,
                        tm=tm,
                        local_tm=local_tm,
                        lease=lease,
                    )
                    if gate is not None:
                        conn.execute("ROLLBACK;")
                        return gate

                # 8. Claim as sending (persist approved=True in metadata if bypassing from approval)
                if existing is None:
                    merged_meta = dict(req_meta)
                    if bypass_approval and policy.approval_mode in ("non_allowlist", "all"):
                        merged_meta["approved"] = True
                        merged_meta["approved_at"] = now_ts
                    meta_json = (
                        json.dumps(merged_meta, ensure_ascii=False)
                        if merged_meta
                        else None
                    )
                    conn.execute(
                        """
                        INSERT INTO outbound_ledger
                            (idempotency_key, target, body, source_msg_id, reply_to,
                             state, attempts, last_error, metadata, created_at, updated_at, body_hash)
                        VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?);
                        """,
                        (
                            req.idempotency_key,
                            target,
                            req.body,
                            req.source_msg_id,
                            req.reply_to,
                            DeliveryState.SENDING.value,
                            meta_json,
                            now_ts,
                            now_ts,
                            body_hash,
                        ),
                    )
                else:
                    merged_meta = {**existing_meta, **req_meta}
                    if bypass_approval and existing_was_awaiting:
                        merged_meta["approved"] = True
                        merged_meta.setdefault("approved_at", now_ts)
                    meta_json = (
                        json.dumps(merged_meta, ensure_ascii=False)
                        if merged_meta
                        else existing.get("metadata")
                    )
                    conn.execute(
                        "UPDATE outbound_ledger SET state = ?, body_hash = ?, metadata = ?, updated_at = ? "
                        "WHERE idempotency_key = ?;",
                        (
                            DeliveryState.SENDING.value,
                            body_hash,
                            meta_json,
                            now_ts,
                            req.idempotency_key,
                        ),
                    )
                claimed = dict(
                    conn.execute(
                        "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;",
                        (req.idempotency_key,),
                    ).fetchone()
                )
                conn.execute("COMMIT;")
                return "claimed", claimed
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def _mark(
        self,
        key: str,
        state: str,
        error: Optional[str],
        *,
        now: Optional[float] = None,
    ) -> None:
        now_ts = float(now if now is not None else time.time())
        with self._open_conn() as conn:
            conn.execute(
                "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                "last_error = ?, updated_at = ? WHERE idempotency_key = ?;",
                (state, error, now_ts, key),
            )
            conn.commit()

    def mark_sent(self, key: str, *, now: Optional[float] = None) -> None:
        now_ts = float(now if now is not None else time.time())
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                    "last_error = NULL, sent_at = ?, updated_at = ? WHERE idempotency_key = ?;",
                    (DeliveryState.SENT.value, now_ts, now_ts, key),
                )
                conn.execute(
                    "UPDATE queue_state SET consecutive_failures = 0, last_sent_at = ? "
                    "WHERE id = 1;",
                    (now_ts,),
                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def mark_staged(
        self,
        key: str,
        *,
        now: Optional[float] = None,
    ) -> None:
        """Record a staged (draft-only) result without burning outbound send quotas."""
        now_ts = float(now if now is not None else time.time())
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                    "last_error = NULL, updated_at = ? WHERE idempotency_key = ?;",
                    (DeliveryState.STAGED.value, now_ts, key),
                )
                conn.execute(
                    "UPDATE queue_state SET consecutive_failures = 0 WHERE id = 1;"
                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def mark_awaiting_approval(
        self,
        key: str,
        detail: Optional[str] = None,
        *,
        metadata_update: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> None:
        """Record an external-approval pause without counting a transport failure."""
        now_ts = float(now if now is not None else time.time())
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if metadata_update:
                    row = conn.execute(
                        "SELECT metadata FROM outbound_ledger WHERE idempotency_key = ?;",
                        (key,),
                    ).fetchone()
                    existing_meta = _parse_metadata_dict(
                        row["metadata"] if row is not None else None
                    )
                    existing_meta.update(metadata_update)
                    meta_json = json.dumps(existing_meta, ensure_ascii=False)
                    conn.execute(
                        "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                        "last_error = ?, metadata = ?, updated_at = ? WHERE idempotency_key = ?;",
                        (DeliveryState.AWAITING_APPROVAL.value, detail, meta_json, now_ts, key),
                    )
                else:
                    conn.execute(
                        "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                        "last_error = ?, updated_at = ? WHERE idempotency_key = ?;",
                        (DeliveryState.AWAITING_APPROVAL.value, detail, now_ts, key),
                    )
                conn.execute(
                    "UPDATE queue_state SET consecutive_failures = 0 WHERE id = 1;"
                )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def mark_failed(
        self,
        key: str,
        error: str = "",
        *,
        circuit_breaker_threshold: int = 0,
        now: Optional[float] = None,
        count_failure: bool = True,
    ) -> None:
        now_ts = float(now if now is not None else time.time())
        threshold = max(0, int(circuit_breaker_threshold))
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                    "last_error = ?, updated_at = ? WHERE idempotency_key = ?;",
                    (DeliveryState.FAILED.value, error, now_ts, key),
                )
                if count_failure:
                    conn.execute(
                        "UPDATE queue_state SET consecutive_failures = consecutive_failures + 1, "
                        "last_failure_at = ? WHERE id = 1;",
                        (now_ts,),
                    )
                    if threshold > 0:
                        q_row = conn.execute(
                            "SELECT consecutive_failures FROM queue_state WHERE id = 1;"
                        ).fetchone()
                        if q_row and int(q_row["consecutive_failures"] or 0) >= threshold:
                            reason = f"circuit_breaker: {(error or '')[:200]}"
                            conn.execute(
                                "UPDATE queue_state SET paused = 1, paused_reason = ? WHERE id = 1;",
                                (reason,),
                            )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def mark_unwired(self, key: str, detail: str = "") -> None:
        self._mark(key, DeliveryState.UNWIRED.value, detail)

    def counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {
            "pending": 0,
            "sending": 0,
            "staged": 0,
            "unwired": 0,
            "sent": 0,
            "failed": 0,
            "awaiting_approval": 0,
            "rejected": 0,
        }
        with self._open_conn() as conn:
            for row in conn.execute(
                "SELECT state, COUNT(*) AS n FROM outbound_ledger GROUP BY state;"
            ).fetchall():
                counts[row["state"]] = counts.get(row["state"], 0) + row["n"]
        counts["processed"] = counts["sent"] + counts["failed"]
        return counts

    def set_paused(self, paused: bool, reason: Optional[str] = None) -> None:
        with self._open_conn() as conn:
            if paused:
                conn.execute(
                    "UPDATE queue_state SET paused = 1, paused_reason = ? WHERE id = 1;",
                    (reason,),
                )
            else:
                conn.execute(
                    "UPDATE queue_state SET paused = 0, paused_reason = NULL, "
                    "consecutive_failures = 0 WHERE id = 1;"
                )
            conn.commit()

    def is_paused(self) -> bool:
        with self._open_conn() as conn:
            row = conn.execute("SELECT paused FROM queue_state WHERE id = 1;").fetchone()
            return bool(row and row["paused"])

    def queue_state(self) -> Dict[str, Any]:
        with self._open_conn() as conn:
            row = conn.execute(
                "SELECT paused, paused_reason, consecutive_failures, last_failure_at, last_sent_at "
                "FROM queue_state WHERE id = 1;"
            ).fetchone()
            if not row:
                return {
                    "paused": False,
                    "paused_reason": None,
                    "consecutive_failures": 0,
                    "last_failure_at": None,
                    "last_sent_at": None,
                }
            return {
                "paused": bool(row["paused"]),
                "paused_reason": row["paused_reason"],
                "consecutive_failures": int(row["consecutive_failures"] or 0),
                "last_failure_at": row["last_failure_at"],
                "last_sent_at": row["last_sent_at"],
            }

    def quota_usage(
        self,
        now: Optional[float] = None,
        local_tm: Optional[time.struct_time] = None,
    ) -> Dict[str, Any]:
        if now is not None:
            now_ts = float(now)
        elif local_tm is not None:
            now_ts = float(time.mktime(local_tm))
        else:
            now_ts = time.time()
        midnight_ts = _local_midnight_ts(now_ts, local_tm)
        stale_cutoff = now_ts - 300.0
        with self._open_conn() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(sent_at, updated_at, created_at) AS effective_ts
                FROM outbound_ledger
                WHERE state = 'sent'
                   OR (state = 'sending' AND updated_at > ?);
                """,
                (stale_cutoff,),
            ).fetchall()
            qs = conn.execute(
                "SELECT last_sent_at FROM queue_state WHERE id = 1;"
            ).fetchone()
        times = [float(r["effective_ts"]) for r in rows]
        minute_count = sum(1 for ts in times if ts > now_ts - 60.0)
        hour_count = sum(1 for ts in times if ts > now_ts - 3600.0)
        day_count = sum(1 for ts in times if ts >= midnight_ts)
        return {
            "minute": minute_count,
            "hour": hour_count,
            "day": day_count,
            "last_sent_at": qs["last_sent_at"] if qs else None,
            "day_start": midnight_ts,
        }

    def list_approvals(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, int(limit))
        with self._open_conn() as conn:
            cur = conn.execute(
                "SELECT * FROM outbound_ledger WHERE state = ? "
                "ORDER BY created_at ASC LIMIT ?;",
                (DeliveryState.AWAITING_APPROVAL.value, limit),
            )
            return [dict(r) for r in cur.fetchall()]

    def approve(self, key: str) -> Dict[str, Any]:
        now_ts = time.time()
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK;")
                    return {
                        "status": "not_found",
                        "idempotency_key": key,
                        "updated": False,
                    }
                existing = dict(row)
                if existing["state"] != DeliveryState.AWAITING_APPROVAL.value:
                    conn.execute("ROLLBACK;")
                    return {
                        "status": existing["state"],
                        "idempotency_key": key,
                        "updated": False,
                        "record": existing,
                    }
                meta = _parse_metadata_dict(existing.get("metadata"))
                if meta.get("bridge_approval_required"):
                    conn.execute("ROLLBACK;")
                    return {
                        "status": "bridge_approval_required",
                        "idempotency_key": key,
                        "updated": False,
                        "record": existing,
                    }
                meta["approved"] = True
                meta["approved_at"] = now_ts
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, metadata = ?, last_error = NULL, updated_at = ? "
                    "WHERE idempotency_key = ?;",
                    (
                        DeliveryState.PENDING.value,
                        json.dumps(meta, ensure_ascii=False),
                        now_ts,
                        key,
                    ),
                )
                updated = dict(
                    conn.execute(
                        "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
                    ).fetchone()
                )
                conn.execute("COMMIT;")
                return {
                    "status": DeliveryState.PENDING.value,
                    "idempotency_key": key,
                    "updated": True,
                    "record": updated,
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    def reject(self, key: str, reason: str = "") -> Dict[str, Any]:
        now_ts = time.time()
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK;")
                    return {
                        "status": "not_found",
                        "idempotency_key": key,
                        "updated": False,
                    }
                existing = dict(row)
                if existing["state"] in (
                    DeliveryState.SENT.value,
                    DeliveryState.SENDING.value,
                ):
                    conn.execute("ROLLBACK;")
                    return {
                        "status": existing["state"],
                        "idempotency_key": key,
                        "updated": False,
                        "record": existing,
                    }
                if existing["state"] == DeliveryState.REJECTED.value:
                    conn.execute("ROLLBACK;")
                    return {
                        "status": DeliveryState.REJECTED.value,
                        "idempotency_key": key,
                        "updated": False,
                        "record": existing,
                    }
                err_msg = (reason or "").strip() or "rejected by operator"
                conn.execute(
                    "UPDATE outbound_ledger SET state = ?, last_error = ?, updated_at = ? "
                    "WHERE idempotency_key = ?;",
                    (DeliveryState.REJECTED.value, err_msg, now_ts, key),
                )
                updated = dict(
                    conn.execute(
                        "SELECT * FROM outbound_ledger WHERE idempotency_key = ?;", (key,)
                    ).fetchone()
                )
                conn.execute("COMMIT;")
                return {
                    "status": DeliveryState.REJECTED.value,
                    "idempotency_key": key,
                    "updated": True,
                    "record": updated,
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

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

    def reconcile_bridge_approval(
        self,
        approval_id: str,
        *,
        delivery_state: str,
        reason: str = "",
    ) -> Dict[str, Any]:
        """Reconcile any awaiting_approval row referencing `bridge_approval_required:<approval_id>`."""
        clean_id = (approval_id or "").strip()
        if not clean_id:
            raise ValueError("approval_id is required")
        valid_states = (
            DeliveryState.SENT.value,
            DeliveryState.STAGED.value,
            DeliveryState.REJECTED.value,
        )
        if delivery_state not in valid_states:
            raise ValueError(
                f"Unsupported delivery_state {delivery_state!r}; expected one of {valid_states}"
            )

        now_ts = time.time()
        marker = f"bridge_approval_required:{clean_id}"
        updated_keys: List[str] = []
        with contextlib.closing(self._immediate_conn()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                rows = conn.execute(
                    "SELECT * FROM outbound_ledger WHERE state = ?;",
                    (DeliveryState.AWAITING_APPROVAL.value,),
                ).fetchall()
                for raw_row in rows:
                    rec = dict(raw_row)
                    meta = _parse_metadata_dict(rec.get("metadata"))
                    last_err = str(rec.get("last_error") or "")
                    if last_err != marker and meta.get("bridge_approval_id") != clean_id:
                        continue
                    meta["bridge_reconciled"] = True
                    meta["bridge_approval_id"] = clean_id
                    meta["bridge_reconciled_at"] = now_ts
                    meta_json = json.dumps(meta, ensure_ascii=False)
                    if delivery_state == DeliveryState.SENT.value:
                        conn.execute(
                            "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                            "last_error = NULL, metadata = ?, sent_at = ?, updated_at = ? "
                            "WHERE idempotency_key = ?;",
                            (
                                DeliveryState.SENT.value,
                                meta_json,
                                now_ts,
                                now_ts,
                                rec["idempotency_key"],
                            ),
                        )
                    elif delivery_state == DeliveryState.STAGED.value:
                        conn.execute(
                            "UPDATE outbound_ledger SET state = ?, attempts = attempts + 1, "
                            "last_error = NULL, metadata = ?, updated_at = ? "
                            "WHERE idempotency_key = ?;",
                            (
                                DeliveryState.STAGED.value,
                                meta_json,
                                now_ts,
                                rec["idempotency_key"],
                            ),
                        )
                    else:
                        err_msg = (reason or "").strip() or "rejected on bridge"
                        conn.execute(
                            "UPDATE outbound_ledger SET state = ?, last_error = ?, metadata = ?, updated_at = ? "
                            "WHERE idempotency_key = ?;",
                            (
                                DeliveryState.REJECTED.value,
                                err_msg,
                                meta_json,
                                now_ts,
                                rec["idempotency_key"],
                            ),
                        )
                    updated_keys.append(str(rec["idempotency_key"]))

                if updated_keys:
                    if delivery_state == DeliveryState.SENT.value:
                        conn.execute(
                            "UPDATE queue_state SET consecutive_failures = 0, last_sent_at = ? "
                            "WHERE id = 1;",
                            (now_ts,),
                        )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

        return {
            "matched_count": len(updated_keys),
            "updated_keys": updated_keys,
            "state": delivery_state,
            "approval_id": clean_id,
        }
