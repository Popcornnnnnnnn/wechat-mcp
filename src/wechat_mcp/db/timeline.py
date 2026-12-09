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

"""Cross-session chronological timeline query engine with privacy filtering and cursor pagination."""
from __future__ import annotations

import base64
import contextlib
import json
import logging
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import unicodedata

from wechat_mcp.db.decompress import decompress_content
from wechat_mcp.db.reader import MSG_TYPE_NAMES, HistoryReader, fmt_time
from wechat_mcp.db.shards import md5_table
from wechat_mcp.privacy import PrivacyPolicy, redact_message

logger = logging.getLogger("wechat_mcp.db.timeline")

_VALID_ORDERS = ("desc", "asc")
_VALID_SESSION_TYPES = ("all", "dm", "group")
_GROUP_SUFFIXES = ("@chatroom", "@im.chatroom")
_MSG_TABLE_NAME_RE = re.compile(r"^Msg_[0-9a-fA-F]{32}$")
_MAX_SESSION_SCAN_BATCHES = 20


def _norm(value: Any) -> str:
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    return " ".join(text.strip().split()).casefold()


def _compute_snapshot_at(shard_paths: Sequence[Path]) -> Optional[int]:
    """Return latest mtime (epoch seconds) across decrypted shard files and WALs, or None."""
    latest: Optional[int] = None
    for shard_path in shard_paths:
        for candidate in (shard_path, Path(str(shard_path) + "-wal")):
            try:
                if candidate.is_file():
                    mtime = int(candidate.stat().st_mtime)
                    if latest is None or mtime > latest:
                        latest = mtime
            except OSError:
                continue
    return latest


def _encode_cursor(
    *,
    ts: int,
    session: str,
    local_id: int,
    shard: str,
    order: str,
) -> str:
    payload = {
        "v": 1,
        "ts": int(ts),
        "session": str(session),
        "local_id": int(local_id),
        "shard": str(shard),
        "order": order,
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(cursor: str, *, expected_order: str) -> Tuple[int, str, int, str]:
    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError("Invalid timeline cursor")
    token = cursor.strip()
    pad = "=" * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(token + pad)
        payload = json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid timeline cursor") from exc

    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise ValueError("Invalid timeline cursor version")
    order = payload.get("order")
    if order not in _VALID_ORDERS or order != expected_order:
        raise ValueError("Timeline cursor order does not match query order")

    ts = payload.get("ts")
    session = payload.get("session")
    local_id = payload.get("local_id")
    shard = payload.get("shard", "")
    if (
        isinstance(ts, bool)
        or not isinstance(ts, int)
        or not isinstance(session, str)
        or not session
        or isinstance(local_id, bool)
        or not isinstance(local_id, int)
        or not isinstance(shard, str)
    ):
        raise ValueError("Invalid timeline cursor payload")
    return ts, session, local_id, shard


def load_contact_tags(contact_db: Optional[Path]) -> Dict[str, List[str]]:
    """Read optional contact tags/labels if contact.db exposes them."""
    if not isinstance(contact_db, Path) or not contact_db.is_file():
        return {}

    tags_by_user: Dict[str, List[str]] = {}
    try:
        with contextlib.closing(
            sqlite3.connect(f"{contact_db.resolve().as_uri()}?mode=ro", uri=True)
        ) as db:
            db.row_factory = sqlite3.Row
            cols = {r[1] for r in db.execute("PRAGMA table_info(contact);").fetchall()}
            if "tags" in cols and "username" in cols:
                for row in db.execute(
                    "SELECT username, tags FROM contact WHERE tags IS NOT NULL AND tags != '';"
                ).fetchall():
                    uname = str(row["username"] or "").strip()
                    raw_tags = str(row["tags"] or "").strip()
                    if uname and raw_tags:
                        tags_by_user[uname] = [
                            t.strip() for t in raw_tags.split(",") if t.strip()
                        ]
    except sqlite3.Error as exc:
        logger.debug("Optional contact tags lookup skipped: %s", exc)
    return tags_by_user


class TimelineReader:
    """Unified cross-session timeline query engine backed by HistoryReader."""

    def __init__(
        self,
        reader: HistoryReader,
        privacy_policy: Optional[PrivacyPolicy] = None,
    ) -> None:
        self.reader = reader
        self.privacy_policy = privacy_policy

    def _load_contact_tags(self) -> Dict[str, List[str]]:
        """Read optional contact tags/labels if contact.db exposes them."""
        contact_db = getattr(self.reader, "contact_db", None)
        return load_contact_tags(contact_db if isinstance(contact_db, Path) else None)

    def _collect_session_metadata(self) -> List[Dict[str, Any]]:
        """Gather unique chat sessions enriched with contact remark/nick/alias/tags."""
        sender = getattr(self.reader, "sender", None)
        if sender is not None and hasattr(sender, "_ensure_loaded"):
            try:
                sender._ensure_loaded()
            except Exception as exc:
                logger.debug("Sender pre-load warning: %s", exc)

        contact_cache: Dict[str, Dict[str, str]] = (
            dict(getattr(sender, "_contact_cache", {}) or {}) if sender is not None else {}
        )
        name2id_cache: Dict[str, Dict[int, str]] = (
            dict(getattr(sender, "_name2id_cache", {}) or {}) if sender is not None else {}
        )
        tags_by_user = self._load_contact_tags()

        # Build reverse md5_table(username) -> username mapping for fallback tables
        reverse_table_map: Dict[str, str] = {}
        for uname in contact_cache:
            if uname:
                reverse_table_map[md5_table(uname)] = uname
        for mapping in name2id_cache.values():
            if isinstance(mapping, dict):
                for uname in mapping.values():
                    if uname and md5_table(uname) not in reverse_table_map:
                        reverse_table_map[md5_table(uname)] = uname

        raw_chats: List[Dict[str, Any]] = []
        offset = 0
        for _ in range(_MAX_SESSION_SCAN_BATCHES):
            batch = self.reader.list_chats(limit=1000, offset=offset)
            if not batch:
                break
            raw_chats.extend(batch)
            if len(batch) < 1000:
                break
            offset += len(batch)

        seen_usernames: set[str] = set()
        sessions: List[Dict[str, Any]] = []

        def _append_session(uname: str, base: Optional[Mapping[str, Any]] = None) -> None:
            if not uname or uname in seen_usernames:
                return
            seen_usernames.add(uname)
            info = contact_cache.get(uname, {})
            base_map = base or {}
            remark = str(base_map.get("remark") or info.get("remark") or "")
            nick_name = str(base_map.get("nick_name") or info.get("nick_name") or "")
            alias = str(base_map.get("alias") or info.get("alias") or "")
            raw_display = str(base_map.get("display_name") or "")
            if raw_display.startswith("Msg_") and not uname.startswith("Msg_"):
                raw_display = ""
            display_name = raw_display or remark or nick_name or alias or uname
            tags = base_map.get("tags") if base_map.get("tags") is not None else tags_by_user.get(uname, [])
            is_group = bool(base_map.get("is_group")) or uname.lower().endswith(_GROUP_SUFFIXES)
            sessions.append(
                {
                    "username": uname,
                    "display_name": display_name,
                    "remark": remark,
                    "nick_name": nick_name,
                    "alias": alias,
                    "tags": tags,
                    "is_group": is_group,
                    "last_timestamp": int(base_map.get("last_timestamp") or 0),
                }
            )

        for chat in raw_chats:
            uname = str(chat.get("username") or "").strip()
            if not uname:
                continue
            if uname.startswith("Msg_") and uname in reverse_table_map:
                uname = reverse_table_map[uname]
            _append_session(uname, chat)

        # Include any Msg_<hash> tables present in shards (attached + overflow) that were absent from session.db
        shards = getattr(self.reader, "shards", None)
        if shards is not None:
            try:
                chat_tables = (
                    shards.list_all_chat_tables()
                    if hasattr(shards, "list_all_chat_tables")
                    else shards.list_chat_tables()
                )
                for tname in chat_tables:
                    resolved = reverse_table_map.get(tname, tname)
                    if resolved not in seen_usernames:
                        _append_session(resolved)
            except Exception as exc:
                logger.debug("Chat table fallback scan note: %s", exc)

        return sessions

    def _matches_sender(
        self,
        sender_wxid: str,
        sender_name: str,
        target_norm: str,
        contact_cache: Mapping[str, Mapping[str, str]],
    ) -> bool:
        if _norm(sender_wxid) == target_norm or _norm(sender_name) == target_norm:
            return True
        info = contact_cache.get(sender_wxid)
        if info:
            for field_name in ("remark", "nick_name", "alias"):
                if _norm(info.get(field_name)) == target_norm:
                    return True
        return False

    def _row_to_message(
        self,
        row: sqlite3.Row,
        *,
        session: str,
        session_display_name: str,
        is_group: bool,
        forced_shard: Optional[str] = None,
    ) -> Dict[str, Any]:
        keys = set(row.keys())
        if forced_shard is not None:
            shard_tag = forced_shard
        else:
            raw_shard = row["_shard"] if ("_shard" in keys and row["_shard"]) else None
            shard_tag = str(raw_shard or "main")
        real_sender = row["real_sender_id"] or 0
        sender_wxid, sender_name = self.reader.sender.resolve(shard_tag, real_sender)

        wc_ct = row["WCDB_CT_message_content"] if "WCDB_CT_message_content" in keys else None
        content = decompress_content(row["message_content"], wc_ct, row["compress_content"])

        raw_type = row["local_type"] or 0
        base_type = raw_type & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else raw_type
        sub_type = (raw_type >> 32) & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else 0
        create_time = int(row["create_time"] or 0)

        return {
            "session": session,
            "session_display_name": session_display_name,
            "is_group": is_group,
            "local_id": int(row["local_id"]),
            "server_id": row["server_id"] or 0,
            "type": base_type,
            "sub_type": sub_type,
            "type_name": MSG_TYPE_NAMES.get(base_type, f"类型{base_type}"),
            "create_time": create_time,
            "ts": create_time,
            "timestamp": create_time,
            "time": fmt_time(create_time),
            "sender": sender_name,
            "sender_wxid": sender_wxid,
            "content": content,
            "status": row["status"],
            "shard": shard_tag,
        }

    def _fetch_session_slice(
        self,
        conn: sqlite3.Connection,
        *,
        tname: str,
        session: str,
        session_display_name: str,
        is_group: bool,
        since: int,
        until: Optional[int],
        order: str,
        cursor_key: Optional[Tuple[int, str, int, str]],
        need_count: int,
        sender_norm: Optional[str],
        contact_cache: Mapping[str, Mapping[str, str]],
        query_norm: Optional[str] = None,
        redact_for_query: bool = False,
        redact_urls: bool = False,
        privacy_policy: Optional[PrivacyPolicy] = None,
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        name_index: Optional[Mapping[str, List[Mapping[str, Any]]]] = None,
        fixed_shard: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Fetch bounded slice of matching rows for one session using 4-part keyset seek."""
        if not _MSG_TABLE_NAME_RE.fullmatch(tname):
            raise ValueError(f"Invalid message table identifier: {tname!r}")

        base_clauses: List[str] = []
        base_params: List[Any] = []
        if since > 0:
            base_clauses.append("create_time >= ?")
            base_params.append(since)
        if until is not None:
            base_clauses.append("create_time <= ?")
            base_params.append(until)

        if cursor_key is not None:
            c_ts, c_sess, c_lid, c_shard = cursor_key
            if order == "desc":
                if session > c_sess:
                    base_clauses.append("create_time < ?")
                    base_params.append(c_ts)
                elif session == c_sess:
                    if c_shard:
                        if fixed_shard is not None:
                            op_id = "<=" if fixed_shard < c_shard else "<"
                            base_clauses.append(
                                f"(create_time < ? OR (create_time = ? AND local_id {op_id} ?))"
                            )
                            base_params.extend([c_ts, c_ts, c_lid])
                        else:
                            base_clauses.append(
                                "(create_time < ? OR (create_time = ? AND local_id < ?) "
                                "OR (create_time = ? AND local_id = ? AND COALESCE(_shard, 'main') < ?))"
                            )
                            base_params.extend([c_ts, c_ts, c_lid, c_ts, c_lid, c_shard])
                    else:
                        base_clauses.append("(create_time < ? OR (create_time = ? AND local_id < ?))")
                        base_params.extend([c_ts, c_ts, c_lid])
                else:
                    base_clauses.append("create_time <= ?")
                    base_params.append(c_ts)
            else:
                if session < c_sess:
                    base_clauses.append("create_time > ?")
                    base_params.append(c_ts)
                elif session == c_sess:
                    if c_shard:
                        if fixed_shard is not None:
                            op_id = ">=" if fixed_shard > c_shard else ">"
                            base_clauses.append(
                                f"(create_time > ? OR (create_time = ? AND local_id {op_id} ?))"
                            )
                            base_params.extend([c_ts, c_ts, c_lid])
                        else:
                            base_clauses.append(
                                "(create_time > ? OR (create_time = ? AND local_id > ?) "
                                "OR (create_time = ? AND local_id = ? AND COALESCE(_shard, 'main') > ?))"
                            )
                            base_params.extend([c_ts, c_ts, c_lid, c_ts, c_lid, c_shard])
                    else:
                        base_clauses.append("(create_time > ? OR (create_time = ? AND local_id > ?))")
                        base_params.extend([c_ts, c_ts, c_lid])
                else:
                    base_clauses.append("create_time >= ?")
                    base_params.append(c_ts)

        dir_sql = "DESC" if order == "desc" else "ASC"
        from_table = f'"{tname}"' if fixed_shard is not None else f'"v_{tname}"'
        if fixed_shard is not None:
            order_sql = f"ORDER BY create_time {dir_sql}, local_id {dir_sql}"
            cols_sql = (
                "local_id, server_id, local_type, sort_seq, real_sender_id, "
                "create_time, status, source, message_content, compress_content, "
                "WCDB_CT_message_content"
            )
            fallback_cols = (
                "local_id, server_id, local_type, sort_seq, real_sender_id, "
                "create_time, status, source, message_content, compress_content"
            )
        else:
            order_sql = (
                f"ORDER BY create_time {dir_sql}, local_id {dir_sql}, COALESCE(_shard, 'main') {dir_sql}"
            )
            cols_sql = (
                "local_id, server_id, local_type, sort_seq, real_sender_id, "
                "create_time, status, source, message_content, compress_content, "
                "WCDB_CT_message_content, _shard"
            )
            fallback_cols = (
                "local_id, server_id, local_type, sort_seq, real_sender_id, "
                "create_time, status, source, message_content, compress_content, _shard"
            )

        def _run_select(where_clauses: List[str], params: List[Any], row_limit: int) -> List[sqlite3.Row]:
            where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
            sql = f"SELECT {cols_sql} FROM {from_table} {where_sql} {order_sql} LIMIT ?;"
            try:
                return conn.execute(sql, (*params, row_limit)).fetchall()
            except sqlite3.OperationalError as exc:
                if "WCDB_CT_message_content" not in str(exc):
                    raise
                fallback_sql = (
                    f"SELECT {fallback_cols} FROM {from_table} {where_sql} {order_sql} LIMIT ?;"
                )
                return conn.execute(fallback_sql, (*params, row_limit)).fetchall()

        if sender_norm is None and query_norm is None and privacy_policy is None:
            rows = _run_select(base_clauses, base_params, need_count)
            msgs = [
                self._row_to_message(
                    r,
                    session=session,
                    session_display_name=session_display_name,
                    is_group=is_group,
                    forced_shard=fixed_shard,
                )
                for r in rows
            ]
            return msgs, False

        # Sender/query-filtered bounded scan inside the session using intra-session keyset batches
        matched: List[Dict[str, Any]] = []
        batch_size = max(need_count * 4, 200)
        max_scan = max(need_count * 50, 5000)
        scanned_rows = 0
        inner_cursor: Optional[Tuple[int, int, str]] = None
        scan_capped = False

        while len(matched) < need_count and scanned_rows < max_scan:
            clauses = list(base_clauses)
            params = list(base_params)
            if inner_cursor is not None:
                i_ts, i_lid, i_shard = inner_cursor
                op = "<" if order == "desc" else ">"
                if fixed_shard is not None:
                    clauses.append(
                        f"(create_time {op} ? OR (create_time = ? AND local_id {op} ?))"
                    )
                    params.extend([i_ts, i_ts, i_lid])
                else:
                    clauses.append(
                        f"(create_time {op} ? OR (create_time = ? AND local_id {op} ?) "
                        f"OR (create_time = ? AND local_id = ? AND COALESCE(_shard, 'main') {op} ?))"
                    )
                    params.extend([i_ts, i_ts, i_lid, i_ts, i_lid, i_shard])

            rows = _run_select(clauses, params, min(batch_size, max_scan - scanned_rows))
            if not rows:
                break

            scanned_rows += len(rows)
            for r in rows:
                msg = self._row_to_message(
                    r,
                    session=session,
                    session_display_name=session_display_name,
                    is_group=is_group,
                    forced_shard=fixed_shard,
                )
                if privacy_policy is not None:
                    filtered_msg = privacy_policy.filter_message(
                        msg,
                        session_meta_map=session_meta_map,
                        _name_index=name_index,
                    )
                    if filtered_msg is None:
                        continue
                    msg = filtered_msg
                if sender_norm is not None and not self._matches_sender(
                    msg["sender_wxid"],
                    msg["sender"],
                    sender_norm,
                    contact_cache,
                ):
                    continue
                if query_norm is not None:
                    haystack = (
                        redact_message(msg, redact_urls=redact_urls)[0].get("content", "")
                        if redact_for_query
                        else msg.get("content", "")
                    )
                    if query_norm not in str(haystack or "").casefold():
                        continue
                matched.append(msg)
                if len(matched) >= need_count:
                    break

            last_row = rows[-1]
            last_shard = (
                fixed_shard
                if fixed_shard is not None
                else str(
                    last_row["_shard"]
                    if ("_shard" in last_row.keys() and last_row["_shard"])
                    else "main"
                )
            )
            inner_cursor = (
                int(last_row["create_time"] or 0),
                int(last_row["local_id"]),
                last_shard,
            )
            if len(rows) < batch_size:
                break

        if len(matched) < need_count and scanned_rows >= max_scan:
            scan_capped = True

        return matched, scan_capped

    def query_timeline(
        self,
        *,
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 100,
        cursor: Optional[str] = None,
        order: str = "desc",
        session_type: str = "all",
        sender_only: Optional[str] = None,
        query: Optional[str] = None,
        redact: bool = False,
        include_hidden: bool = False,
        redact_urls: bool = False,
        session: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query chronological messages across all eligible decrypted chat sessions."""
        norm_order = (order or "desc").strip().lower()
        if norm_order not in _VALID_ORDERS:
            raise ValueError(f"Invalid order {order!r}; expected 'desc' or 'asc'")

        norm_stype = (session_type or "all").strip().lower()
        if norm_stype not in _VALID_SESSION_TYPES:
            raise ValueError(
                f"Invalid session_type {session_type!r}; expected 'all', 'dm', or 'group'"
            )

        clamped_limit = max(1, min(int(limit), 1000))
        since_val = max(0, int(since or 0))
        until_val = int(until) if until is not None else None
        cursor_key = (
            _decode_cursor(cursor, expected_order=norm_order)
            if cursor is not None
            else None
        )
        sender_norm = _norm(sender_only) if (sender_only and str(sender_only).strip()) else None
        query_norm = str(query).strip().casefold() if (query is not None and str(query).strip()) else None

        all_sessions = self._collect_session_metadata()
        session_filter = str(session).strip() if session is not None and str(session).strip() else None
        if session_filter is not None:
            filter_table = (
                session_filter
                if session_filter.startswith("Msg_")
                else md5_table(session_filter)
            )
            all_sessions = [
                s
                for s in all_sessions
                if s["username"] == session_filter
                or (
                    s["username"]
                    and (
                        s["username"]
                        if s["username"].startswith("Msg_")
                        else md5_table(s["username"])
                    )
                    == filter_table
                )
            ]
        typed_sessions = [
            s
            for s in all_sessions
            if (
                norm_stype == "all"
                or (norm_stype == "dm" and not s["is_group"])
                or (norm_stype == "group" and s["is_group"])
            )
        ]

        sessions_excluded = 0
        included_sessions: List[Dict[str, Any]] = []
        for sess in typed_sessions:
            if self.privacy_policy is not None and not include_hidden:
                if self.privacy_policy.is_excluded(
                    sess["username"],
                    display_name=sess["display_name"],
                    remark=sess["remark"],
                    tags=sess["tags"],
                    nick_name=sess["nick_name"],
                    alias=sess["alias"],
                    is_group=sess["is_group"],
                ):
                    sessions_excluded += 1
                    continue
            included_sessions.append(sess)

        sessions_included = len(included_sessions)
        sessions_scanned = 0
        sessions_errored = 0
        sessions_skipped = 0
        shards_queried = 0
        scan_capped = False
        had_error = False
        collected: List[Dict[str, Any]] = []

        shards = getattr(self.reader, "shards", None)
        discovered_shards = shards.discover_shards() if shards is not None else []
        snapshot_at = _compute_snapshot_at(discovered_shards)

        if until_val is not None and since_val > until_val:
            return {
                "messages": [],
                "count": 0,
                "total_sessions_scanned": 0,
                "has_more": False,
                "next_cursor": None,
                "meta": {
                    "freshness": snapshot_at,
                    "snapshot_at": snapshot_at,
                    "excluded_count": sessions_excluded,
                    "shards_queried": 0,
                    "coverage": {
                        "sessions_scanned": 0,
                        "sessions_excluded": sessions_excluded,
                        "sessions_included": sessions_included,
                        "sessions_errored": 0,
                        "sessions_skipped": 0,
                    },
                    "truncated": False,
                    "redacted": bool(redact),
                    "order": norm_order,
                    "source": "local_decrypted_shards",
                },
            }

        if included_sessions:
            if shards is None or not discovered_shards:
                had_error = True
                sessions_errored = sessions_included
            else:
                with shards._lock:
                    discovered_shards = shards.discover_shards()
                    snapshot_at = _compute_snapshot_at(discovered_shards)
                    if not discovered_shards:
                        had_error = True
                        sessions_errored = sessions_included
                    else:
                        try:
                            conn = shards.get_connection()
                        except Exception as exc:
                            logger.debug("Unable to open shards connection: %s", exc)
                            conn = None
                            had_error = True
                            sessions_errored = sessions_included

                        if conn is not None:
                            overflow_tables = (
                                shards.get_overflow_tables()
                                if hasattr(shards, "get_overflow_tables")
                                else {}
                            )
                            attached_count = (
                                len(shards.attached_schemas())
                                if hasattr(shards, "attached_schemas")
                                else len(discovered_shards)
                            )
                            overflow_conns_count = (
                                len(list(shards.iter_overflow_connections()))
                                if hasattr(shards, "iter_overflow_connections")
                                else 0
                            )
                            shards_queried = attached_count + overflow_conns_count
                            if shards_queried < len(discovered_shards):
                                had_error = True
                            sender = getattr(self.reader, "sender", None)
                            contact_cache = (
                                dict(getattr(sender, "_contact_cache", {}) or {})
                                if sender is not None
                                else {}
                            )
                            active_policy = (
                                self.privacy_policy
                                if (
                                    self.privacy_policy is not None
                                    and not include_hidden
                                    and not self.privacy_policy.is_empty
                                )
                                else None
                            )
                            session_meta_map: Dict[str, Dict[str, Any]] = {}
                            name_index: Dict[str, List[Mapping[str, Any]]] = {}
                            if active_policy is not None:
                                tags_by_user = self._load_contact_tags()
                                for s_meta in all_sessions:
                                    s_uname = str(s_meta.get("username") or "").strip()
                                    if s_uname:
                                        session_meta_map[s_uname] = dict(s_meta)
                                for c_uname, c_info in contact_cache.items():
                                    if (
                                        not c_uname
                                        or c_uname in session_meta_map
                                        or not isinstance(c_info, Mapping)
                                    ):
                                        continue
                                    c_remark = str(c_info.get("remark") or "")
                                    c_nick = str(c_info.get("nick_name") or "")
                                    c_alias = str(c_info.get("alias") or "")
                                    c_disp = str(
                                        c_info.get("display_name")
                                        or c_remark
                                        or c_nick
                                        or c_alias
                                        or c_uname
                                    )
                                    session_meta_map[c_uname] = {
                                        "username": c_uname,
                                        "display_name": c_disp,
                                        "remark": c_remark,
                                        "nick_name": c_nick,
                                        "alias": c_alias,
                                        "tags": tags_by_user.get(c_uname, []),
                                        "is_group": c_uname.lower().endswith(
                                            ("@chatroom", "@im.chatroom")
                                        ),
                                    }
                                name_index = active_policy.build_name_meta_index(session_meta_map)
                            need_count = clamped_limit + 1
                            for sess in included_sessions:
                                uname = sess["username"]
                                tname = uname if uname.startswith("Msg_") else md5_table(uname)
                                if not _MSG_TABLE_NAME_RE.fullmatch(tname):
                                    sessions_errored += 1
                                    had_error = True
                                    continue
                                exists_anywhere = (
                                    shards.table_exists_anywhere(tname)
                                    if hasattr(shards, "table_exists_anywhere")
                                    else shards.table_exists(tname)
                                )
                                if not exists_anywhere:
                                    sessions_skipped += 1
                                    continue
                                in_attached = shards.table_exists(tname)
                                overflow_entries = overflow_tables.get(tname, ())
                                session_msgs: List[Dict[str, Any]] = []
                                session_capped = False
                                session_failed = False

                                if in_attached:
                                    try:
                                        slice_msgs, capped = self._fetch_session_slice(
                                            conn,
                                            tname=tname,
                                            session=uname,
                                            session_display_name=sess["display_name"],
                                            is_group=sess["is_group"],
                                            since=since_val,
                                            until=until_val,
                                            order=norm_order,
                                            cursor_key=cursor_key,
                                            need_count=need_count,
                                            sender_norm=sender_norm,
                                            contact_cache=contact_cache,
                                            query_norm=query_norm,
                                            redact_for_query=bool(redact),
                                            redact_urls=bool(redact_urls),
                                            privacy_policy=active_policy,
                                            session_meta_map=session_meta_map,
                                            name_index=name_index,
                                        )
                                        session_msgs.extend(slice_msgs)
                                        if capped:
                                            session_capped = True
                                    except (sqlite3.Error, ValueError) as exc:
                                        logger.debug(
                                            "Timeline slice query failed for %s: %s", uname, exc
                                        )
                                        session_failed = True

                                for ov_label, oconn in overflow_entries:
                                    try:
                                        ov_msgs, ov_capped = self._fetch_session_slice(
                                            oconn,
                                            tname=tname,
                                            session=uname,
                                            session_display_name=sess["display_name"],
                                            is_group=sess["is_group"],
                                            since=since_val,
                                            until=until_val,
                                            order=norm_order,
                                            cursor_key=cursor_key,
                                            need_count=need_count,
                                            sender_norm=sender_norm,
                                            contact_cache=contact_cache,
                                            query_norm=query_norm,
                                            redact_for_query=bool(redact),
                                            redact_urls=bool(redact_urls),
                                            privacy_policy=active_policy,
                                            session_meta_map=session_meta_map,
                                            name_index=name_index,
                                            fixed_shard=ov_label,
                                        )
                                        session_msgs.extend(ov_msgs)
                                        if ov_capped:
                                            session_capped = True
                                    except (sqlite3.Error, ValueError) as exc:
                                        logger.debug(
                                            "Timeline overflow slice query failed for %s (%s): %s",
                                            uname,
                                            ov_label,
                                            exc,
                                        )
                                        session_failed = True

                                if session_failed:
                                    sessions_errored += 1
                                    had_error = True
                                    if session_msgs:
                                        collected.extend(session_msgs)
                                    if session_capped:
                                        scan_capped = True
                                    continue

                                sessions_scanned += 1
                                collected.extend(session_msgs)
                                if session_capped:
                                    scan_capped = True

        collected.sort(
            key=lambda m: (
                int(m["create_time"]),
                str(m["session"]),
                int(m["local_id"]),
                str(m["shard"]),
            ),
            reverse=(norm_order == "desc"),
        )

        has_more = len(collected) > clamped_limit
        page = collected[:clamped_limit]
        next_cursor: Optional[str] = None
        if has_more and page:
            tail = page[-1]
            next_cursor = _encode_cursor(
                ts=int(tail["create_time"]),
                session=str(tail["session"]),
                local_id=int(tail["local_id"]),
                shard=str(tail["shard"]),
                order=norm_order,
            )

        if redact:
            page = [redact_message(m, redact_urls=redact_urls)[0] for m in page]

        return {
            "messages": page,
            "count": len(page),
            "total_sessions_scanned": sessions_scanned,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "meta": {
                "freshness": snapshot_at,
                "snapshot_at": snapshot_at,
                "excluded_count": sessions_excluded,
                "shards_queried": shards_queried,
                "coverage": {
                    "sessions_scanned": sessions_scanned,
                    "sessions_excluded": sessions_excluded,
                    "sessions_included": sessions_included,
                    "sessions_errored": sessions_errored,
                    "sessions_skipped": sessions_skipped,
                },
                "truncated": bool(has_more or scan_capped or had_error),
                "redacted": bool(redact),
                "order": norm_order,
                "source": "local_decrypted_shards",
            },
        }
