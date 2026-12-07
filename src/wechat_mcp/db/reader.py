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

"""High-performance, bounded HistoryReader query engine implementing the unified database contract."""
from __future__ import annotations

import contextlib
import datetime
import logging
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from wechat_mcp.db.decompress import (
    MAX_CONTENT_BYTES,
    WCDB_CT_ZSTD,
    ZSTD_MAGIC,
    decompress_content,
    zstandard,
)
from wechat_mcp.db.sender import SenderResolver
from wechat_mcp.db.shards import ShardManager, md5_table

logger = logging.getLogger("wechat_mcp.db.reader")

_ORIG_DECOMPRESS_CONTENT = decompress_content
_ZSTD_THREAD_LOCAL = threading.local()


def _get_thread_zstd():
    if zstandard is None:
        return None
    dctx = getattr(_ZSTD_THREAD_LOCAL, "dctx", None)
    if dctx is None:
        dctx = zstandard.ZstdDecompressor()
        _ZSTD_THREAD_LOCAL.dctx = dctx
    return dctx


def _fast_decompress(
    content: Any,
    wc_ct: Optional[int] = None,
    compress_col: Optional[bytes] = None,
) -> str:
    """Fast-path WCDB decompression reusing per-thread ZstdDecompressor."""
    if compress_col is None or compress_col == b"":
        if type(content) is str:
            if len(content) * 4 <= MAX_CONTENT_BYTES:
                return content
            return _ORIG_DECOMPRESS_CONTENT(content, wc_ct, compress_col)
        if content is None or content == b"":
            return ""
        if type(content) is bytes and (wc_ct == WCDB_CT_ZSTD or content.startswith(ZSTD_MAGIC)):
            dctx = _get_thread_zstd()
            if dctx is None:
                return "[Decompression Failed]"
            try:
                decomp = dctx.decompress(content, max_output_size=MAX_CONTENT_BYTES + 1024)
                if len(decomp) > MAX_CONTENT_BYTES:
                    return decomp[:MAX_CONTENT_BYTES].decode("utf-8", errors="replace") + "... [TRUNCATED]"
                return decomp.decode("utf-8", errors="replace")
            except Exception:
                return _ORIG_DECOMPRESS_CONTENT(content, wc_ct, compress_col)
    return _ORIG_DECOMPRESS_CONTENT(content, wc_ct, compress_col)

MSG_TYPE_NAMES: Dict[int, str] = {
    1: "文本",
    3: "图片",
    34: "语音",
    42: "名片",
    43: "视频",
    47: "表情",
    48: "位置",
    49: "链接/文件",
    50: "语音通话",
    51: "状态",
    10000: "系统",
    10002: "撤回",
}


def fmt_time(ts: Optional[int]) -> Optional[str]:
    """Format unix epoch timestamp to readable string."""
    if not ts:
        return None
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


class HistoryReader:
    """Unified query engine for WeChat decrypted databases.

    Satisfies FastMCP 40 tools, FastAPI REST endpoints, and watcher queries
    across multi-shard SQLite structures without connection leaks.
    """

    def __init__(
        self,
        db_dir: Union[str, Path],
        syncer: Optional[Callable[[], Any]] = None,
    ):
        self.db_dir = Path(db_dir)
        self.syncer = syncer
        self.msg_dir = self.db_dir / "message"
        self.contact_db = self.db_dir / "contact" / "contact.db"
        self.session_db = self.db_dir / "session" / "session.db"
        self.shards = ShardManager(self.msg_dir)
        self.sender = SenderResolver(self.db_dir)
        self._lock = threading.RLock()

    def refresh(self) -> Dict[str, Any]:
        """Trigger sync callback and invalidate cached connections and resolvers."""
        with self.shards._lock:
            if self.syncer:
                try:
                    self.syncer()
                except Exception as e:
                    logger.error("Syncer execution failed: %s", e)
            self.shards.close()
            self.sender.reload()
            return {"status": "ok", "refreshed_at": int(time.time())}

    # Alias for legacy core protocol
    sync_history = refresh

    def get_stats(self) -> Dict[str, Any]:
        """Return aggregate statistics across chats, messages, and contacts."""
        with self.shards._lock:
            # 1. Contacts count
            contacts_count = 0
            if self.contact_db.exists():
                try:
                    with contextlib.closing(
                        sqlite3.connect(
                            f"file:{self.contact_db.resolve().as_posix()}?mode=ro", uri=True
                        )
                    ) as db:
                        row = db.execute("SELECT COUNT(*) FROM contact;").fetchone()
                        contacts_count = row[0] if row else 0
                except Exception as e:
                    logger.debug("Failed counting contacts: %s", e)

            # 2. Chats count from session.db or message shards
            chats_count = 0
            if self.session_db.exists():
                try:
                    with contextlib.closing(
                        sqlite3.connect(
                            f"file:{self.session_db.resolve().as_posix()}?mode=ro", uri=True
                        )
                    ) as db:
                        row = db.execute("SELECT COUNT(*) FROM SessionTable;").fetchone()
                        chats_count = row[0] if row else 0
                except Exception as e:
                    logger.debug("Failed counting sessions: %s", e)

            discovered_shards = self.shards.discover_shards()
            if not discovered_shards:
                return {
                    "chats": chats_count,
                    "messages": 0,
                    "contacts": contacts_count,
                    "from": 0,
                    "to": int(time.time()),
                    "shard_count": 0,
                }

            chat_tables = self.shards.list_all_chat_tables()
            if chats_count == 0:
                chats_count = len(chat_tables)

            # 3. Messages count and time span
            total_messages = 0
            timestamps: List[int] = []

            if discovered_shards:
                try:
                    conn = self.shards.get_connection()
                    attached_tables = set(self.shards.list_chat_tables())
                    overflow_tables = self.shards.get_overflow_tables()

                    # Check TimeStamp tables across attached and overflow shards
                    for schema in self.shards.attached_schemas():
                        try:
                            ts_row = conn.execute(
                                f"SELECT timestamp FROM {schema}.TimeStamp LIMIT 1;"
                            ).fetchone()
                            if ts_row and ts_row[0]:
                                timestamps.append(ts_row[0])
                        except sqlite3.OperationalError:
                            pass

                    for _label, oconn in self.shards.iter_overflow_connections():
                        try:
                            ts_row = oconn.execute(
                                "SELECT timestamp FROM TimeStamp LIMIT 1;"
                            ).fetchone()
                            if ts_row and ts_row[0]:
                                timestamps.append(ts_row[0])
                        except sqlite3.OperationalError:
                            pass

                    # Count messages across all chat views and overflow shards
                    for tname in chat_tables:
                        if tname in attached_tables and self.shards.ensure_table_view(tname):
                            try:
                                row = conn.execute(f'SELECT COUNT(*) FROM "v_{tname}";').fetchone()
                                if row:
                                    total_messages += row[0]
                            except sqlite3.OperationalError:
                                pass
                        for _label, oconn in overflow_tables.get(tname, ()):
                            try:
                                row = oconn.execute(f'SELECT COUNT(*) FROM "{tname}";').fetchone()
                                if row:
                                    total_messages += row[0]
                            except sqlite3.OperationalError:
                                pass
                except Exception as e:
                    logger.debug("Error computing message stats: %s", e)

            from_ts = min(timestamps) if timestamps else 0
            to_ts = max(timestamps) if timestamps else int(time.time())

            return {
                "chats": chats_count,
                "messages": total_messages,
                "contacts": contacts_count,
                "from": from_ts,
                "to": to_ts,
                "shard_count": len(discovered_shards),
            }

    # Alias for legacy core protocol
    stats = get_stats

    def list_chats(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """List active chat sessions with pagination, ordered by latest timestamp."""
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)

        results: List[Dict[str, Any]] = []
        with self.shards._lock:
            if self.session_db.exists():
                try:
                    with contextlib.closing(
                        sqlite3.connect(
                            f"file:{self.session_db.resolve().as_posix()}?mode=ro", uri=True
                        )
                    ) as db:
                        db.row_factory = sqlite3.Row
                        cur = db.execute(
                            """
                            SELECT username, type, unread_count, summary, last_timestamp, last_msg_sender
                            FROM SessionTable
                            ORDER BY last_timestamp DESC
                            LIMIT ? OFFSET ?;
                            """,
                            (limit, offset),
                        )
                        for r in cur.fetchall():
                            uname = r["username"]
                            display = self.sender.resolve_display_name(uname)
                            results.append(
                                {
                                    "username": uname,
                                    "display_name": display,
                                    "is_group": uname.endswith("@chatroom") if uname else False,
                                    "type": r["type"],
                                    "unread_count": r["unread_count"],
                                    "summary": r["summary"],
                                    "last_timestamp": r["last_timestamp"],
                                    "last_msg_sender": r["last_msg_sender"],
                                }
                            )
                        return results
                except Exception as e:
                    logger.debug("Error listing sessions from session.db: %s", e)

            # Fallback to chat tables if session.db is not present
            chat_tables = self.shards.list_all_chat_tables()
            if chat_tables:
                conn = self.shards.get_connection()
                attached_tables = set(self.shards.list_chat_tables())
                overflow_tables = self.shards.get_overflow_tables()
                for tname in chat_tables[offset : offset + limit]:
                    count = 0
                    last_time = 0
                    if tname in attached_tables and self.shards.ensure_table_view(tname):
                        try:
                            r = conn.execute(
                                f'SELECT COUNT(*) as n, MAX(create_time) as last_time FROM "v_{tname}";'
                            ).fetchone()
                            if r:
                                count += r["n"] or 0
                                last_time = max(last_time, r["last_time"] or 0)
                        except Exception:
                            pass
                    for _label, oconn in overflow_tables.get(tname, ()):
                        try:
                            r = oconn.execute(
                                f'SELECT COUNT(*) as n, MAX(create_time) as last_time FROM "{tname}";'
                            ).fetchone()
                            if r:
                                count += r["n"] or 0
                                last_time = max(last_time, r["last_time"] or 0)
                        except Exception:
                            pass
                    results.append(
                        {
                            "username": tname,
                            "display_name": tname,
                            "is_group": False,
                            "type": 1,
                            "unread_count": 0,
                            "summary": "",
                            "last_timestamp": last_time,
                            "last_msg_sender": "",
                            "count": count,
                        }
                    )
                results.sort(key=lambda x: x["last_timestamp"], reverse=True)

            return results

    # Alias for legacy core protocol
    sessions = list_chats

    def get_messages(
        self,
        username: str,
        limit: int = 100,
        offset: int = 0,
        since_time: Optional[int] = None,
        since_id: int = 0,
        type_: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Fetch messages for a conversation across all shards via TEMP VIEW union."""
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        tname = md5_table(username)

        empty_result: Dict[str, Any] = {
            "messages": [],
            "count": 0,
            "total": 0,
            "offset": offset,
            "limit": limit,
            "next_since_id": since_id,
            "username": username,
        }

        with self.shards._lock:
            in_attached = self.shards.table_exists(tname)
            overflow_entries = self.shards.get_overflow_tables().get(tname, ())
            if not in_attached and not overflow_entries:
                return empty_result

            try:
                conn = self.shards.get_connection()
            except Exception:
                return empty_result

            where_clauses = []
            params: List[Any] = []

            if since_time is not None:
                where_clauses.append("create_time >= ?")
                params.append(since_time)

            if since_id > 0:
                where_clauses.append("server_id > ?")
                params.append(since_id)

            if type_ is not None:
                where_clauses.append("(local_type & 0xFFFFFFFF) = ?")
                params.append(type_)

            where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

            decomp_fn = _fast_decompress if decompress_content is _ORIG_DECOMPRESS_CONTENT else decompress_content
            resolve_sender = self.sender.resolve

            if not overflow_entries:
                # Count total
                try:
                    count_cur = conn.execute(f'SELECT COUNT(*) FROM "v_{tname}" {where_sql};', params)
                    total_count = count_cur.fetchone()[0]
                except Exception as e:
                    logger.debug("Error querying message count: %s", e)
                    return empty_result

                # Fetch page
                query = f"""
                    SELECT local_id, server_id, local_type, sort_seq, real_sender_id,
                           create_time, status, source, message_content, compress_content,
                           WCDB_CT_message_content, _shard
                    FROM "v_{tname}"
                    {where_sql}
                    ORDER BY create_time ASC, sort_seq ASC
                    LIMIT ? OFFSET ?;
                """
                try:
                    rows = conn.execute(query, (*params, limit, offset)).fetchall()
                except Exception as e:
                    logger.debug("Error querying messages: %s", e)
                    return empty_result

                tagged_rows = [(r, r[11] or "main") for r in rows]
            else:
                total_count = 0
                all_rows = []
                fetch_cap = offset + limit
                if in_attached:
                    try:
                        total_count += conn.execute(
                            f'SELECT COUNT(*) FROM "v_{tname}" {where_sql};', params
                        ).fetchone()[0]
                        rows = conn.execute(
                            f"""
                            SELECT local_id, server_id, local_type, sort_seq, real_sender_id,
                                   create_time, status, source, message_content, compress_content,
                                   WCDB_CT_message_content, _shard
                            FROM "v_{tname}"
                            {where_sql}
                            ORDER BY create_time ASC, sort_seq ASC
                            LIMIT ?;
                            """,
                            (*params, fetch_cap),
                        ).fetchall()
                        all_rows.extend((r, r[11] or "main") for r in rows)
                    except Exception as e:
                        logger.debug("Error querying attached shard messages: %s", e)

                for shard_tag, oconn in overflow_entries:
                    try:
                        total_count += oconn.execute(
                            f'SELECT COUNT(*) FROM "{tname}" {where_sql};', params
                        ).fetchone()[0]
                        rows = oconn.execute(
                            f"""
                            SELECT local_id, server_id, local_type, sort_seq, real_sender_id,
                                   create_time, status, source, message_content, compress_content,
                                   WCDB_CT_message_content, NULL
                            FROM "{tname}"
                            {where_sql}
                            ORDER BY create_time ASC, sort_seq ASC
                            LIMIT ?;
                            """,
                            (*params, fetch_cap),
                        ).fetchall()
                        all_rows.extend((r, shard_tag) for r in rows)
                    except Exception as e:
                        logger.debug("Error querying overflow shard %s: %s", shard_tag, e)

                all_rows.sort(key=lambda item: (item[0][5] or 0, item[0][3] or 0))
                tagged_rows = all_rows[offset : offset + limit]

            messages = []
            max_server_id = since_id
            for r, shard_tag in tagged_rows:
                sid = r[1] or 0
                if sid > max_server_id:
                    max_server_id = sid

                sender_wxid, sender_name = resolve_sender(shard_tag, r[4] or 0)
                text = decomp_fn(r[8], r[10], r[9])

                raw_type = r[2] or 0
                base_type = raw_type & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else raw_type
                sub_type = (raw_type >> 32) & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else 0

                messages.append(
                    {
                        "local_id": r[0],
                        "server_id": sid,
                        "type": base_type,
                        "sub_type": sub_type,
                        "type_name": MSG_TYPE_NAMES.get(base_type, f"类型{base_type}"),
                        "create_time": r[5],
                        "time": fmt_time(r[5]),
                        "ts": r[5],
                        "sender": sender_name,
                        "sender_wxid": sender_wxid,
                        "content": text,
                        "status": r[6],
                        "shard": shard_tag,
                    }
                )

            return {
                "messages": messages,
                "count": len(messages),
                "total": total_count,
                "offset": offset,
                "limit": limit,
                "next_since_id": max_server_id,
                "username": username,
            }

    # Alias for legacy core protocol
    messages = get_messages

    def search_messages(
        self,
        query: str,
        limit: int = 50,
        session: Optional[str] = None,
        max_scan_per_chat: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Search across full chat history (newest-first, paged batches) and decompressed content."""
        limit = max(1, min(limit, 1000))
        if not query or not query.strip():
            return []
        if max_scan_per_chat is not None and max_scan_per_chat <= 0:
            return []

        with self.shards._lock:
            try:
                conn = self.shards.get_connection()
            except Exception:
                return []

            results: List[Dict[str, Any]] = []
            attached_tables = set(self.shards.list_chat_tables())
            overflow_tables = self.shards.get_overflow_tables()

            if session:
                tname = md5_table(session)
                target_tables = [tname] if self.shards.table_exists_anywhere(tname) else []
            else:
                target_tables = self.shards.list_all_chat_tables()

            query_lower = query.lower()
            ensure_view = self.shards.ensure_table_view
            resolve_sender = self.sender.resolve
            use_fast_decomp = decompress_content is _ORIG_DECOMPRESS_CONTENT
            decomp_fn = _fast_decompress if use_fast_decomp else decompress_content
            batch_size = 500
            append_result = results.append

            for tname in target_tables:
                sources: List[Tuple[sqlite3.Connection, str, Optional[str]]] = []
                for shard_tag, oconn in reversed(overflow_tables.get(tname, ())):
                    sources.append(
                        (
                            oconn,
                            f"""
                            SELECT local_id, server_id, local_type, create_time, message_content,
                                   compress_content, WCDB_CT_message_content, NULL, real_sender_id
                            FROM "{tname}"
                            ORDER BY create_time DESC
                            """,
                            shard_tag,
                        )
                    )
                if tname in attached_tables and ensure_view(tname):
                    sources.append(
                        (
                            conn,
                            f"""
                            SELECT local_id, server_id, local_type, create_time, message_content,
                                   compress_content, WCDB_CT_message_content, _shard, real_sender_id
                            FROM "v_{tname}"
                            ORDER BY create_time DESC
                            """,
                            None,
                        )
                    )

                scanned_table = 0
                for src_conn, base_sql, forced_shard in sources:
                    if max_scan_per_chat is not None:
                        remaining = max_scan_per_chat - scanned_table
                        if remaining <= 0:
                            break
                        sql = f"{base_sql} LIMIT ?;"
                        sql_params: Tuple[Any, ...] = (remaining,)
                    else:
                        sql = f"{base_sql};"
                        sql_params = ()

                    try:
                        cur = src_conn.cursor()
                        cur.row_factory = None
                        cur.execute(sql, sql_params)
                        with contextlib.closing(cur):
                            while True:
                                batch = cur.fetchmany(batch_size)
                                if not batch:
                                    break
                                scanned_table += len(batch)
                                for r in batch:
                                    mc = r[4]
                                    cc = r[5]
                                    if (
                                        use_fast_decomp
                                        and (cc is None or cc == b"")
                                        and type(mc) is str
                                        and len(mc) * 4 <= MAX_CONTENT_BYTES
                                    ):
                                        content = mc
                                    else:
                                        content = decomp_fn(mc, r[6], cc)
                                    if query_lower in content.lower():
                                        shard_tag = forced_shard or r[7] or "main"
                                        sender_wxid, sender_name = resolve_sender(
                                            shard_tag, r[8] or 0
                                        )
                                        raw_type = r[2] or 0
                                        base_type = (
                                            raw_type & 0xFFFFFFFF
                                            if raw_type > 0xFFFFFFFF
                                            else raw_type
                                        )

                                        append_result(
                                            {
                                                "table": tname,
                                                "local_id": r[0],
                                                "server_id": r[1],
                                                "type": base_type,
                                                "type_name": MSG_TYPE_NAMES.get(
                                                    base_type, f"类型{base_type}"
                                                ),
                                                "create_time": r[3],
                                                "time": fmt_time(r[3]),
                                                "content": content,
                                                "shard": shard_tag,
                                                "sender": sender_name,
                                                "sender_wxid": sender_wxid,
                                            }
                                        )
                                        if len(results) >= limit:
                                            return results
                    except sqlite3.OperationalError:
                        continue

            return results

    # Aliases for legacy core protocol
    search = search_messages
    search_all = search_messages

    def list_contacts(
        self,
        query: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List and search contacts with literal LIKE pattern matching."""
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)

        if not self.contact_db.exists():
            return []

        results: List[Dict[str, Any]] = []
        with self._lock:
            try:
                with contextlib.closing(
                    sqlite3.connect(
                        f"file:{self.contact_db.resolve().as_posix()}?mode=ro", uri=True
                    )
                ) as db:
                    db.row_factory = sqlite3.Row
                    sql = "SELECT id, username, alias, remark, nick_name FROM contact"
                    params: List[Any] = []
                    if query:
                        # Escape %, _, \ for literal matching
                        escaped = (
                            query.replace("\\", "\\\\")
                            .replace("%", "\\%")
                            .replace("_", "\\_")
                        )
                        pattern = f"%{escaped}%"
                        sql += (
                            " WHERE username LIKE ? ESCAPE '\\' OR alias LIKE ? ESCAPE '\\' "
                            "OR remark LIKE ? ESCAPE '\\' OR nick_name LIKE ? ESCAPE '\\'"
                        )
                        params.extend([pattern, pattern, pattern, pattern])

                    sql += " ORDER BY username LIMIT ? OFFSET ?;"
                    params.extend([limit, offset])

                    cur = db.execute(sql, params)
                    for r in cur.fetchall():
                        results.append(
                            {
                                "id": r["id"],
                                "username": r["username"],
                                "alias": r["alias"],
                                "remark": r["remark"],
                                "nick_name": r["nick_name"],
                            }
                        )
            except Exception as e:
                logger.debug("Error querying contacts: %s", e)

            return results

    # Alias for legacy core protocol
    contacts = list_contacts

    def get_group_members(
        self,
        group: str,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Read stored group chatroom members from contact.db (non-live snapshot)."""
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        empty_result: Dict[str, Any] = {
            "schema": "wechat.core.v1",
            "group": group,
            "owner": "",
            "members": [],
            "total": 0,
            "unresolved_count": 0,
            "offset": offset,
            "limit": limit,
            "has_more": False,
            "freshness": int(time.time()),
        }
        if not group or not self.contact_db.exists():
            return empty_result

        with self._lock:
            try:
                with contextlib.closing(
                    sqlite3.connect(
                        f"file:{self.contact_db.resolve().as_posix()}?mode=ro", uri=True
                    )
                ) as db:
                    db.row_factory = sqlite3.Row
                    tables = {
                        r[0]
                        for r in db.execute(
                            "SELECT name FROM sqlite_master WHERE type='table';"
                        ).fetchall()
                    }
                    if "chat_room" not in tables or "chatroom_member" not in tables:
                        return empty_result

                    room_row = db.execute(
                        "SELECT id, owner FROM chat_room WHERE username = ? LIMIT 1;",
                        (group,),
                    ).fetchone()
                    if not room_row:
                        return empty_result

                    room_id = room_row["id"]
                    owner = room_row["owner"] or ""
                    total = db.execute(
                        "SELECT COUNT(*) FROM chatroom_member WHERE room_id = ?;",
                        (room_id,),
                    ).fetchone()[0]

                    has_contact = "contact" in tables
                    has_name2id = "name2id" in tables

                    if has_contact and has_name2id:
                        username_expr = "COALESCE(NULLIF(n.username, ''), c.username, '')"
                        joins = (
                            "LEFT JOIN contact c ON c.id = m.member_id "
                            "LEFT JOIN name2id n ON n.rowid = m.member_id"
                        )
                        cols_sql = "c.nick_name, c.remark, c.alias"
                    elif has_contact:
                        username_expr = "COALESCE(c.username, '')"
                        joins = "LEFT JOIN contact c ON c.id = m.member_id"
                        cols_sql = "c.nick_name, c.remark, c.alias"
                    elif has_name2id:
                        username_expr = "COALESCE(n.username, '')"
                        joins = "LEFT JOIN name2id n ON n.rowid = m.member_id"
                        cols_sql = "'' AS nick_name, '' AS remark, '' AS alias"
                    else:
                        username_expr = "''"
                        joins = ""
                        cols_sql = "'' AS nick_name, '' AS remark, '' AS alias"

                    unresolved_row = db.execute(
                        f"SELECT COUNT(*) FROM chatroom_member m {joins} "
                        f"WHERE m.room_id = ? AND {username_expr} = '';",
                        (room_id,),
                    ).fetchone()
                    unresolved_count = int(unresolved_row[0]) if unresolved_row else 0

                    rows = db.execute(
                        f"""
                        SELECT m.member_id, {username_expr} AS username, {cols_sql}
                        FROM chatroom_member m
                        {joins}
                        WHERE m.room_id = ?
                        ORDER BY m.rowid ASC
                        LIMIT ? OFFSET ?;
                        """,
                        (room_id, limit, offset),
                    ).fetchall()

                    members: List[Dict[str, Any]] = []
                    for r in rows:
                        uname = r["username"] or ""
                        nick = r["nick_name"] or ""
                        remark = r["remark"] or ""
                        alias = r["alias"] or ""
                        display = remark or nick or alias or (
                            self.sender.resolve_display_name(uname) if uname else str(r["member_id"])
                        )
                        members.append(
                            {
                                "member_id": r["member_id"],
                                "username": uname,
                                "nick_name": nick,
                                "remark": remark,
                                "alias": alias,
                                "display_name": display,
                                "is_owner": bool(uname and owner and uname == owner),
                            }
                        )

                    return {
                        "schema": "wechat.core.v1",
                        "group": group,
                        "owner": owner,
                        "members": members,
                        "total": int(total),
                        "unresolved_count": unresolved_count,
                        "offset": offset,
                        "limit": limit,
                        "has_more": (offset + len(members)) < int(total),
                        "freshness": int(time.time()),
                    }
            except Exception as e:
                logger.debug("Error querying group members: %s", e)
                return empty_result

    def get_message_by_server_id(
        self, session: str, server_id: Union[int, str]
    ) -> Optional[Dict[str, Any]]:
        """Look up one message in a session by exact server_id."""
        if not session:
            return None
        try:
            sid = int(str(server_id).strip())
        except (TypeError, ValueError):
            return None

        tname = md5_table(session)
        with self.shards._lock:
            in_attached = self.shards.table_exists(tname)
            overflow_entries = self.shards.get_overflow_tables().get(tname, ())
            if not in_attached and not overflow_entries:
                return None

            row = None
            forced_shard: Optional[str] = None
            if in_attached:
                try:
                    conn = self.shards.get_connection()
                    row = conn.execute(
                        f"""
                        SELECT local_id, server_id, local_type, sort_seq, real_sender_id,
                               create_time, status, source, message_content, compress_content,
                               WCDB_CT_message_content, _shard
                        FROM "v_{tname}"
                        WHERE server_id = ?
                        LIMIT 1;
                        """,
                        (sid,),
                    ).fetchone()
                except Exception as e:
                    logger.debug("Error looking up server_id=%s: %s", sid, e)

            if row is None:
                for shard_tag, oconn in overflow_entries:
                    try:
                        row = oconn.execute(
                            f"""
                            SELECT local_id, server_id, local_type, sort_seq, real_sender_id,
                                   create_time, status, source, message_content, compress_content,
                                   WCDB_CT_message_content, NULL
                            FROM "{tname}"
                            WHERE server_id = ?
                            LIMIT 1;
                            """,
                            (sid,),
                        ).fetchone()
                        if row is not None:
                            forced_shard = shard_tag
                            break
                    except Exception as e:
                        logger.debug("Error looking up overflow server_id=%s: %s", sid, e)

            if not row:
                return None

            decomp_fn = _fast_decompress if decompress_content is _ORIG_DECOMPRESS_CONTENT else decompress_content
            text = decomp_fn(row[8], row[10], row[9])
            raw_type = row[2] or 0
            base_type = raw_type & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else raw_type
            sub_type = (raw_type >> 32) & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else 0
            shard_tag = forced_shard or row[11] or "main"
            sender_wxid, sender_name = self.sender.resolve(shard_tag, row[4] or 0)
            return {
                "session": session,
                "local_id": row[0],
                "server_id": row[1],
                "type": base_type,
                "sub_type": sub_type,
                "type_name": MSG_TYPE_NAMES.get(base_type, f"类型{base_type}"),
                "create_time": row[5],
                "time": fmt_time(row[5]),
                "sender": sender_name,
                "sender_wxid": sender_wxid,
                "content": text,
                "shard": shard_tag,
            }

    def iter_media_messages(
        self,
        session: str = "",
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Return bounded recent media-bearing messages (image/voice/video/file)."""
        scan_cap = max(1, min(int(limit), 200)) * 4
        if session:
            sessions = [session]
        else:
            sessions = [c["username"] for c in self.list_chats(limit=25) if c.get("username")]

        collected: List[Dict[str, Any]] = []
        decomp_fn = _fast_decompress if decompress_content is _ORIG_DECOMPRESS_CONTENT else decompress_content
        with self.shards._lock:
            try:
                conn = self.shards.get_connection()
            except Exception:
                return []

            overflow_tables = self.shards.get_overflow_tables()
            for sess in sessions:
                tname = md5_table(sess)
                in_attached = self.shards.table_exists(tname)
                overflow_entries = overflow_tables.get(tname, ())
                if not in_attached and not overflow_entries:
                    continue
                clauses = ["(local_type & 0xFFFFFFFF) IN (3, 34, 43, 49)"]
                params: List[Any] = []
                if since and int(since) > 0:
                    clauses.append("create_time >= ?")
                    params.append(int(since))
                if until is not None:
                    clauses.append("create_time <= ?")
                    params.append(int(until))
                where_sql = " AND ".join(clauses)

                tagged_rows = []
                if in_attached:
                    try:
                        rows = conn.execute(
                            f"""
                            SELECT local_id, server_id, local_type, create_time,
                                   message_content, compress_content, WCDB_CT_message_content, _shard
                            FROM "v_{tname}"
                            WHERE {where_sql}
                            ORDER BY create_time DESC
                            LIMIT ?;
                            """,
                            (*params, scan_cap),
                        ).fetchall()
                        tagged_rows.extend((r, r[7] or "main") for r in rows)
                    except sqlite3.OperationalError:
                        pass

                for shard_tag, oconn in overflow_entries:
                    try:
                        rows = oconn.execute(
                            f"""
                            SELECT local_id, server_id, local_type, create_time,
                                   message_content, compress_content, WCDB_CT_message_content, NULL
                            FROM "{tname}"
                            WHERE {where_sql}
                            ORDER BY create_time DESC
                            LIMIT ?;
                            """,
                            (*params, scan_cap),
                        ).fetchall()
                        tagged_rows.extend((r, shard_tag) for r in rows)
                    except sqlite3.OperationalError:
                        pass

                for r, shard_tag in tagged_rows:
                    text = decomp_fn(r[4], r[6], r[5])
                    raw_type = r[2] or 0
                    base_type = raw_type & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else raw_type
                    sub_type = (raw_type >> 32) & 0xFFFFFFFF if raw_type > 0xFFFFFFFF else 0
                    collected.append(
                        {
                            "session": sess,
                            "local_id": r[0],
                            "server_id": r[1],
                            "type": base_type,
                            "sub_type": sub_type,
                            "create_time": r[3] or 0,
                            "content": text,
                            "shard": shard_tag,
                        }
                    )

        collected.sort(key=lambda item: (item["create_time"], item["server_id"] or 0), reverse=True)
        return collected[:scan_cap]
