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

"""FastMCP server registering exactly 40 tools (30 Core + 10 legacy aliases) with safe error envelopes."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Union
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP

from wechat_mcp.config import (
    Config,
    WeChatConfigError,
    _read_config_file_strict,
    load_config,
    load_send_config_fallback,
)
from wechat_mcp.db.dossier import DossierBuilder, format_dossier_markdown
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.media import MediaManager
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.mcp.errors import redact_sensitive, safe_error
from wechat_mcp.mcp.push import install_event_push
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.send import (
    SendAdapterConfig,
    resolve_outbound_ledger_path,
    send_text as _send_text,
)
from wechat_mcp.send_policy import SendSafetyPolicy
from wechat_mcp.watcher.recall import RecallArchive

logger = logging.getLogger("wechat_mcp.mcp.server")

# Authoritative required argument schema for all 40 FastMCP tools
TOOL_REQUIRED: Dict[str, List[str]] = {
    # 30 Core tools
    "wechat_core_health": [],
    "wechat_core_sessions": [],
    "wechat_core_stats": [],
    "wechat_core_sync_history": [],
    "wechat_core_contacts": [],
    "wechat_core_group_members": ["group"],
    "wechat_core_messages": ["session"],
    "wechat_core_recalls": [],
    "wechat_core_recall_stats": [],
    "wechat_core_search": ["query", "session"],
    "wechat_core_search_all": ["query"],
    "wechat_core_moments": [],
    "wechat_core_moments_search": ["query"],
    "wechat_core_moments_image_export": ["tid"],
    "wechat_core_moments_cache_export": [],
    "wechat_core_refresh": [],
    "wechat_core_events": ["group"],
    "wechat_core_media_status": ["group", "source_server_id"],
    "wechat_core_media_inbox": [],
    "wechat_core_download_original": ["session", "source_server_id"],
    "wechat_core_media_operation": ["operation_id"],
    "wechat_core_media_retention": [],
    "wechat_core_media_export": ["resource_id", "session", "source_server_id"],
    "wechat_core_audio_derive": ["resource_id", "session", "source_server_id"],
    "wechat_core_image_derive": ["resource_id", "session", "source_server_id"],
    "wechat_core_send_text": ["body", "idempotency_key", "target"],
    "wechat_core_reply_quote": ["body", "idempotency_key", "source_server_id", "target"],
    "wechat_core_operation_get": ["idempotency_key"],
    "wechat_core_reconcile": ["idempotency_key"],
    "wechat_core_queue_control": ["paused"],
    # 10 Legacy alias tools
    "wechat_stats": [],
    "wechat_chats": [],
    "wechat_messages": ["username"],
    "wechat_search": ["q"],
    "wechat_contacts": [],
    "wechat_sync": [],
    "wechat_moments": [],
    "wechat_moments_search": ["query"],
    "wechat_moments_image_export": ["tid"],
    "wechat_moments_cache_export": [],
}


def create_mcp_server(
    config: Optional[Config] = None,
    reader: Optional[HistoryReader] = None,
    journal: Optional[Any] = None,
    recall_archive: Optional[Any] = None,
    core_only: bool = False,
    outbound_ledger: Optional[OutboundLedger] = None,
    media_manager: Optional[MediaManager] = None,
    *,
    demo_mode: bool = False,
) -> FastMCP:
    """Create and configure the FastMCP server (40 tools by default, or 30 when core_only=True)."""
    server = FastMCP("wechat")

    if reader is None and config is None:
        try:
            _read_config_file_strict(require_explicit=False)
            config = load_config()
        except WeChatConfigError as e:
            if "No WeChat accounts found" in str(e):
                config = load_send_config_fallback()
            else:
                raise
        except Exception as e:
            logger.warning("Could not auto-load config for HistoryReader: %s", e)

    recall_dir = getattr(reader, "db_dir", None) or (config.decrypted_dir if config else None)
    if reader is None:
        reader = HistoryReader(recall_dir if recall_dir is not None else Path("decrypted"))
    moments_reader = MomentsReader(
        recall_dir if recall_dir is not None else Path("decrypted"),
        container_dir=config.wechat_base_dir if config else None,
    )
    active_media = media_manager or MediaManager(
        reader=reader,
        wechat_base_dir=config.wechat_base_dir if config else None,
        media_export_dir=config.media_export_dir if config else None,
        decoded_image_dir=config.decoded_image_dir if config else None,
        audio_export_dir=config.audio_export_dir if config else None,
        image_aes_key=config.image_aes_key if config else None,
        image_xor_key=config.image_xor_key if config else None,
        keys_file=config.keys_file if config else None,
    )

    # The default reader can look for legacy data without opting into an archive write.
    if recall_archive is None and recall_dir is not None:
        try:
            recall_archive = RecallArchive(recall_dir, reader=reader)
        except Exception as e:
            logger.debug("RecallArchive auto-initialization note: %s", e)
            recall_archive = None

    base_data_dir = Path(recall_dir) if recall_dir is not None else Path("decrypted")
    favorites_reader = FavoritesReader(base_data_dir, reader=reader)
    multimodal_index = MultimodalIndex(base_data_dir)
    dossier_builder = DossierBuilder(
        reader,
        moments_reader=moments_reader,
        recall_archive=recall_archive,
        favorites_reader=favorites_reader,
        self_wxid=config.wxid if config else None,
    )

    server.recall_archive = recall_archive
    server.journal = journal

    ledger_cache: Dict[str, Optional[OutboundLedger]] = {"instance": outbound_ledger}

    def _resolve_ledger_path() -> Optional[Path]:
        if demo_mode:
            if config is not None and config.runtime_dir is not None:
                return (Path(config.runtime_dir) / "outbound.sqlite").resolve()
            return None
        env_override = os.environ.get("WECHAT_SEND_LEDGER")
        if env_override:
            return Path(env_override).expanduser().resolve()
        return resolve_outbound_ledger_path(config=config)

    def _get_outbound_ledger(create: bool = False) -> Optional[OutboundLedger]:
        if ledger_cache["instance"] is not None:
            return ledger_cache["instance"]
        path = _resolve_ledger_path()
        if path is None:
            return None
        if not create and not path.is_file():
            return None
        ledger_cache["instance"] = OutboundLedger(path)
        return ledger_cache["instance"]

    def safe(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        """Wrap method in safe error envelope to redact personal info and prevent crashes."""
        try:
            return method(*args, **kwargs)
        except Exception as error:
            return safe_error(error)

    # -----------------------------------------------------------------------
    # 30 Core Tools
    # -----------------------------------------------------------------------

    @server.tool()
    def wechat_core_health() -> dict:
        """Version, service health, configured read/event/send scope and queue state."""
        def _impl() -> dict:
            shards = getattr(reader, "shards", None)
            contact_db = getattr(reader, "contact_db", None)
            session_db = getattr(reader, "session_db", None)
            reader_db_dir = getattr(reader, "db_dir", None)
            db_avail = bool(
                (shards is not None and shards.discover_shards())
                or (contact_db is not None and contact_db.exists())
                or (session_db is not None and session_db.exists())
            )
            send_cfg = SendAdapterConfig() if demo_mode else SendAdapterConfig.from_env_and_config(config)
            send_policy = SendSafetyPolicy() if demo_mode else SendSafetyPolicy.from_env_and_config(config)
            caps = ["history", "events"]
            if moments_reader.db_path.is_file():
                caps.append("moments")
            if reader_db_dir is not None and (
                (Path(reader_db_dir) / "hardlink" / "hardlink.db").is_file()
                or any((Path(reader_db_dir) / "message").glob("media_*.db"))
            ):
                caps.append("media")
            if send_cfg.api_url:
                caps.append("send")
            if favorites_reader.available():
                caps.append("favorites")
            if multimodal_index.exists():
                caps.append("multimodal_index")

            ledger = _get_outbound_ledger(create=False)
            if ledger is not None:
                counts = ledger.counts()
                qstate = ledger.queue_state()
                queue_info: Dict[str, Any] = {
                    "paused": qstate["paused"],
                    "paused_reason": (
                        redact_sensitive(qstate["paused_reason"])
                        if qstate["paused_reason"]
                        else None
                    ),
                    "consecutive_failures": qstate["consecutive_failures"],
                    "pending": counts["pending"],
                    "sending": counts["sending"],
                    "sent": counts["sent"],
                    "failed": counts["failed"],
                    "awaiting_approval": counts["awaiting_approval"],
                    "rejected": counts["rejected"],
                }
            else:
                queue_info = {
                    "paused": False,
                    "paused_reason": None,
                    "consecutive_failures": 0,
                    "pending": 0,
                    "awaiting_approval": 0,
                }

            payload = {
                "schema": "wechat.core.v1",
                "status": "ok",
                "service": "running",
                "wechat_version": "4.x",
                "db_available": db_avail,
                "send_scope": send_cfg.send_scope,
                "send_policy": send_policy.to_summary_dict(),
                "blocked_targets": list(send_cfg.blocked_targets),
                "capabilities": caps,
                "queue": queue_info,
            }
            if demo_mode:
                payload["demo_mode"] = True
            return payload
        return safe(_impl)

    @server.tool()
    def wechat_core_sessions(
        limit: int = 100, offset: int = 0, refresh: bool = False
    ) -> dict:
        """Read existing all-account history sessions; freshness is explicit."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            sessions = reader.list_chats(limit=limit, offset=offset)
            return {
                "schema": "wechat.core.v1",
                "sessions": sessions,
                "total": len(sessions),
                "offset": offset,
                "limit": limit,
                "has_more": len(sessions) == limit,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_stats(refresh: bool = False) -> dict:
        """Count stored sessions/messages and their time span across all existing shards."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            s = reader.get_stats()
            return {
                "schema": "wechat.core.v1",
                "chats": s["chats"],
                "messages": s["messages"],
                "contacts": s["contacts"],
                "from": s["from"],
                "to": s["to"],
                "shard_count": s.get("shard_count", 0),
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_sync_history() -> dict:
        """Refresh all already-authorized history snapshots; no event cursor or send scope change."""
        def _impl() -> dict:
            reader.refresh()
            return {
                "schema": "wechat.core.v1",
                "status": "synced",
                "refresh_performed": True,
                "native_send_performed": False,
                "event_cursor_advanced": False,
                "timestamp": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_contacts(
        query: str = "", limit: int = 50, refresh: bool = False, offset: int = 0
    ) -> dict:
        """Search the existing local contact directory literally."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            contacts = reader.list_contacts(query=query, limit=limit, offset=offset)
            return {
                "schema": "wechat.core.v1",
                "contacts": contacts,
                "total": len(contacts),
                "offset": offset,
                "limit": limit,
                "has_more": len(contacts) == limit,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_group_members(
        group: str, limit: int = 100, offset: int = 0, refresh: bool = False
    ) -> dict:
        """Read exact stored group member relations, not a guaranteed live server roster."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return reader.get_group_members(group, limit=limit, offset=offset)
        return safe(_impl)

    @server.tool()
    def wechat_core_messages(
        session: str,
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 50,
        cursor: Optional[str] = None,
        refresh: bool = False,
        offset: int = 0,
    ) -> dict:
        """Page one session's bounded snapshot; this cursor is not a live event cursor."""
        def _impl() -> dict:
            if cursor and offset > 0:
                raise ValueError("Use either a snapshot cursor or offset, not both")
            parsed_offset = offset
            if cursor:
                if isinstance(cursor, int):
                    parsed_offset = cursor
                elif isinstance(cursor, str):
                    c_str = cursor.strip()
                    if c_str.startswith("cursor_"):
                        c_str = c_str[7:]
                    try:
                        parsed_offset = int(c_str)
                    except ValueError:
                        raise ValueError(f"Invalid cursor format: {cursor}")
                else:
                    raise ValueError(f"Invalid cursor type: {type(cursor).__name__}")

            if refresh:
                reader.refresh()
            res = reader.get_messages(
                session, limit=limit, offset=parsed_offset, since_time=since or None
            )
            return {
                "schema": "wechat.core.v1",
                "session": session,
                "messages": res["messages"],
                "total": res["total"],
                "count": res["count"],
                "offset": parsed_offset,
                "limit": limit,
                "has_more": res["count"] == limit,
                "next_cursor": f"cursor_{parsed_offset + limit}" if res["count"] == limit else None,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_recalls(
        session: Optional[str] = None,
        since: Optional[int] = None,
        limit: int = 50,
        offset: int = 0,
        refresh: bool = True,
    ) -> dict:
        """List withdrawn messages with the body kept; refresh syncs first (60 s cache)."""
        def _impl() -> dict:
            recalls_list = []
            if recall_archive is not None:
                if refresh and session:
                    try:
                        recall_archive.scan(session)
                    except Exception as e:
                        logger.debug("Recall scan error: %s", e)
                recalls_list = recall_archive.list_recalls(
                    limit=limit, chatroom=session, since=since, offset=offset
                )
            total = len(recalls_list)
            return {
                "schema": "wechat.core.v1",
                "recalls": recalls_list,
                "total": total,
                "freshness": {"refreshed_at": int(time.time())},
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_recall_stats() -> dict:
        """Report recall archive coverage: indexed messages, recall rows and their sources."""
        def _impl() -> dict:
            if recall_archive is not None:
                stats = recall_archive.get_recall_stats()
                return {
                    "schema": "wechat.core.v1",
                    "total": stats.get("total", 0),
                    "indexed_messages": stats.get("indexed_messages", 0),
                    "total_recalls": stats.get("total_recalls", stats.get("total", 0)),
                    "tip": stats.get("tip", 0),
                    "diff": stats.get("diff", 0),
                    "signals": stats.get("signals", {"tip": stats.get("tip", 0), "diff": stats.get("diff", 0)}),
                }
            return {
                "schema": "wechat.core.v1",
                "total": 0,
                "indexed_messages": 0,
                "total_recalls": 0,
                "tip": 0,
                "diff": 0,
                "signals": {"tip": 0, "diff": 0},
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_search(
        query: str,
        session: str,
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 20,
        refresh: bool = False,
        cursor: Optional[str] = None,
    ) -> dict:
        """Search decoded text/app-message content in a bounded session window."""
        def _impl() -> dict:
            if not query or not query.strip():
                return {
                    "schema": "wechat.core.v1",
                    "session": session,
                    "query": query,
                    "messages": [],
                    "results": [],
                    "matches": 0,
                    "has_more": False,
                }
            if refresh:
                reader.refresh()
            res = reader.search_messages(query, limit=limit, session=session)
            return {
                "schema": "wechat.core.v1",
                "session": session,
                "query": query,
                "messages": res,
                "results": res,
                "matches": len(res),
                "has_more": len(res) == limit,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_search_all(
        query: str,
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 20,
        cursor: Optional[str] = None,
        refresh: bool = False,
        include_index: bool = False,
    ) -> dict:
        """Search decoded text/XML across authorized history; optionally include Favorites, indexed Chats & OCR/Voice."""
        def _impl() -> dict:
            if not query or not query.strip():
                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "results": [],
                    "scanned": 0,
                    "matches": 0,
                    "has_more": False,
                }
            if refresh:
                reader.refresh()
            res = reader.search_messages(query, limit=limit)
            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "query": query,
                "results": res,
                "scanned": len(res),
                "matches": len(res),
                "has_more": len(res) == limit,
                "freshness": int(time.time()),
            }
            if include_index:
                idx_hits = multimodal_index.search(query, limit=limit).get("results", [])
                fav_hits = (
                    favorites_reader.search_favorites(query, limit=limit).get("favorites", [])
                    if favorites_reader.available()
                    else []
                )
                payload["index_results"] = idx_hits
                payload["index_matches"] = len(idx_hits)
                payload["favorite_results"] = fav_hits
                payload["favorite_matches"] = len(fav_hits)
            return payload
        return safe(_impl)

    @server.tool()
    def wechat_core_moments(
        limit: int = 20,
        offset: int = 0,
        user: Optional[str] = None,
        since: int = 0,
        until: Optional[int] = None,
        refresh: bool = False,
    ) -> dict:
        """Read paged Moments (朋友圈) posts from the local decrypted snapshot."""
        def _impl() -> dict:
            return moments_reader.posts(
                limit=limit, offset=offset, user=user, since=since, until=until
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_moments_search(
        query: str,
        limit: int = 20,
        offset: int = 0,
        user: Optional[str] = None,
        refresh: bool = False,
    ) -> dict:
        """Search Moments (朋友圈) posts by text, shared title/description, or author name."""
        def _impl() -> dict:
            return moments_reader.search(query, limit=limit, offset=offset, user=user)
        return safe(_impl)

    @server.tool()
    def wechat_core_moments_image_export(
        tid: int,
        media_id: Optional[str] = None,
        quality: str = "full",
        refresh: bool = False,
    ) -> dict:
        """Export or decode a Moments (朋友圈) photo to a local readable image file."""
        def _impl() -> dict:
            out_dir = (
                config.media_export_dir / "moments"
                if (config is not None and config.media_export_dir is not None)
                else None
            )
            return moments_reader.export_image(
                tid,
                media_id=media_id,
                output_dir=out_dir,
                prefer_thumb=(quality != "full"),
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_moments_cache_export(
        limit: int = 10, refresh: bool = False
    ) -> dict:
        """Export recently cached Moments photos/videos directly from the local cache to disk."""
        def _impl() -> dict:
            output = (
                config.media_export_dir / "moments"
                if (config is not None and config.media_export_dir is not None)
                else Path.home() / ".local/share/wechat-mcp/moments_export"
            )
            return moments_reader.export_cache(output, limit=limit)
        return safe(_impl)

    @server.tool()
    def wechat_core_refresh() -> dict:
        """Refresh configured group history and durable discovery events; never sends."""
        def _impl() -> dict:
            reader.refresh()
            return {
                "schema": "wechat.core.v1",
                "refreshed": True,
                "new_events": 0,
                "timestamp": int(time.time()),
                "status": "synced",
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_events(
        group: str,
        cursor: Optional[str] = None,
        limit: int = 100,
        refresh: bool = False,
    ) -> dict:
        """Resumable discovery poll. Persist cursor after processing; duplicates are possible."""
        def _impl() -> dict:
            if refresh and reader is not None:
                reader.refresh()

            events: List[Dict[str, Any]] = []
            head_cursor = "0"
            next_cursor = cursor or "0"
            has_more = False

            if journal is not None:
                events = journal.drain(cursor=cursor, limit=limit, chatroom_id=group)
                if hasattr(journal, "head"):
                    head_info = journal.head(chatroom_id=group)
                    head_cursor = str(head_info.get("head_cursor", "0"))
                if events:
                    next_cursor = str(events[-1].get("seq", next_cursor))
                    try:
                        has_more = int(head_cursor) > int(next_cursor)
                    except (ValueError, TypeError):
                        has_more = False

            return {
                "schema": "wechat.core.events.v1",
                "group": group,
                "events": events,
                "head_cursor": head_cursor,
                "next_cursor": next_cursor,
                "has_more": has_more,
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_media_status(
        group: str,
        source_server_id: str,
        refresh: bool = False,
        verify_after_open: bool = False,
    ) -> dict:
        """Resolve source-bound local media; encrypted containers and remote availability stay explicit."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.media_status(
                group=group,
                source_server_id=source_server_id,
                verify_after_open=verify_after_open,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_media_inbox(
        session: str = "",
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 50,
        refresh: bool = False,
    ) -> dict:
        """List exact media messages whose original is not verified locally; read-only, no download."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.media_inbox(
                session=session, since=since, until=until, limit=limit
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_download_original(
        session: str, source_server_id: str
    ) -> dict:
        """Not implemented in local-only wechat-mcp; remote downloads require the WeChat client."""
        return safe_error(
            NotImplementedError(
                "Remote original media download is not implemented in local-only wechat-mcp; "
                "open the media in WeChat to cache it locally, then use wechat_core_media_export "
                "or wechat_core_image_derive."
            ),
            error_type="NotImplementedError",
        )

    @server.tool()
    def wechat_core_media_operation(
        operation_id: str, refresh: bool = False
    ) -> dict:
        """Not implemented in local-only wechat-mcp."""
        return safe_error(
            NotImplementedError(
                "Remote media download operation tracking is not implemented in local-only wechat-mcp."
            ),
            error_type="NotImplementedError",
        )

    @server.tool()
    def wechat_core_media_retention(
        session: str = "",
        since: int = 0,
        until: Optional[int] = None,
        limit: int = 50,
        refresh: bool = False,
        retention_seconds: int = 604800,
    ) -> dict:
        """List missing originals with arrival age and an age-based risk hint; read-only."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.media_retention(
                session=session,
                since=since,
                until=until,
                limit=limit,
                retention_seconds=retention_seconds,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_media_export(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
    ) -> dict:
        """Export unchanged local bytes to a private configured directory; never downloads or sends."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.export_media(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_audio_derive(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
    ) -> dict:
        """Derive bounded WAV from exact local SILK; preserve original bytes, never transcribe or send."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.derive_audio(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_image_derive(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
    ) -> dict:
        """Decode an exact local V1/V2/XOR DAT image; preserve the original, never expose keys."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            return active_media.derive_image(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_send_text(
        body: str, idempotency_key: str, target: str
    ) -> dict:
        """Send one text to a resolved session via the configured send adapter; same key never sends twice."""
        if demo_mode:
            return safe_error(
                PermissionError("Outbound messaging is disabled in demo mode."),
                error_type="DemoModeSendDisabled",
            )
        def _impl() -> dict:
            existing_ledger = _get_outbound_ledger(create=False)
            ledger_path = None if existing_ledger is not None else _resolve_ledger_path()
            return _send_text(
                target=target,
                body=body,
                idempotency_key=idempotency_key,
                config=config,
                ledger=existing_ledger,
                ledger_path=ledger_path,
            )
        return safe(_impl)

    @server.tool()
    def wechat_core_reply_quote(
        body: str, idempotency_key: str, source_server_id: str, target: str
    ) -> dict:
        """Not implemented in wechat-mcp; use wechat_core_send_text with an explicit send adapter."""
        return safe_error(
            NotImplementedError(
                "Native quote-reply sending is not implemented; use wechat_core_send_text with an explicit send adapter."
            ),
            error_type="NotImplementedError",
        )

    @server.tool()
    def wechat_core_operation_get(idempotency_key: str) -> dict:
        """Read request, native attempt and server receipt without sending."""
        def _impl() -> dict:
            ledger = _get_outbound_ledger(create=False)
            rec = ledger.get(idempotency_key) if ledger is not None else None
            if rec is None:
                return {
                    "schema": "wechat.core.v1",
                    "status": "not_found",
                    "idempotency_key": idempotency_key,
                    "retry_unknown": False,
                }
            return {
                "schema": "wechat.core.v1",
                "status": rec["state"],
                "idempotency_key": idempotency_key,
                "target": rec["target"],
                "attempts": rec["attempts"],
                "last_error": rec["last_error"],
                "created_at": rec["created_at"],
                "updated_at": rec["updated_at"],
                "retry_unknown": False,
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_reconcile(
        idempotency_key: str, refresh: bool = False, confirm: bool = False
    ) -> dict:
        """Check exact local record; optional confirm checks local history and updates ledger."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            ledger = _get_outbound_ledger(create=False)
            if ledger is None:
                return {
                    "schema": "wechat.core.v1",
                    "idempotency_key": idempotency_key,
                    "status": "not_found",
                    "reconciliation": {},
                    "state_confirmed_from_local_proof": False,
                }
            rec_res = ledger.reconcile(idempotency_key, confirm=confirm)
            rec = rec_res.get("record")
            confirmed = bool(rec_res.get("state_confirmed_from_local_proof", False))
            self_wxid = (config.wxid if config else "").strip()
            if confirm and rec is not None and not confirmed and self_wxid and rec.get("target") and rec.get("body"):
                recent = reader.get_messages(rec["target"], limit=20)
                for msg in recent.get("messages", []):
                    if msg.get("sender_wxid") != self_wxid:
                        continue
                    if (
                        msg.get("content") == rec["body"]
                        and (msg.get("create_time") or 0) >= int(rec.get("created_at") or 0) - 60
                    ):
                        ledger.mark_sent(idempotency_key)
                        rec_res = ledger.reconcile(idempotency_key, confirm=True)
                        confirmed = True
                        break
            return {
                "schema": "wechat.core.v1",
                "idempotency_key": idempotency_key,
                "status": rec_res.get("status", "not_found"),
                "reconciliation": rec_res,
                "state_confirmed_from_local_proof": confirmed,
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_queue_control(paused: bool) -> dict:
        """Pause/resume unclaimed Core requests; resuming clears circuit-breaker state."""
        def _impl() -> dict:
            ledger = _get_outbound_ledger(create=True)
            if ledger is None:
                raise RuntimeError("Outbound ledger is unavailable")
            ledger.set_paused(paused)
            qstate = ledger.queue_state()
            return {
                "schema": "wechat.core.v1",
                "paused": qstate["paused"],
                "paused_reason": (
                    redact_sensitive(qstate["paused_reason"])
                    if qstate["paused_reason"]
                    else None
                ),
                "consecutive_failures": qstate["consecutive_failures"],
                "counts": ledger.counts(),
            }
        return safe(_impl)

    # -----------------------------------------------------------------------
    # 10 Legacy Alias Tools (omitted when core_only=True)
    # -----------------------------------------------------------------------

    if not core_only:
        @server.tool()
        def wechat_stats(refresh: bool = False) -> dict:
            """Compatibility alias for local history statistics; refresh is explicit."""
            return wechat_core_stats(refresh=refresh)

        @server.tool()
        def wechat_chats(
            limit: int = 100, offset: int = 0, refresh: bool = False
        ) -> dict:
            """Compatibility alias for paged sessions, message counts and last activity."""
            return wechat_core_sessions(limit=limit, offset=offset, refresh=refresh)

        @server.tool()
        def wechat_messages(
            username: str,
            limit: int = 50,
            offset: int = 0,
            since_id: int = 0,
            since: int = 0,
            until: Optional[int] = None,
            cursor: Optional[str] = None,
            refresh: bool = False,
        ) -> dict:
            """Read historical pages. Positive since_id is rejected; use durable events for live incremental reading."""
            if type(since_id) is not int or since_id != 0:
                return safe_error(
                    "Maximum server ID is not an incremental cursor. Use wechat_core_events for configured groups, or a snapshot cursor for historical pages.",
                    error_type="UnsafeLegacyCursor",
                )
            return wechat_core_messages(
                session=username,
                since=since,
                until=until,
                limit=limit,
                cursor=cursor,
                refresh=refresh,
                offset=offset,
            )

        @server.tool()
        def wechat_search(
            q: str,
            limit: int = 20,
            since: int = 0,
            until: Optional[int] = None,
            cursor: Optional[str] = None,
            refresh: bool = False,
        ) -> dict:
            """Compatibility alias for global literal decoded search; follow next_cursor even on an empty page."""
            return wechat_core_search_all(
                query=q,
                since=since,
                until=until,
                limit=limit,
                cursor=cursor,
                refresh=refresh,
            )

        @server.tool()
        def wechat_contacts(
            q: str = "", limit: int = 20, offset: int = 0, refresh: bool = False
        ) -> dict:
            """Compatibility alias for the existing authorized local contact directory."""
            return wechat_core_contacts(
                query=q, limit=limit, refresh=refresh, offset=offset
            )

        @server.tool()
        def wechat_sync() -> dict:
            """Compatibility alias for explicit existing history synchronization; never sends."""
            return wechat_core_sync_history()

        @server.tool()
        def wechat_moments(
            limit: int = 20,
            offset: int = 0,
            user: Optional[str] = None,
            since: int = 0,
            until: Optional[int] = None,
            refresh: bool = False,
        ) -> dict:
            """Compatibility alias for paged Moments (朋友圈) reading."""
            return wechat_core_moments(
                limit=limit,
                offset=offset,
                user=user,
                since=since,
                until=until,
                refresh=refresh,
            )

        @server.tool()
        def wechat_moments_search(
            query: str,
            limit: int = 20,
            offset: int = 0,
            user: Optional[str] = None,
            refresh: bool = False,
        ) -> dict:
            """Compatibility alias for Moments (朋友圈) search."""
            return wechat_core_moments_search(
                query=query, limit=limit, offset=offset, user=user, refresh=refresh
            )

        @server.tool()
        def wechat_moments_image_export(
            tid: int,
            media_id: Optional[str] = None,
            quality: str = "full",
            refresh: bool = False,
        ) -> dict:
            """Compatibility alias for Moments photo export."""
            return wechat_core_moments_image_export(
                tid=tid, media_id=media_id, quality=quality, refresh=refresh
            )

        @server.tool()
        def wechat_moments_cache_export(
            limit: int = 10, refresh: bool = False
        ) -> dict:
            """Compatibility alias for Moments cache export."""
            return wechat_core_moments_cache_export(limit=limit, refresh=refresh)

    # Attach event push resource subscription
    install_event_push(server, journal=journal)

    # Native MCP Resources & Resource Templates (read-only JSON)
    @server.resource(
        "wechat-core://health",
        name="wechat_health",
        description="Local service health, database availability, capabilities, and queue status",
        mime_type="application/json",
    )
    def resource_health() -> str:
        return json.dumps(wechat_core_health(), ensure_ascii=False)

    @server.resource(
        "wechat-core://dossier/{contact}",
        name="wechat_person_dossier",
        description="Offline pre-meeting person dossier across DMs, groups, Moments, files, recalls, and open loops",
        mime_type="application/json",
    )
    def resource_dossier(contact: str) -> str:
        def _impl() -> dict:
            return dossier_builder.build(unquote(contact))
        return json.dumps(safe(_impl), ensure_ascii=False)

    @server.resource(
        "wechat-core://favorites",
        name="wechat_favorites",
        description="Recent parsed WeChat Favorites (links, files, notes, images, locations) without raw keys",
        mime_type="application/json",
    )
    def resource_favorites() -> str:
        def _impl() -> dict:
            return favorites_reader.list_favorites(limit=50)
        return json.dumps(safe(_impl), ensure_ascii=False)

    @server.resource(
        "wechat-core://favorites/search/{query}",
        name="wechat_favorites_search",
        description="Search parsed WeChat Favorites by keyword",
        mime_type="application/json",
    )
    def resource_favorites_search(query: str) -> str:
        def _impl() -> dict:
            return favorites_reader.search_favorites(unquote(query), limit=30)
        return json.dumps(safe(_impl), ensure_ascii=False)

    @server.resource(
        "wechat-core://index/stats",
        name="wechat_multimodal_index_stats",
        description="Counts and status of the private FTS5 multimodal index (Favorites, Chats, OCR, Voice)",
        mime_type="application/json",
    )
    def resource_index_stats() -> str:
        def _impl() -> dict:
            return multimodal_index.stats()
        return json.dumps(safe(_impl), ensure_ascii=False)

    # Native MCP Prompts
    @server.prompt(
        name="pre_meeting_brief",
        description="Assemble a concise pre-meeting briefing from a contact's offline WeChat dossier",
    )
    def prompt_pre_meeting_brief(contact: str, days: int = 90) -> str:
        dossier = safe(dossier_builder.build, contact, days=days)
        if dossier.get("schema") == "wechat.core.error.v1":
            return f"Could not build dossier for '{contact}': {dossier.get('message', '')}"
        md = format_dossier_markdown(dossier)
        return (
            "Summarize key context, open questions, commitments, shared files, and recent group interactions "
            "before a meeting with this contact. Cite timestamps/evidence strictly from the dossier below.\n\n"
            f"{md}"
        )

    @server.prompt(
        name="search_multimodal_recall",
        description="Answer a question using chat messages, Favorites, image OCR, and voice transcripts",
    )
    def prompt_search_multimodal_recall(query: str) -> str:
        bundle = wechat_core_search_all(query=query, limit=15, include_index=True)
        return (
            f"Answer the user's recall query '{query}' strictly from the local WeChat matches below "
            "(chat messages, multimodal FTS5 index hits, and saved Favorites).\n\n"
            f"```json\n{json.dumps(bundle, ensure_ascii=False, indent=2)}\n```"
        )

    @server.prompt(
        name="group_digest",
        description="Summarize recent messages, key topics, and recalls from a WeChat group chat",
    )
    def prompt_group_digest(group: str, limit: int = 50) -> str:
        def _build() -> str:
            target = group
            group_name = group
            chats = reader.list_chats(limit=200)
            for chat in chats:
                uname = str(chat.get("username") or "")
                dname = str(chat.get("display_name") or "")
                if group == uname or group.lower() in dname.lower():
                    if "@chatroom" in uname:
                        target = uname
                        group_name = dname or uname
                        break
            probe = reader.get_messages(target, limit=1, offset=0)
            total = int(probe.get("total") or 0)
            offset = max(0, total - max(1, min(int(limit), 200)))
            msgs = reader.get_messages(target, limit=limit, offset=offset).get("messages", [])
            lines = [f"# Group Digest Context: {group_name} (`{target}`)", ""]
            for m in msgs:
                lines.append(f"- [{m.get('time') or m.get('create_time')}] {m.get('sender')}: {str(m.get('content') or '')[:240]}")
            return (
                "Produce a structured digest (topics, decisions, action items, open questions) "
                "strictly from the recent group messages below.\n\n" + "\n".join(lines)
            )
        try:
            return _build()
        except Exception as exc:
            err = safe_error(exc)
            return f"Could not gather group digest for '{group}': {err.get('message', '')}"

    # Attach TOOL_REQUIRED and sync execution helper
    active_tool_required = (
        {k: v for k, v in TOOL_REQUIRED.items() if k.startswith("wechat_core_")}
        if core_only
        else TOOL_REQUIRED
    )
    server.TOOL_REQUIRED = active_tool_required

    def call_tool_sync(
        name: str, arguments: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Synchronously execute tool with parameter validation and safe error envelopes."""
        arguments = arguments or {}
        if name not in active_tool_required:
            return safe_error(f"Unknown tool: {name}", error_type="ToolNotFound")

        # Validate required arguments
        required = active_tool_required[name]
        for req in required:
            if req not in arguments:
                return safe_error(
                    f"Missing required argument: {req}", error_type="ValidationError"
                )

        tool_obj = server._tool_manager.get_tool(name) if hasattr(server._tool_manager, "get_tool") else None
        if not tool_obj:
            tool_obj = server._tool_manager._tools.get(name)

        if not tool_obj:
            return safe_error(f"Tool not registered: {name}", error_type="ToolNotFound")

        try:
            return tool_obj.fn(**arguments)
        except Exception as e:
            return safe_error(e)

    server.call_tool_sync = call_tool_sync

    return server
