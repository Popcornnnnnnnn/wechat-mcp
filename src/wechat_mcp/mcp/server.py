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

"""FastMCP server registering exactly 41 tools (31 Core + 10 legacy aliases) with safe error envelopes."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Union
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
from wechat_mcp.db.shards import md5_table
from wechat_mcp.db.timeline import TimelineReader, load_contact_tags
from wechat_mcp.mcp.errors import redact_sensitive, safe_error
from wechat_mcp.mcp.push import install_event_push
from wechat_mcp.privacy import PrivacyPolicy
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.send import (
    SendAdapterConfig,
    resolve_outbound_ledger_path,
    send_text as _send_text,
)
from wechat_mcp.send_policy import SendSafetyPolicy
from wechat_mcp.watcher.recall import RecallArchive

logger = logging.getLogger("wechat_mcp.mcp.server")

# Authoritative required argument schema for all 41 FastMCP tools
TOOL_REQUIRED: Dict[str, List[str]] = {
    # 31 Core tools
    "wechat_core_health": [],
    "wechat_core_sessions": [],
    "wechat_core_stats": [],
    "wechat_core_sync_history": [],
    "wechat_core_contacts": [],
    "wechat_core_group_members": ["group"],
    "wechat_core_messages": ["session"],
    "wechat_core_timeline": [],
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
    """Create and configure the FastMCP server (41 tools by default, or 31 when core_only=True)."""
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

    policy_cache: Dict[str, Any] = {"key": None, "policy": PrivacyPolicy()}

    def _get_privacy_policy() -> PrivacyPolicy:
        env_snap = (
            os.environ.get("WECHAT_EXCLUDED_CONTACTS"),
            os.environ.get("WECHAT_EXCLUDED_GROUPS"),
            os.environ.get("WECHAT_EXCLUDED_TAGS"),
        )
        cfg_snap = (
            (
                tuple(getattr(config, "excluded_contacts", ()) or ()),
                tuple(getattr(config, "excluded_groups", ()) or ()),
                tuple(getattr(config, "excluded_tags", ()) or ()),
            )
            if config is not None
            else ((), (), ())
        )
        cache_key = (env_snap, cfg_snap)
        if policy_cache["key"] != cache_key:
            policy_cache["policy"] = PrivacyPolicy.from_env_and_config(config)
            policy_cache["key"] = cache_key
        return policy_cache["policy"]

    def _build_session_meta_map(*, include_chats: bool = True) -> Dict[str, Dict[str, Any]]:
        """Build lookup map keyed by username and Msg_<md5> table for PrivacyPolicy checks."""
        sender = getattr(reader, "sender", None)
        if sender is not None and hasattr(sender, "_ensure_loaded"):
            try:
                sender._ensure_loaded()
            except Exception as exc:
                logger.debug("Sender preload warning during policy check: %s", exc)
        contact_cache: Dict[str, Dict[str, str]] = (
            dict(getattr(sender, "_contact_cache", {}) or {}) if sender is not None else {}
        )
        contact_db = getattr(reader, "contact_db", None)
        tags_by_user = load_contact_tags(contact_db if isinstance(contact_db, Path) else None)
        chats_by_user: Dict[str, Mapping[str, Any]] = {}
        if include_chats and hasattr(reader, "list_chats"):
            try:
                for chat in reader.list_chats(limit=1000, offset=0):
                    uname = str(chat.get("username") or "").strip()
                    if uname:
                        chats_by_user[uname] = chat
            except Exception as exc:
                logger.debug("Session metadata list_chats warning: %s", exc)

        meta_map: Dict[str, Dict[str, Any]] = {}
        for uname in set(contact_cache) | set(tags_by_user) | set(chats_by_user):
            if not uname:
                continue
            info = contact_cache.get(uname, {})
            chat = chats_by_user.get(uname, {})
            remark = str(chat.get("remark") or info.get("remark") or "")
            nick_name = str(chat.get("nick_name") or info.get("nick_name") or "")
            alias = str(chat.get("alias") or info.get("alias") or "")
            display_name = str(chat.get("display_name") or remark or nick_name or alias or uname)
            tags = chat.get("tags") if chat.get("tags") is not None else tags_by_user.get(uname, [])
            is_group = bool(chat.get("is_group")) or uname.lower().endswith(("@chatroom", "@im.chatroom"))
            entry = {
                "username": uname,
                "display_name": display_name,
                "remark": remark,
                "nick_name": nick_name,
                "alias": alias,
                "tags": tags,
                "is_group": is_group,
            }
            meta_map[uname] = entry
            if not uname.startswith("Msg_"):
                meta_map[md5_table(uname)] = entry
        return meta_map

    def _is_session_excluded(
        policy: PrivacyPolicy,
        session_id: str,
        meta_map: Mapping[str, Mapping[str, Any]],
        *,
        extra_display: str = "",
        extra_remark: str = "",
        extra_nick: str = "",
        extra_alias: str = "",
        extra_tags: Any = None,
        is_group: Optional[bool] = None,
    ) -> bool:
        if policy.is_empty:
            return False
        meta = meta_map.get(session_id) or {}
        resolved_is_group = (
            is_group
            if is_group is not None
            else (meta["is_group"] if isinstance(meta.get("is_group"), bool) else None)
        )
        return policy.is_excluded(
            str(meta.get("username") or session_id),
            display_name=extra_display or str(meta.get("display_name") or ""),
            remark=extra_remark or str(meta.get("remark") or ""),
            tags=extra_tags if extra_tags is not None else meta.get("tags"),
            nick_name=extra_nick or str(meta.get("nick_name") or ""),
            alias=extra_alias or str(meta.get("alias") or ""),
            is_group=resolved_is_group,
        )

    def _filter_paged_items(
        fetch_page: Callable[[int, int], List[Dict[str, Any]]],
        keep_fn: Callable[[Dict[str, Any]], bool],
        *,
        limit: int,
        offset: int,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Collect bounded filtered page accurately across batched reader fetches."""
        eff_limit = max(1, min(int(limit), 1000))
        eff_offset = max(0, int(offset))
        need = eff_offset + eff_limit + 1
        batch_size = min(1000, max(eff_limit * 2, 200))
        scan_offset = 0
        kept: List[Dict[str, Any]] = []
        for _ in range(25):
            raw = fetch_page(batch_size, scan_offset)
            if not raw:
                break
            for item in raw:
                if keep_fn(item):
                    kept.append(item)
                    if len(kept) >= need:
                        return kept[eff_offset : eff_offset + eff_limit], True
            if len(raw) < batch_size:
                break
            scan_offset += len(raw)
        page = kept[eff_offset : eff_offset + eff_limit]
        return page, len(kept) > eff_offset + eff_limit

    def _fav_visible(
        policy: PrivacyPolicy,
        fav: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        chat_id = str(fav.get("chat") or "")
        from_user = str(fav.get("from_user") or "")
        if chat_id and _is_session_excluded(
            policy, chat_id, meta_map, extra_display=str(fav.get("chat_name") or "")
        ):
            return False
        if from_user and _is_session_excluded(
            policy, from_user, meta_map, extra_display=str(fav.get("from_name") or "")
        ):
            return False
        return True

    def _filter_favorites_payload(res: Dict[str, Any]) -> Dict[str, Any]:
        policy = _get_privacy_policy()
        if policy.is_empty or not isinstance(res.get("favorites"), list):
            return res
        meta_map = _build_session_meta_map()
        filtered = [f for f in res["favorites"] if _fav_visible(policy, f, meta_map)]
        out = dict(res)
        out["favorites"] = filtered
        out["total"] = len(filtered)
        return out

    # -----------------------------------------------------------------------
    # 31 Core Tools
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

            policy = _get_privacy_policy()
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
                "privacy": policy.summary(),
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
            policy = _get_privacy_policy()
            if policy.is_empty:
                sessions = reader.list_chats(limit=limit, offset=offset)
                has_more = len(sessions) == limit
            else:
                meta_map = _build_session_meta_map()
                sessions, has_more = _filter_paged_items(
                    lambda lim, off: reader.list_chats(limit=lim, offset=off),
                    lambda sess: not _is_session_excluded(
                        policy,
                        str(sess.get("username") or ""),
                        meta_map,
                        extra_display=str(sess.get("display_name") or ""),
                        extra_remark=str(sess.get("remark") or ""),
                        extra_nick=str(sess.get("nick_name") or ""),
                        extra_alias=str(sess.get("alias") or ""),
                        extra_tags=sess.get("tags"),
                        is_group=sess.get("is_group") if isinstance(sess.get("is_group"), bool) else None,
                    ),
                    limit=limit,
                    offset=offset,
                )
            return {
                "schema": "wechat.core.v1",
                "sessions": sessions,
                "total": len(sessions),
                "offset": offset,
                "limit": limit,
                "has_more": has_more,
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
            policy = _get_privacy_policy()
            if policy.is_empty:
                contacts = reader.list_contacts(query=query, limit=limit, offset=offset)
                has_more = len(contacts) == limit
            else:
                meta_map = _build_session_meta_map(include_chats=False)
                contacts, has_more = _filter_paged_items(
                    lambda lim, off: reader.list_contacts(query=query, limit=lim, offset=off),
                    lambda c: not _is_session_excluded(
                        policy,
                        str(c.get("username") or ""),
                        meta_map,
                        extra_remark=str(c.get("remark") or ""),
                        extra_nick=str(c.get("nick_name") or ""),
                        extra_alias=str(c.get("alias") or ""),
                        extra_tags=c.get("tags"),
                    ),
                    limit=limit,
                    offset=offset,
                )
            return {
                "schema": "wechat.core.v1",
                "contacts": contacts,
                "total": len(contacts),
                "offset": offset,
                "limit": limit,
                "has_more": has_more,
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
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, group, meta_map, is_group=True):
                    return {
                        "schema": "wechat.core.v1",
                        "group": group,
                        "owner": "",
                        "members": [],
                        "total": 0,
                        "unresolved_count": 0,
                        "offset": offset,
                        "limit": limit,
                        "has_more": False,
                        "excluded": True,
                        "freshness": int(time.time()),
                    }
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
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, session, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "messages": [],
                        "total": 0,
                        "count": 0,
                        "offset": parsed_offset,
                        "limit": limit,
                        "has_more": False,
                        "next_cursor": None,
                        "excluded": True,
                        "meta": {"excluded": True},
                        "freshness": int(time.time()),
                    }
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
    def wechat_core_timeline(
        session_type: str = "all",
        since: Optional[int] = None,
        until: Optional[int] = None,
        query: Optional[str] = None,
        limit: int = 50,
        order: str = "desc",
        cursor: Optional[str] = None,
        redact: bool = False,
        refresh: bool = False,
    ) -> dict:
        """Query unified chronological messages across decrypted sessions with privacy filtering."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            policy = _get_privacy_policy()
            tl = TimelineReader(reader, privacy_policy=policy)
            res = tl.query_timeline(
                since=0 if since is None else since,
                until=until,
                limit=limit,
                cursor=cursor,
                order=order,
                session_type=session_type,
                query=query,
                redact=redact,
                include_hidden=False,
            )
            return {
                "schema": "wechat.core.v1",
                **res,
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
            recalls_list: List[Dict[str, Any]] = []
            policy = _get_privacy_policy()
            if recall_archive is not None:
                meta_map = _build_session_meta_map() if not policy.is_empty else {}
                if session and not policy.is_empty and _is_session_excluded(policy, session, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "recalls": [],
                        "total": 0,
                        "excluded": True,
                        "freshness": {"refreshed_at": int(time.time())},
                    }
                if refresh and session:
                    try:
                        recall_archive.scan(session)
                    except Exception as e:
                        logger.debug("Recall scan error: %s", e)
                if policy.is_empty:
                    recalls_list = recall_archive.list_recalls(
                        limit=limit, chatroom=session, since=since, offset=offset
                    )
                else:
                    recalls_list, _ = _filter_paged_items(
                        lambda lim, off: recall_archive.list_recalls(
                            limit=lim, chatroom=session, since=since, offset=off
                        ),
                        lambda rec: bool(policy.filter_messages([rec], session_meta_map=meta_map)),
                        limit=limit,
                        offset=offset,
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
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, session, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "query": query,
                        "messages": [],
                        "results": [],
                        "matches": 0,
                        "has_more": False,
                        "excluded": True,
                        "freshness": int(time.time()),
                    }
                res = reader.search_messages(query, limit=limit, session=session)
                res = policy.filter_messages(res, session_meta_map=meta_map)
            else:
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
            policy = _get_privacy_policy()
            if policy.is_empty:
                meta_map: Dict[str, Dict[str, Any]] = {}
                res = reader.search_messages(query, limit=limit)
                has_more = len(res) == limit
                scanned = len(res)
            else:
                meta_map = _build_session_meta_map()
                fetch_limit = min(1000, max(int(limit) * 4, 100)) if limit > 0 else 20
                raw_res = reader.search_messages(query, limit=fetch_limit)
                filtered_all = policy.filter_messages(raw_res, session_meta_map=meta_map)
                res = filtered_all[:limit]
                has_more = len(filtered_all) > limit or len(raw_res) == fetch_limit
                scanned = len(raw_res)

            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "query": query,
                "results": res,
                "scanned": scanned,
                "matches": len(res),
                "has_more": has_more,
                "freshness": int(time.time()),
            }
            if include_index:
                idx_hits = multimodal_index.search(query, limit=limit).get("results", [])
                fav_hits = (
                    favorites_reader.search_favorites(query, limit=limit).get("favorites", [])
                    if favorites_reader.available()
                    else []
                )
                if not policy.is_empty:
                    def _idx_visible(hit: Mapping[str, Any]) -> bool:
                        meta = hit.get("metadata") if isinstance(hit.get("metadata"), Mapping) else {}
                        sess = str(hit.get("session") or meta.get("table") or "")
                        if sess and _is_session_excluded(policy, sess, meta_map):
                            return False
                        for wxid_key, name_key in (
                            ("sender_wxid", "sender"),
                            ("from_user", "from_name"),
                        ):
                            uid = str(meta.get(wxid_key) or "")
                            uname = str(meta.get(name_key) or "")
                            if (uid or uname) and _is_session_excluded(
                                policy, uid, meta_map, extra_display=uname
                            ):
                                return False
                            if uname and not uid:
                                uname_cf = uname.strip().casefold()
                                for entry in meta_map.values():
                                    if any(
                                        str(entry.get(k) or "").strip().casefold() == uname_cf
                                        for k in ("display_name", "remark", "nick_name", "alias")
                                    ):
                                        if _is_session_excluded(
                                            policy, str(entry.get("username") or ""), meta_map
                                        ):
                                            return False
                        return True

                    idx_hits = [h for h in idx_hits if _idx_visible(h)]
                    fav_hits = [f for f in fav_hits if _fav_visible(policy, f, meta_map)]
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
            decoded = unquote(contact)
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, decoded, meta_map):
                    return {"schema": "wechat.core.v1", "found": False, "excluded": True}
            built = dossier_builder.build(decoded)
            if not policy.is_empty and isinstance(built, dict):
                c_info = built.get("contact") if isinstance(built.get("contact"), Mapping) else {}
                c_uname = str(c_info.get("username") or "")
                if c_uname and _is_session_excluded(
                    policy,
                    c_uname,
                    meta_map,
                    extra_display=str(c_info.get("display_name") or ""),
                    extra_remark=str(c_info.get("remark") or ""),
                    extra_nick=str(c_info.get("nick_name") or ""),
                    extra_alias=str(c_info.get("alias") or ""),
                ):
                    return {"schema": "wechat.core.v1", "found": False, "excluded": True}
            return built
        return json.dumps(safe(_impl), ensure_ascii=False)

    @server.resource(
        "wechat-core://favorites",
        name="wechat_favorites",
        description="Recent parsed WeChat Favorites (links, files, notes, images, locations) without raw keys",
        mime_type="application/json",
    )
    def resource_favorites() -> str:
        def _impl() -> dict:
            return _filter_favorites_payload(favorites_reader.list_favorites(limit=50))
        return json.dumps(safe(_impl), ensure_ascii=False)

    @server.resource(
        "wechat-core://favorites/search/{query}",
        name="wechat_favorites_search",
        description="Search parsed WeChat Favorites by keyword",
        mime_type="application/json",
    )
    def resource_favorites_search(query: str) -> str:
        def _impl() -> dict:
            return _filter_favorites_payload(
                favorites_reader.search_favorites(unquote(query), limit=30)
            )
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
        policy = _get_privacy_policy()
        meta_map = _build_session_meta_map() if not policy.is_empty else {}
        if not policy.is_empty and _is_session_excluded(policy, contact, meta_map):
            return "Contact is excluded by privacy policy."
        dossier = safe(dossier_builder.build, contact, days=days)
        if dossier.get("schema") == "wechat.core.error.v1":
            return f"Could not build dossier for '{contact}': {dossier.get('message', '')}"
        if not policy.is_empty and isinstance(dossier, dict):
            c_info = dossier.get("contact") if isinstance(dossier.get("contact"), Mapping) else {}
            c_uname = str(c_info.get("username") or "")
            if c_uname and _is_session_excluded(policy, c_uname, meta_map):
                return "Contact is excluded by privacy policy."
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
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(
                    policy, target, meta_map, extra_display=group_name, is_group=True
                ):
                    return "Group is excluded by privacy policy."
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
