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

"""FastMCP server registering exactly 48 tools (38 Core + 10 legacy aliases) with safe error envelopes."""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Union
from urllib.parse import unquote

import mcp.types as mcp_types
from mcp.server.fastmcp import FastMCP

from wechat_mcp.config import (
    Config,
    WeChatConfigError,
    _read_config_file_strict,
    load_config,
    load_send_config_fallback,
    resolve_imported_archive_path,
)
from wechat_mcp.db.doc_parser import extract_document_text
from wechat_mcp.db.dossier import DossierBuilder, format_dossier_markdown
from wechat_mcp.db.embeddings import build_embedding_client
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.media import MediaManager, prepare_inline_image
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.open_loops import OpenLoopsTracker, format_open_loops_markdown
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.shards import md5_table
from wechat_mcp.db.timeline import TimelineReader, load_contact_tags
from wechat_mcp.importers.forward_zip import ImportedArchiveReader, import_forward_zip
from wechat_mcp.mcp.errors import redact_sensitive, safe_error
from wechat_mcp.mcp.push import install_event_push
from wechat_mcp.privacy import PrivacyPolicy, redact_message, redact_text
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.send import (
    SendAdapterConfig,
    resolve_outbound_ledger_path,
    send_text as _send_text,
)
from wechat_mcp.send_policy import SendSafetyPolicy
from wechat_mcp.watcher.recall import RecallArchive

logger = logging.getLogger("wechat_mcp.mcp.server")

# Authoritative required argument schema for all 48 FastMCP tools
TOOL_REQUIRED: Dict[str, List[str]] = {
    # 38 Core tools
    "wechat_core_health": [],
    "wechat_core_sessions": [],
    "wechat_core_stats": [],
    "wechat_core_sync_history": [],
    "wechat_core_contacts": [],
    "wechat_core_group_members": ["group"],
    "wechat_core_resolve_session": ["query"],
    "wechat_core_messages": ["session"],
    "wechat_core_context": ["session"],
    "wechat_core_unread": [],
    "wechat_core_dossier": ["contact"],
    "wechat_core_favorites": [],
    "wechat_core_timeline": [],
    "wechat_core_recalls": [],
    "wechat_core_recall_stats": [],
    "wechat_core_search": ["query", "session"],
    "wechat_core_search_all": ["query"],
    "wechat_core_import_zip": ["zip_path"],
    "wechat_core_imported_search": ["query"],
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
    core_only: Optional[bool] = None,
    outbound_ledger: Optional[OutboundLedger] = None,
    media_manager: Optional[MediaManager] = None,
    *,
    demo_mode: bool = False,
) -> FastMCP:
    """Create and configure the FastMCP server (48 tools by default, or 38 when core_only=True)."""
    if core_only is None:
        raw_core = os.environ.get("WECHAT_MCP_CORE_ONLY", "").strip().lower()
        resolved_core_only = raw_core in ("1", "true", "yes", "on")
    else:
        resolved_core_only = bool(core_only)

    server = FastMCP("wechat")

    reader_was_auto_created = reader is None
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

    auto_sync_core: Optional[Callable[[], Any]] = None
    core_refresh_syncer: Optional[Callable[[], Any]] = None
    explicit_syncer: Optional[Callable[[], Any]] = None
    if (
        reader_was_auto_created
        and not demo_mode
        and config is not None
        and getattr(config, "db_dir", None) is not None
        and getattr(config, "keys_file", None) is not None
        and config.db_dir.is_dir()
        and config.keys_file.is_file()
    ):
        from wechat_mcp.crypto.sync import SyncManager

        sync_manager = SyncManager(config)
        auto_sync_raw = os.environ.get("WECHAT_MCP_AUTO_SYNC", "1").strip().lower()
        auto_sync_enabled = auto_sync_raw not in ("0", "false", "off", "no")
        try:
            auto_sync_interval = max(
                0.0, float(os.environ.get("WECHAT_MCP_AUTO_SYNC_INTERVAL", "2.0"))
            )
        except ValueError:
            auto_sync_interval = 2.0

        def _release_reader_handles_win32() -> None:
            if sys.platform == "win32" and reader is not None:
                shards = getattr(reader, "shards", None)
                if shards is not None:
                    shards.close()

        def _explicit_syncer() -> Any:
            _release_reader_handles_win32()
            return sync_manager.sync_all(force=False, failure_cooldown_seconds=0.0)

        def _core_refresh_syncer() -> Any:
            _release_reader_handles_win32()
            return sync_manager.sync_core_if_stale(
                min_interval_seconds=0.0, force=False, failure_cooldown_seconds=0.0
            )

        explicit_syncer = _explicit_syncer
        core_refresh_syncer = _core_refresh_syncer
        if auto_sync_enabled:
            def _auto_sync_core() -> Any:
                _release_reader_handles_win32()
                return sync_manager.sync_core_if_stale(min_interval_seconds=auto_sync_interval)

            auto_sync_core = _auto_sync_core

    recall_dir = getattr(reader, "db_dir", None) or (config.decrypted_dir if config else None)
    if reader is None:
        reader = HistoryReader(
            recall_dir if recall_dir is not None else Path("decrypted"),
            syncer=explicit_syncer,
        )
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
            recall_archive = RecallArchive(recall_dir, reader=reader, create_if_missing=False)
        except Exception as e:
            logger.debug("RecallArchive auto-initialization note: %s", e)
            recall_archive = None

    base_data_dir = Path(recall_dir) if recall_dir is not None else Path("decrypted")
    favorites_reader = FavoritesReader(base_data_dir, reader=reader)
    multimodal_index = MultimodalIndex(base_data_dir)
    def _new_dossier_builder(policy: PrivacyPolicy) -> DossierBuilder:
        return DossierBuilder(
            reader,
            moments_reader=moments_reader,
            recall_archive=recall_archive,
            favorites_reader=favorites_reader,
            self_wxid=config.wxid if config else None,
            privacy_policy=policy,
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

    def safe(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Wrap method in safe error envelope to redact personal info and prevent crashes."""
        try:
            return method(*args, **kwargs)
        except Exception as error:
            return safe_error(error)

    def _ensure_fresh(refresh: bool = False) -> None:
        """Keep core DBs fresh automatically or via explicit refresh without failing reads."""
        if reader is None:
            return
        if refresh:
            if core_refresh_syncer is not None:
                core_refresh_syncer()
                if hasattr(reader, "invalidate_caches"):
                    reader.invalidate_caches()
                    return
            reader.refresh()
            return
        if auto_sync_core is not None:
            try:
                summary = auto_sync_core()
                if summary is not None and getattr(summary, "synced", 0) > 0:
                    if hasattr(reader, "invalidate_caches"):
                        reader.invalidate_caches()
                    else:
                        shards = getattr(reader, "shards", None)
                        if shards is not None:
                            shards.close()
                        sender_obj = getattr(reader, "sender", None)
                        if sender_obj is not None:
                            sender_obj.reload()
            except Exception as exc:
                logger.debug("Pre-query auto-sync skipped: %s", type(exc).__name__)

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

    def _list_all_chats(
        max_batches: int = 20, batch_size: int = 1000
    ) -> List[Mapping[str, Any]]:
        if not hasattr(reader, "list_chats"):
            return []
        chats: List[Mapping[str, Any]] = []
        offset = 0
        for _ in range(max_batches):
            try:
                batch = reader.list_chats(limit=batch_size, offset=offset)
            except TypeError:
                batch = reader.list_chats(limit=batch_size) if offset == 0 else []
            if not batch:
                break
            chats.extend(chat for chat in batch if isinstance(chat, Mapping))
            if len(batch) < batch_size:
                break
            offset += len(batch)
        return chats

    def _first_nonempty(*vals: Any) -> str:
        for val in vals:
            text = str(val or "").strip()
            if text:
                return text
        return ""

    def _merge_tags(*tag_sources: Any) -> List[str]:
        merged: List[str] = []
        for src in tag_sources:
            if isinstance(src, (list, tuple, set)):
                for item in src:
                    tag = str(item or "").strip()
                    if tag and tag not in merged:
                        merged.append(tag)
        return merged

    def _merge_meta_entry(
        existing: Dict[str, Any], incoming: Mapping[str, Any]
    ) -> Dict[str, Any]:
        """Merge missing metadata fields without overwriting populated values with blanks."""
        out = dict(existing)
        ex_uname = str(out.get("username") or "").strip()
        in_uname = str(incoming.get("username") or "").strip()
        if (not ex_uname or ex_uname.startswith("Msg_")) and in_uname and not in_uname.startswith("Msg_"):
            out["username"] = in_uname
        for field in ("remark", "nick_name", "alias", "display_name"):
            ex_val = str(out.get(field) or "").strip()
            in_val = str(incoming.get(field) or "").strip()
            if (not ex_val or ex_val.startswith("Msg_")) and in_val and not in_val.startswith("Msg_"):
                out[field] = in_val
        out["tags"] = _merge_tags(out.get("tags"), incoming.get("tags"))
        out["is_group"] = bool(out.get("is_group")) or bool(incoming.get("is_group"))
        return out

    def _build_session_meta_map(*, include_chats: bool = True) -> Dict[str, Dict[str, Any]]:
        """Build lookup map keyed by username and Msg_<md5> table without blank overwrites."""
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
        if include_chats:
            try:
                for chat in _list_all_chats():
                    uname = str(chat.get("username") or "").strip()
                    if uname:
                        chats_by_user[uname] = chat
            except Exception as exc:
                logger.debug("Session metadata list_chats warning: %s", exc)

        reverse_md5: Dict[str, str] = {}
        for uname in set(contact_cache) | set(tags_by_user) | set(chats_by_user):
            if uname and not uname.startswith("Msg_"):
                reverse_md5[md5_table(uname)] = uname

        msg_chat_by_canon: Dict[str, Mapping[str, Any]] = {}
        unmapped_msg_chats: List[str] = []
        for key, chat in chats_by_user.items():
            if key.startswith("Msg_"):
                canon = reverse_md5.get(key)
                if canon:
                    msg_chat_by_canon[canon] = chat
                else:
                    unmapped_msg_chats.append(key)

        canonical_users = sorted(
            u
            for u in (set(contact_cache) | set(tags_by_user) | set(chats_by_user))
            if u and not u.startswith("Msg_")
        )

        # Pass 1: build canonical non-Msg_ entries (plus unmapped standalone Msg_ entries).
        meta_map: Dict[str, Dict[str, Any]] = {}
        for uname in canonical_users:
            info = contact_cache.get(uname, {})
            chat = chats_by_user.get(uname, {})
            msg_chat = msg_chat_by_canon.get(uname, {})
            tbl = md5_table(uname)
            chat_disp = _first_nonempty(chat.get("display_name"))
            if chat_disp == tbl:
                chat_disp = ""
            msg_disp = _first_nonempty(msg_chat.get("display_name"))
            if msg_disp == tbl:
                msg_disp = ""
            remark = _first_nonempty(chat.get("remark"), info.get("remark"), msg_chat.get("remark"))
            nick_name = _first_nonempty(chat.get("nick_name"), info.get("nick_name"), msg_chat.get("nick_name"))
            alias = _first_nonempty(chat.get("alias"), info.get("alias"), msg_chat.get("alias"))
            display_name = _first_nonempty(chat_disp, remark, nick_name, alias, msg_disp, uname)
            tags = _merge_tags(chat.get("tags"), tags_by_user.get(uname), msg_chat.get("tags"))
            is_group = bool(chat.get("is_group") or msg_chat.get("is_group")) or uname.lower().endswith(
                ("@chatroom", "@im.chatroom")
            )
            meta_map[uname] = {
                "username": uname,
                "display_name": display_name,
                "remark": remark,
                "nick_name": nick_name,
                "alias": alias,
                "tags": tags,
                "is_group": is_group,
            }

        for msg_key in unmapped_msg_chats:
            chat = chats_by_user[msg_key]
            remark = _first_nonempty(chat.get("remark"))
            nick_name = _first_nonempty(chat.get("nick_name"))
            alias = _first_nonempty(chat.get("alias"))
            display_name = _first_nonempty(chat.get("display_name"), remark, nick_name, alias, msg_key)
            meta_map[msg_key] = {
                "username": msg_key,
                "display_name": display_name,
                "remark": remark,
                "nick_name": nick_name,
                "alias": alias,
                "tags": _merge_tags(chat.get("tags")),
                "is_group": bool(chat.get("is_group")),
            }

        # Pass 2: attach Msg_<md5> table aliases without ever clobbering richer canonical fields.
        for uname in canonical_users:
            tbl = md5_table(uname)
            canon_entry = meta_map[uname]
            if tbl in meta_map:
                meta_map[tbl] = _merge_meta_entry(meta_map[tbl], canon_entry)
            else:
                meta_map[tbl] = canon_entry
        return meta_map

    def _resolve_meta_matches_by_name(
        identifier: str, meta_map: Mapping[str, Mapping[str, Any]]
    ) -> List[Mapping[str, Any]]:
        ident = str(identifier or "").strip()
        if not ident:
            return []
        direct = meta_map.get(ident)
        if direct is not None:
            return [direct]
        ident_cf = ident.casefold()
        matches: List[Mapping[str, Any]] = []
        seen_users: set[str] = set()
        for entry in meta_map.values():
            uname = str(entry.get("username") or "").strip()
            if not uname or uname in seen_users:
                continue
            if any(
                str(entry.get(k) or "").strip().casefold() == ident_cf
                for k in ("username", "display_name", "remark", "nick_name", "alias")
            ):
                seen_users.add(uname)
                matches.append(entry)
        return matches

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

    def _is_target_excluded_with_name_fallback(
        policy: PrivacyPolicy,
        target: str,
        meta_map: Mapping[str, Mapping[str, Any]],
        *,
        extra_display: str = "",
        is_group: Optional[bool] = None,
    ) -> bool:
        if policy.is_empty:
            return False
        if _is_session_excluded(
            policy, target, meta_map, extra_display=extra_display, is_group=is_group
        ):
            return True
        if target not in meta_map:
            for entry in _resolve_meta_matches_by_name(target, meta_map):
                uname = str(entry.get("username") or "")
                if _is_session_excluded(policy, uname, meta_map, is_group=is_group):
                    return True
        return False

    def _filter_transform_paged_items(
        fetch_page: Callable[[int, int], List[Dict[str, Any]]],
        transform_fn: Callable[[Dict[str, Any]], Optional[Dict[str, Any]]],
        *,
        limit: int,
        offset: int,
        max_batch: int = 1000,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Collect, transform, and paginate bounded items across batched reader fetches."""
        eff_limit = max(1, min(int(limit), 1000))
        eff_offset = max(0, int(offset))
        need = eff_offset + eff_limit + 1
        cap = max(1, min(int(max_batch), 1000))
        batch_size = min(cap, max(eff_limit * 2, min(cap, 200)))
        scan_offset = 0
        kept: List[Dict[str, Any]] = []
        for _ in range(25):
            raw = fetch_page(batch_size, scan_offset)
            if not raw:
                break
            for item in raw:
                transformed = transform_fn(item)
                if transformed is not None:
                    kept.append(transformed)
                    if len(kept) >= need:
                        return kept[eff_offset : eff_offset + eff_limit], True
            if len(raw) < batch_size:
                break
            scan_offset += len(raw)
        page = kept[eff_offset : eff_offset + eff_limit]
        return page, len(kept) > eff_offset + eff_limit

    def _filter_paged_items(
        fetch_page: Callable[[int, int], List[Dict[str, Any]]],
        keep_fn: Callable[[Dict[str, Any]], bool],
        *,
        limit: int,
        offset: int,
        max_batch: int = 1000,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Collect bounded filtered page accurately across batched reader fetches."""
        return _filter_transform_paged_items(
            fetch_page,
            lambda item: item if keep_fn(item) else None,
            limit=limit,
            offset=offset,
            max_batch=max_batch,
        )

    def _fav_visible(
        policy: PrivacyPolicy,
        fav: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        chat_id = str(fav.get("chat") or "").strip()
        chat_name = str(fav.get("chat_name") or "").strip()
        from_user = str(fav.get("from_user") or "").strip()
        from_name = str(fav.get("from_name") or "").strip()
        if chat_id:
            if _is_session_excluded(policy, chat_id, meta_map, extra_display=chat_name):
                return False
        elif chat_name:
            if _is_target_excluded_with_name_fallback(policy, chat_name, meta_map):
                return False
        if from_user:
            if _is_session_excluded(
                policy, from_user, meta_map, extra_display=from_name, is_group=False
            ):
                return False
        elif from_name:
            if _is_target_excluded_with_name_fallback(
                policy, from_name, meta_map, is_group=False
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

    def _parse_offset_cursor(cursor: Optional[str], offset: int) -> int:
        if cursor and offset > 0:
            raise ValueError("Use either a snapshot cursor or offset, not both")
        parsed_offset = max(0, int(offset))
        if cursor is not None and cursor != "":
            if isinstance(cursor, int) and not isinstance(cursor, bool):
                parsed_offset = cursor
            elif isinstance(cursor, str):
                c_str = cursor.strip()
                if c_str.startswith("cursor_"):
                    c_str = c_str[7:]
                try:
                    parsed_offset = int(c_str)
                except ValueError as exc:
                    raise ValueError(f"Invalid cursor format: {cursor}") from exc
            else:
                raise ValueError(f"Invalid cursor type: {type(cursor).__name__}")
            if parsed_offset < 0:
                raise ValueError("Cursor offset must be non-negative")
        return parsed_offset

    def _apply_max_chars_budget(
        messages: List[Dict[str, Any]],
        max_chars: Optional[int],
        *,
        keep_tail: bool,
    ) -> tuple[List[Dict[str, Any]], bool, int]:
        if max_chars is None or max_chars <= 0 or not messages:
            return messages, False, 0
        budget = max(200, min(int(max_chars), 200_000))
        sizes = [
            len(json.dumps(m, ensure_ascii=False, separators=(",", ":")))
            for m in messages
        ]
        # Account roughly for JSON array commas/brackets.
        total_size = sum(sizes) + max(0, len(sizes) - 1) + 2
        if total_size <= budget:
            return messages, False, 0

        ordered_indices = (
            list(range(len(messages) - 1, -1, -1))
            if keep_tail
            else list(range(len(messages)))
        )
        kept_indices: List[int] = []
        used = 2
        for idx in ordered_indices:
            item_cost = sizes[idx] + (1 if kept_indices else 0)
            if not kept_indices:
                kept_indices.append(idx)
                used += sizes[idx]
            elif used + item_cost <= budget:
                kept_indices.append(idx)
                used += item_cost
            else:
                break

        if keep_tail:
            kept_indices.reverse()

        kept = [messages[i] for i in kept_indices]
        if len(kept) == 1 and used > budget:
            single = dict(kept[0])
            content = single.get("content")
            if isinstance(content, str) and content:
                overhead = used - len(json.dumps(content, ensure_ascii=False))
                avail = max(16, budget - overhead - 16)
                single["content"] = content[:avail] + "… [truncated]"
            kept = [single]
        omitted = len(messages) - len(kept)
        return kept, True, omitted

    def _search_reader(
        q_str: str,
        *,
        limit: int,
        offset: int = 0,
        session: Optional[str] = None,
        since_time: Optional[int] = None,
        until_time: Optional[int] = None,
        type_: Optional[int] = None,
        sender: Optional[str] = None,
        compact: bool = False,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Call reader.search_messages with supported Phase-A kwargs while preserving filters."""
        full_kw: Dict[str, Any] = {"limit": limit, "offset": offset}
        if session is not None:
            full_kw["session"] = session
        if since_time is not None:
            full_kw["since_time"] = since_time
        if until_time is not None:
            full_kw["until_time"] = until_time
        if type_ is not None:
            full_kw["type_"] = type_
        if sender is not None:
            full_kw["sender"] = sender
        if compact:
            full_kw["compact"] = True

        supports_offset = False
        call_kw: Dict[str, Any] = full_kw
        try:
            sig = inspect.signature(reader.search_messages)
            params = sig.parameters
            accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if accepts_var_kw:
                supports_offset = True
                call_kw = full_kw
            else:
                supports_offset = "offset" in params
                call_kw = {k: v for k, v in full_kw.items() if k in params}
        except (TypeError, ValueError):
            supports_offset = True
            call_kw = full_kw

        try:
            return list(reader.search_messages(q_str, **call_kw)), supports_offset
        except TypeError:
            base_kw: Dict[str, Any] = {"limit": limit}
            if session is not None:
                base_kw["session"] = session
            return list(reader.search_messages(q_str, **base_kw)), False

    def _run_privacy_filtered_search(
        q_str: str,
        *,
        eff_limit: int,
        parsed_offset: int,
        policy: PrivacyPolicy,
        meta_map: Mapping[str, Mapping[str, Any]],
        name_index: Mapping[str, List[Mapping[str, Any]]],
        session: Optional[str] = None,
        since_time: Optional[int] = None,
        until_time: Optional[int] = None,
        type_: Optional[int] = None,
        sender: Optional[str] = None,
        compact: bool = False,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Run privacy-aware paginated search, handling readers without offset support."""
        probe_limit = (
            min(1000, max((parsed_offset + eff_limit) * 4, 250))
            if parsed_offset == 0
            else min(1000, max((parsed_offset + eff_limit) * 2, 200))
        )
        first_raw, supports_offset = _search_reader(
            q_str,
            limit=probe_limit,
            offset=parsed_offset,
            session=session,
            since_time=since_time,
            until_time=until_time,
            type_=type_,
            sender=sender,
            compact=compact,
        )
        if not supports_offset:
            raw_res = first_raw
            filtered_all = [
                fm
                for fm in (
                    policy.filter_message(
                        m,
                        session_meta_map=meta_map,
                        _name_index=name_index,
                        query=q_str,
                    )
                    for m in raw_res
                )
                if fm is not None
            ]
            need_count = parsed_offset + eff_limit
            if (
                len(filtered_all) <= need_count
                and len(raw_res) == probe_limit
                and probe_limit < 1000
            ):
                raw_res, _ = _search_reader(
                    q_str,
                    limit=1000,
                    offset=0,
                    session=session,
                    since_time=since_time,
                    until_time=until_time,
                    type_=type_,
                    sender=sender,
                    compact=compact,
                )
                filtered_all = [
                    fm
                    for fm in (
                        policy.filter_message(
                            m,
                            session_meta_map=meta_map,
                            _name_index=name_index,
                            query=q_str,
                        )
                        for m in raw_res
                    )
                    if fm is not None
                ]
                has_more_uncapped = len(raw_res) == 1000
            else:
                has_more_uncapped = len(raw_res) == probe_limit and probe_limit == 1000
            page = filtered_all[parsed_offset : parsed_offset + eff_limit]
            return page, (len(filtered_all) > need_count or has_more_uncapped)

        if parsed_offset == 0:
            kept_first = [
                fm
                for fm in (
                    policy.filter_message(
                        m,
                        session_meta_map=meta_map,
                        _name_index=name_index,
                        query=q_str,
                    )
                    for m in first_raw
                )
                if fm is not None
            ]
            if len(kept_first) > eff_limit or len(first_raw) < probe_limit:
                return kept_first[:eff_limit], len(kept_first) > eff_limit

        return _filter_transform_paged_items(
            lambda lim, off: _search_reader(
                q_str,
                limit=lim,
                offset=off,
                session=session,
                since_time=since_time,
                until_time=until_time,
                type_=type_,
                sender=sender,
                compact=compact,
            )[0],
            lambda msg: policy.filter_message(
                msg,
                session_meta_map=meta_map,
                _name_index=name_index,
                query=q_str,
            ),
            limit=eff_limit,
            offset=parsed_offset,
        )

    # -----------------------------------------------------------------------
    # 38 Core Tools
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
            try:
                if resolve_imported_archive_path(config, ignore_env=demo_mode).is_file():
                    caps.append("imported_archive")
            except WeChatConfigError:
                pass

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
                    "staged": counts.get("staged", 0),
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
                    "staged": 0,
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
        limit: int = 100,
        offset: int = 0,
        refresh: bool = False,
        query: str = "",
        is_group: Optional[bool] = None,
        unread_only: bool = False,
        since: Optional[int] = None,
    ) -> dict:
        """Read existing all-account history sessions with optional filters; freshness is explicit."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
            filter_kw: Dict[str, Any] = {}
            if query:
                filter_kw["query"] = query
            if is_group is not None:
                filter_kw["is_group"] = is_group
            if unread_only:
                filter_kw["unread_only"] = True
            if since is not None:
                filter_kw["since_time"] = since

            eff_limit = max(1, min(int(limit), 1000))
            eff_offset = max(0, int(offset))
            policy = _get_privacy_policy()
            if policy.is_empty:
                fetch_lim = min(1000, eff_limit + 1)
                raw_sessions = reader.list_chats(limit=fetch_lim, offset=eff_offset, **filter_kw)
                has_more = len(raw_sessions) > eff_limit or (
                    eff_limit == 1000 and len(raw_sessions) == 1000
                )
                sessions = raw_sessions[:eff_limit]
            else:
                meta_map = _build_session_meta_map()
                name_index = policy.build_name_meta_index(meta_map)
                sessions, has_more = _filter_transform_paged_items(
                    lambda lim, off: reader.list_chats(limit=lim, offset=off, **filter_kw),
                    lambda sess: (
                        policy.sanitize_session(
                            sess, session_meta_map=meta_map, _name_index=name_index
                        )
                        if not _is_session_excluded(
                            policy,
                            str(sess.get("username") or ""),
                            meta_map,
                            extra_display=str(sess.get("display_name") or ""),
                            extra_remark=str(sess.get("remark") or ""),
                            extra_nick=str(sess.get("nick_name") or ""),
                            extra_alias=str(sess.get("alias") or ""),
                            extra_tags=sess.get("tags"),
                            is_group=sess.get("is_group")
                            if isinstance(sess.get("is_group"), bool)
                            else None,
                        )
                        else None
                    ),
                    limit=eff_limit,
                    offset=eff_offset,
                )
            return {
                "schema": "wechat.core.v1",
                "sessions": sessions,
                "total": len(sessions),
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": has_more,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_stats(refresh: bool = False) -> dict:
        """Count stored sessions/messages and their time span across all existing shards."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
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
            res = reader.refresh()
            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "status": "synced",
                "refresh_performed": True,
                "native_send_performed": False,
                "event_cursor_advanced": False,
                "timestamp": int(time.time()),
            }
            if isinstance(res, Mapping) and isinstance(res.get("sync_summary"), Mapping):
                payload["sync_summary"] = dict(res["sync_summary"])
            return payload
        return safe(_impl)

    @server.tool()
    def wechat_core_contacts(
        query: str = "", limit: int = 50, refresh: bool = False, offset: int = 0
    ) -> dict:
        """Search the existing local contact directory literally."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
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
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            if policy.is_empty:
                return reader.get_group_members(group, limit=limit, offset=offset)

            meta_map = _build_session_meta_map()
            eff_limit = max(1, min(int(limit), 1000))
            eff_offset = max(0, int(offset))
            if _is_target_excluded_with_name_fallback(policy, group, meta_map, is_group=True):
                return {
                    "schema": "wechat.core.v1",
                    "group": group,
                    "owner": "",
                    "members": [],
                    "count": 0,
                    "total": 0,
                    "unresolved_count": 0,
                    "offset": eff_offset,
                    "limit": eff_limit,
                    "has_more": False,
                    "excluded": True,
                    "freshness": int(time.time()),
                }

            all_members: List[Dict[str, Any]] = []
            owner = ""
            schema = "wechat.core.v1"
            scan_offset = 0
            batch_size = 1000
            for batch_idx in range(20):
                try:
                    res = reader.get_group_members(group, limit=batch_size, offset=scan_offset)
                except TypeError:
                    res = reader.get_group_members(group, limit=batch_size) if batch_idx == 0 else {}
                if not isinstance(res, Mapping):
                    break
                if batch_idx == 0:
                    owner = str(res.get("owner") or "")
                    schema = str(res.get("schema") or "wechat.core.v1")
                batch = res.get("members") or []
                if not batch:
                    break
                all_members.extend(dict(m) for m in batch if isinstance(m, Mapping))
                raw_total = int(res.get("total") or len(all_members))
                scan_offset += len(batch)
                if len(batch) < batch_size or scan_offset >= raw_total or batch_idx == 0 and res.get("offset") is None:
                    break

            visible_members = [
                m
                for m in all_members
                if not _is_session_excluded(
                    policy,
                    str(m.get("username") or ""),
                    meta_map,
                    extra_display=str(m.get("display_name") or ""),
                    extra_remark=str(m.get("remark") or ""),
                    extra_nick=str(m.get("nick_name") or ""),
                    extra_alias=str(m.get("alias") or ""),
                    extra_tags=m.get("tags"),
                    is_group=False,
                )
            ]
            if owner and _is_session_excluded(policy, owner, meta_map, is_group=False):
                owner = ""
            page_members = visible_members[eff_offset : eff_offset + eff_limit]
            total_visible = len(visible_members)
            unresolved_visible = sum(
                1 for m in visible_members if not str(m.get("username") or "").strip()
            )
            return {
                "schema": schema,
                "group": group,
                "owner": owner,
                "members": page_members,
                "count": len(page_members),
                "total": total_visible,
                "unresolved_count": unresolved_visible,
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": (eff_offset + len(page_members)) < total_visible,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_resolve_session(
        query: str,
        limit: int = 10,
        refresh: bool = False,
    ) -> dict:
        """Resolve a fuzzy name, remark, alias, or wxid into ranked session candidates with ambiguity detection."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
            eff_limit = max(1, min(int(limit), 100))
            needle_l = (query or "").strip().lower()
            policy = _get_privacy_policy()
            if policy.is_empty:
                res = dict(reader.resolve_session(query, limit=eff_limit))
            else:
                meta_map = _build_session_meta_map()
                fetch_lim = min(100, max(eff_limit * 4, 20))
                raw_res = reader.resolve_session(query, limit=fetch_lim)
                raw_cands = list(raw_res.get("candidates") or [])
                visible_cands = [
                    dict(c)
                    for c in raw_cands
                    if isinstance(c, Mapping)
                    and not _is_session_excluded(
                        policy,
                        str(c.get("username") or c.get("session") or ""),
                        meta_map,
                        extra_display=str(c.get("display_name") or ""),
                        extra_remark=str(c.get("remark") or ""),
                        extra_nick=str(c.get("nick_name") or ""),
                        extra_alias=str(c.get("alias") or ""),
                        is_group=c.get("is_group") if isinstance(c.get("is_group"), bool) else None,
                    )
                ][:eff_limit]
                if not visible_cands:
                    res = {
                        "query": query,
                        "found": False,
                        "ambiguous": False,
                        "session": None,
                        "display_name": None,
                        "is_group": False,
                        "candidates": [],
                    }
                else:
                    first = visible_cands[0]
                    first_uname = str(first.get("username") or "").lower()
                    first_alias = str(first.get("alias") or "").lower()
                    if len(visible_cands) == 1 or first_uname == needle_l or (first_alias and first_alias == needle_l):
                        ambiguous = False
                    else:
                        ambiguous = first.get("match_type") == visible_cands[1].get("match_type")
                    winner = None if ambiguous else first
                    res = {
                        "query": query,
                        "found": True,
                        "ambiguous": ambiguous,
                        "session": winner.get("username") if winner else None,
                        "display_name": winner.get("display_name") if winner else None,
                        "is_group": bool(winner.get("is_group")) if winner else False,
                        "candidates": visible_cands,
                    }
            return {
                "schema": "wechat.core.v1",
                **res,
                "freshness": int(time.time()),
            }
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
        order: str = "asc",
        latest: bool = False,
        compact: bool = False,
        sender: Optional[str] = None,
        max_chars: Optional[int] = None,
    ) -> dict:
        """Page one session's bounded snapshot (use latest=True, compact=True for concise agent reads)."""
        def _impl() -> dict:
            if order not in ("asc", "desc"):
                raise ValueError(f"Invalid order: {order!r}; expected 'asc' or 'desc'")
            parsed_offset = _parse_offset_cursor(cursor, offset)
            eff_limit = max(1, min(int(limit), 1000))

            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            meta_map: Dict[str, Dict[str, Any]] = {}
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, session, meta_map) or (
                    sender
                    and _is_target_excluded_with_name_fallback(
                        policy, sender, meta_map, is_group=False
                    )
                ):
                    return {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "messages": [],
                        "total": 0,
                        "count": 0,
                        "offset": parsed_offset,
                        "limit": eff_limit,
                        "has_more": False,
                        "next_cursor": None,
                        "excluded": True,
                        "meta": {"excluded": True},
                        "freshness": int(time.time()),
                    }

            base_kwargs: Dict[str, Any] = {"since_time": since or None}
            if until is not None:
                base_kwargs["until_time"] = until
            if order != "asc":
                base_kwargs["order"] = order
            if latest:
                base_kwargs["latest"] = True
            if compact:
                base_kwargs["compact"] = True
            if sender is not None:
                base_kwargs["sender"] = sender

            total_is_exact = True
            if policy.is_empty:
                res = reader.get_messages(
                    session, limit=eff_limit, offset=parsed_offset, **base_kwargs
                )
                messages = list(res.get("messages") or [])
                raw_count = int(res.get("count", len(messages)))
                visible_total = int(res.get("total", raw_count))
                if latest:
                    has_more = visible_total > raw_count
                    next_cursor = None
                else:
                    has_more = (parsed_offset + raw_count) < visible_total or (
                        visible_total == 0 and raw_count == eff_limit
                    )
                    next_cursor = f"cursor_{parsed_offset + eff_limit}" if has_more else None
            else:
                name_index = policy.build_name_meta_index(meta_map)
                if latest:
                    fetch_lim = min(1000, max(eff_limit * 4, eff_limit + 100, 200))
                    res = reader.get_messages(
                        session, limit=fetch_lim, offset=0, **base_kwargs
                    )
                    raw_messages = list(res.get("messages") or [])
                    raw_total = int(res.get("total", len(raw_messages)))
                    filtered = [
                        fm
                        for fm in (
                            policy.filter_message(m, session_meta_map=meta_map, _name_index=name_index)
                            for m in raw_messages
                        )
                        if fm is not None
                    ]
                    messages = (
                        filtered[-eff_limit:]
                        if order == "asc"
                        else filtered[:eff_limit]
                    )
                    has_more = len(filtered) > eff_limit or raw_total > len(raw_messages)
                    next_cursor = None
                    visible_total = len(filtered)
                    total_is_exact = raw_total <= len(raw_messages)
                else:
                    def _fetch_msg_page(lim: int, off: int) -> List[Dict[str, Any]]:
                        page_res = reader.get_messages(
                            session, limit=lim, offset=off, **base_kwargs
                        )
                        return list(page_res.get("messages") or [])

                    messages, has_more = _filter_transform_paged_items(
                        _fetch_msg_page,
                        lambda m: policy.filter_message(
                            m, session_meta_map=meta_map, _name_index=name_index
                        ),
                        limit=eff_limit,
                        offset=parsed_offset,
                    )
                    visible_total = parsed_offset + len(messages)
                    total_is_exact = not has_more
                    next_cursor = f"cursor_{parsed_offset + len(messages)}" if has_more else None

            messages, truncated, omitted_count = _apply_max_chars_budget(
                messages, max_chars, keep_tail=(latest and order == "asc")
            )

            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "session": session,
                "messages": messages,
                "total": visible_total,
                "count": len(messages),
                "offset": parsed_offset,
                "limit": eff_limit,
                "has_more": has_more,
                "next_cursor": next_cursor,
                "freshness": int(time.time()),
            }
            if not total_is_exact:
                payload["total_is_exact"] = False
            if truncated:
                payload["truncated"] = True
                payload["omitted_count"] = omitted_count
            return payload
        return safe(_impl)

    @server.tool()
    def wechat_core_context(
        session: str,
        server_id: Optional[int] = None,
        around_time: Optional[int] = None,
        before: int = 10,
        after: int = 10,
        compact: bool = True,
        refresh: bool = False,
    ) -> dict:
        """Fetch chronological messages immediately before and after a server_id or timestamp anchor."""
        def _impl() -> dict:
            if server_id is None and around_time is None:
                raise ValueError("Provide either server_id or around_time")
            eff_before = max(0, min(int(before), 100))
            eff_after = max(0, min(int(after), 100))
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            meta_map: Dict[str, Dict[str, Any]] = {}
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, session, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "found": False,
                        "messages": [],
                        "count": 0,
                        "before_count": 0,
                        "after_count": 0,
                        "anchor_index": None,
                        "excluded": True,
                        "freshness": int(time.time()),
                    }
            res = dict(
                reader.get_context(
                    session,
                    server_id=server_id,
                    around_time=around_time,
                    before=eff_before,
                    after=eff_after,
                    compact=compact,
                )
            )
            messages = list(res.get("messages") or [])
            if not policy.is_empty and messages:
                messages = policy.filter_messages(messages, session_meta_map=meta_map)
            anchor_index: Optional[int] = None
            for idx, msg in enumerate(messages):
                if isinstance(msg, Mapping) and (
                    msg.get("is_anchor") is True
                    or (
                        res.get("anchor_server_id") is not None
                        and msg.get("server_id") == res.get("anchor_server_id")
                    )
                ):
                    anchor_index = idx
                    break
            res["messages"] = messages
            res["count"] = len(messages)
            res["anchor_index"] = anchor_index
            if not policy.is_empty:
                if anchor_index is None:
                    res["before_count"] = 0
                    res["after_count"] = 0
                    if server_id is not None:
                        res["found"] = False
                else:
                    res["before_count"] = anchor_index
                    res["after_count"] = len(messages) - anchor_index - 1
            return {
                "schema": "wechat.core.v1",
                **res,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_unread(
        limit: int = 20,
        preview_messages: int = 3,
        compact: bool = True,
        include_groups: bool = True,
        refresh: bool = False,
    ) -> dict:
        """Summarize unread sessions with optional compact previews of the latest messages in one call."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
            eff_limit = max(1, min(int(limit), 100))
            eff_preview = max(0, min(int(preview_messages), 10))
            group_filter = None if include_groups else False
            policy = _get_privacy_policy()
            meta_map: Dict[str, Dict[str, Any]] = {}

            if policy.is_empty:
                raw_chats = reader.list_chats(
                    limit=eff_limit + 1,
                    offset=0,
                    unread_only=True,
                    is_group=group_filter,
                )
                has_more = len(raw_chats) > eff_limit
                chats = raw_chats[:eff_limit]
            else:
                meta_map = _build_session_meta_map()
                name_index = policy.build_name_meta_index(meta_map)
                chats, has_more = _filter_transform_paged_items(
                    lambda lim, off: reader.list_chats(
                        limit=lim,
                        offset=off,
                        unread_only=True,
                        is_group=group_filter,
                    ),
                    lambda sess: (
                        policy.sanitize_session(
                            sess, session_meta_map=meta_map, _name_index=name_index
                        )
                        if not _is_session_excluded(
                            policy,
                            str(sess.get("username") or ""),
                            meta_map,
                            extra_display=str(sess.get("display_name") or ""),
                            extra_remark=str(sess.get("remark") or ""),
                            extra_nick=str(sess.get("nick_name") or ""),
                            extra_alias=str(sess.get("alias") or ""),
                            extra_tags=sess.get("tags"),
                            is_group=sess.get("is_group")
                            if isinstance(sess.get("is_group"), bool)
                            else None,
                        )
                        else None
                    ),
                    limit=eff_limit,
                    offset=0,
                )

            enriched: List[Dict[str, Any]] = []
            for sess in chats:
                item = dict(sess)
                uname = str(item.get("username") or "")
                if eff_preview > 0 and uname:
                    try:
                        mres = reader.get_messages(
                            uname, limit=eff_preview, latest=True, compact=compact
                        )
                    except TypeError:
                        mres = reader.get_messages(uname, limit=eff_preview)
                    recent = list(mres.get("messages") or []) if isinstance(mres, Mapping) else []
                    if not policy.is_empty and recent:
                        recent = policy.filter_messages(recent, session_meta_map=meta_map)
                    item["recent_messages"] = recent
                enriched.append(item)

            return {
                "schema": "wechat.core.v1",
                "unread_sessions": enriched,
                "total_unread_sessions": len(enriched),
                "total_unread_messages": sum(int(s.get("unread_count") or 0) for s in enriched),
                "has_more": has_more,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_dossier(
        contact: str,
        days: int = 90,
        max_messages: int = 100,
        format: str = "markdown",
        refresh: bool = False,
    ) -> dict:
        """Build an offline pre-meeting contact dossier across DMs, shared groups, Moments, recalls, and Favorites."""
        def _impl() -> dict:
            if format not in ("markdown", "json"):
                raise ValueError(f"Invalid format: {format!r}; expected 'markdown' or 'json'")
            eff_days = max(0, min(int(days), 3650))
            eff_max = max(1, min(int(max_messages), 500))
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            meta_map: Dict[str, Dict[str, Any]] = {}
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_target_excluded_with_name_fallback(
                    policy, contact, meta_map, is_group=False
                ):
                    return {
                        "schema": "wechat.core.v1",
                        "found": False,
                        "excluded": True,
                        "format": format,
                        "freshness": int(time.time()),
                    }
            builder = _new_dossier_builder(policy)
            built = builder.build(contact, days=eff_days, max_messages=eff_max)
            if not policy.is_empty and isinstance(built, dict):
                built = _filter_dossier_payload(policy, built, meta_map)
                if built.get("excluded"):
                    return {
                        "schema": "wechat.core.v1",
                        "found": False,
                        "excluded": True,
                        "format": format,
                        "freshness": int(time.time()),
                    }
            if format == "markdown":
                return {
                    "schema": "wechat.core.v1",
                    "found": bool(built.get("found")),
                    "contact": built.get("contact"),
                    "candidates": built.get("candidates", []),
                    "format": "markdown",
                    "markdown": format_dossier_markdown(built),
                    "freshness": int(time.time()),
                }
            return {
                "schema": "wechat.core.v1",
                "format": "json",
                **built,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_favorites(
        query: Optional[str] = None,
        fav_type: Optional[str] = None,
        tag: Optional[str] = None,
        limit: int = 20,
        offset: int = 0,
        refresh: bool = False,
    ) -> dict:
        """List or search parsed WeChat Favorites (links, files, notes, images, locations) with privacy filtering."""
        def _impl() -> dict:
            if refresh:
                reader.refresh()
            eff_limit = max(1, min(int(limit), 200))
            eff_offset = max(0, int(offset))
            if not favorites_reader.available():
                return {
                    "schema": "wechat.core.v1",
                    "available": False,
                    "query": query,
                    "favorites": [],
                    "total": 0,
                    "limit": eff_limit,
                    "offset": eff_offset,
                    "has_more": False,
                    "freshness": int(time.time()),
                }

            raw_total_box: Dict[str, Optional[int]] = {"total": None}

            def _fetch(lim: int, off: int) -> List[Dict[str, Any]]:
                if query and query.strip():
                    raw = favorites_reader.search_favorites(
                        query, limit=lim, offset=off, type_filter=fav_type, tag=tag
                    )
                else:
                    raw = favorites_reader.list_favorites(
                        limit=lim, offset=off, type_filter=fav_type, tag=tag
                    )
                if isinstance(raw, Mapping):
                    if raw.get("total") is not None and raw_total_box["total"] is None:
                        raw_total_box["total"] = int(raw["total"])
                    return list(raw.get("favorites") or [])
                return []

            policy = _get_privacy_policy()
            if policy.is_empty:
                fetched = _fetch(eff_limit + 1, eff_offset)
                has_more = len(fetched) > eff_limit
                favs = fetched[:eff_limit]
                total_out = (
                    raw_total_box["total"]
                    if raw_total_box["total"] is not None
                    else len(favs)
                )
            else:
                meta_map = _build_session_meta_map()
                favs, has_more = _filter_paged_items(
                    _fetch,
                    lambda item: _fav_visible(policy, item, meta_map),
                    limit=eff_limit,
                    offset=eff_offset,
                    max_batch=500,
                )
                total_out = len(favs)
            return {
                "schema": "wechat.core.v1",
                "available": True,
                "query": query,
                "favorites": favs,
                "count": len(favs),
                "total": total_out,
                "limit": eff_limit,
                "offset": eff_offset,
                "has_more": has_more,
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
            _ensure_fresh(refresh)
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

    def _is_recall_visible(
        policy: PrivacyPolicy,
        rec: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        if policy.is_empty:
            return True
        rec_chat = str(
            rec.get("chatroom") or rec.get("chatroom_id") or rec.get("session") or ""
        ).strip()
        if rec_chat and _is_target_excluded_with_name_fallback(policy, rec_chat, meta_map):
            return False
        sender_wxid = str(rec.get("sender_wxid") or "").strip()
        sender_name = str(rec.get("sender") or rec.get("sender_name") or "").strip()
        if (sender_wxid or sender_name) and _is_session_excluded(
            policy,
            sender_wxid,
            meta_map,
            extra_display=sender_name,
            is_group=False,
        ):
            return False
        if not sender_wxid and sender_name:
            for entry in _resolve_meta_matches_by_name(sender_name, meta_map):
                if _is_session_excluded(
                    policy, str(entry.get("username") or ""), meta_map, is_group=False
                ):
                    return False
        return True

    @server.tool()
    def wechat_core_recalls(
        session: Optional[str] = None,
        since: Optional[int] = None,
        limit: int = 50,
        offset: int = 0,
        refresh: bool = True,
        compact: bool = True,
    ) -> dict:
        """List withdrawn messages with the body kept; refresh syncs first (60 s cache)."""
        def _impl() -> dict:
            recalls_list: List[Dict[str, Any]] = []
            policy = _get_privacy_policy()

            def _fetch_recalls(lim: int, off: int) -> List[Dict[str, Any]]:
                if compact:
                    try:
                        return recall_archive.list_recalls(
                            limit=lim, chatroom=session, since=since, offset=off, compact=True
                        )
                    except TypeError:
                        pass
                return recall_archive.list_recalls(
                    limit=lim, chatroom=session, since=since, offset=off
                )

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
                    recalls_list = _fetch_recalls(limit, offset)
                else:
                    name_index = policy.build_name_meta_index(meta_map)

                    def _transform_recall(rec: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
                        if not _is_recall_visible(policy, rec, meta_map):
                            return None
                        return policy.filter_message(
                            rec, session_meta_map=meta_map, _name_index=name_index
                        )

                    recalls_list, _ = _filter_transform_paged_items(
                        _fetch_recalls,
                        _transform_recall,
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
        offset: int = 0,
        type_: Optional[int] = None,
        sender: Optional[str] = None,
        compact: bool = False,
    ) -> dict:
        """Search decoded text/app-message content in a bounded session window."""
        def _impl() -> dict:
            parsed_offset = _parse_offset_cursor(cursor, offset)
            eff_limit = max(1, min(int(limit), 1000))
            if not query or not query.strip():
                empty_payload: Dict[str, Any] = {
                    "schema": "wechat.core.v1",
                    "session": session,
                    "query": query,
                    "results": [],
                    "matches": 0,
                    "offset": parsed_offset,
                    "has_more": False,
                    "next_cursor": None,
                }
                if not compact:
                    empty_payload["messages"] = []
                return empty_payload
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            since_val = since or None
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_session_excluded(policy, session, meta_map):
                    excl_payload: Dict[str, Any] = {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "query": query,
                        "results": [],
                        "matches": 0,
                        "offset": parsed_offset,
                        "has_more": False,
                        "next_cursor": None,
                        "excluded": True,
                        "freshness": int(time.time()),
                    }
                    if not compact:
                        excl_payload["messages"] = []
                    return excl_payload

                name_index = policy.build_name_meta_index(meta_map)
                if sender and policy._is_person_excluded("", sender, meta_map, name_index):
                    excl_payload = {
                        "schema": "wechat.core.v1",
                        "session": session,
                        "query": query,
                        "results": [],
                        "matches": 0,
                        "offset": parsed_offset,
                        "has_more": False,
                        "next_cursor": None,
                        "excluded": True,
                        "freshness": int(time.time()),
                    }
                    if not compact:
                        excl_payload["messages"] = []
                    return excl_payload

                res, has_more = _run_privacy_filtered_search(
                    query,
                    eff_limit=eff_limit,
                    parsed_offset=parsed_offset,
                    policy=policy,
                    meta_map=meta_map,
                    name_index=name_index,
                    session=session,
                    since_time=since_val,
                    until_time=until,
                    type_=type_,
                    sender=sender,
                    compact=compact,
                )
            else:
                fetch_lim = min(1000, eff_limit + 1)
                raw, supported = _search_reader(
                    query,
                    limit=fetch_lim,
                    offset=parsed_offset,
                    session=session,
                    since_time=since_val,
                    until_time=until,
                    type_=type_,
                    sender=sender,
                    compact=compact,
                )
                if not supported and parsed_offset > 0:
                    need_lim = min(1000, parsed_offset + eff_limit + 1)
                    if need_lim > fetch_lim:
                        raw, _ = _search_reader(
                            query,
                            limit=need_lim,
                            offset=0,
                            session=session,
                            since_time=since_val,
                            until_time=until,
                            type_=type_,
                            sender=sender,
                            compact=compact,
                        )
                    res = raw[parsed_offset : parsed_offset + eff_limit]
                    has_more = len(raw) > parsed_offset + eff_limit or (
                        need_lim == 1000 and len(raw) == 1000
                    )
                else:
                    has_more = len(raw) > eff_limit or (eff_limit == 1000 and len(raw) == 1000)
                    res = raw[:eff_limit]

            out_payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "session": session,
                "query": query,
                "results": res,
                "matches": len(res),
                "offset": parsed_offset,
                "has_more": has_more,
                "next_cursor": f"cursor_{parsed_offset + len(res)}" if has_more else None,
                "freshness": int(time.time()),
            }
            if not compact:
                out_payload["messages"] = res
            return out_payload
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
        offset: int = 0,
        type_: Optional[int] = None,
        sender: Optional[str] = None,
        compact: bool = False,
        semantic: bool = False,
    ) -> dict:
        """Search decoded text/XML across authorized history; optionally include Favorites & lexical/hybrid index."""
        def _impl() -> dict:
            parsed_offset = _parse_offset_cursor(cursor, offset)
            eff_limit = max(1, min(int(limit), 1000))
            if not query or not query.strip():
                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "results": [],
                    "scanned": 0,
                    "matches": 0,
                    "offset": parsed_offset,
                    "has_more": False,
                    "next_cursor": None,
                }
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            since_val = since or None
            if policy.is_empty:
                meta_map: Dict[str, Dict[str, Any]] = {}
                fetch_lim = min(1000, eff_limit + 1)
                raw, supported = _search_reader(
                    query,
                    limit=fetch_lim,
                    offset=parsed_offset,
                    since_time=since_val,
                    until_time=until,
                    type_=type_,
                    sender=sender,
                    compact=compact,
                )
                if not supported and parsed_offset > 0:
                    need_lim = min(1000, parsed_offset + eff_limit + 1)
                    if need_lim > fetch_lim:
                        raw, _ = _search_reader(
                            query,
                            limit=need_lim,
                            offset=0,
                            since_time=since_val,
                            until_time=until,
                            type_=type_,
                            sender=sender,
                            compact=compact,
                        )
                    res = raw[parsed_offset : parsed_offset + eff_limit]
                    has_more = len(raw) > parsed_offset + eff_limit or (
                        need_lim == 1000 and len(raw) == 1000
                    )
                else:
                    has_more = len(raw) > eff_limit or (eff_limit == 1000 and len(raw) == 1000)
                    res = raw[:eff_limit]
                scanned = len(res)
            else:
                meta_map = _build_session_meta_map()
                name_index = policy.build_name_meta_index(meta_map)
                if sender and policy._is_person_excluded("", sender, meta_map, name_index):
                    res, has_more = [], False
                else:
                    res, has_more = _run_privacy_filtered_search(
                        query,
                        eff_limit=eff_limit,
                        parsed_offset=parsed_offset,
                        policy=policy,
                        meta_map=meta_map,
                        name_index=name_index,
                        session=None,
                        since_time=since_val,
                        until_time=until,
                        type_=type_,
                        sender=sender,
                        compact=compact,
                    )
                scanned = len(res)

            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "query": query,
                "results": res,
                "scanned": scanned,
                "matches": len(res),
                "offset": parsed_offset,
                "has_more": has_more,
                "next_cursor": f"cursor_{parsed_offset + len(res)}" if has_more else None,
                "freshness": int(time.time()),
            }
            if include_index or semantic:
                embed_client = build_embedding_client(config) if semantic else None

                def _run_idx_query(lim: int, off: int) -> Dict[str, Any]:
                    if semantic:
                        return multimodal_index.search_hybrid(
                            query,
                            client=embed_client,
                            mode="hybrid",
                            limit=lim,
                            offset=off,
                        )
                    return multimodal_index.search(query, limit=lim, offset=off)

                if policy.is_empty:
                    idx_res = _run_idx_query(eff_limit, 0)
                    idx_hits = idx_res.get("results", [])
                    fav_hits = (
                        favorites_reader.search_favorites(query, limit=eff_limit).get("favorites", [])
                        if favorites_reader.available()
                        else []
                    )
                else:
                    idx_name_index = policy.build_name_meta_index(meta_map)

                    def _idx_visible(hit: Mapping[str, Any]) -> bool:
                        if policy.is_index_hit_excluded(
                            hit, meta_map, _name_index=idx_name_index
                        ):
                            return False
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
                                policy, uid, meta_map, extra_display=uname, is_group=False
                            ):
                                return False
                            if uname and not uid:
                                for entry in _resolve_meta_matches_by_name(uname, meta_map):
                                    if _is_session_excluded(
                                        policy, str(entry.get("username") or ""), meta_map
                                    ):
                                        return False
                        return True

                    idx_mode_seen: List[str] = []

                    def _fetch_idx_page(lim: int, off: int) -> List[Dict[str, Any]]:
                        try:
                            res_page = _run_idx_query(lim, off)
                        except TypeError:
                            if off > 0:
                                return []
                            res_page = _run_idx_query(lim, 0)
                        if isinstance(res_page, dict) and res_page.get("mode"):
                            idx_mode_seen.append(str(res_page["mode"]))
                        return list(res_page.get("results", []))

                    def _fetch_fav_page(lim: int, off: int) -> List[Dict[str, Any]]:
                        if not favorites_reader.available():
                            return []
                        try:
                            return list(
                                favorites_reader.search_favorites(query, limit=lim, offset=off).get(
                                    "favorites", []
                                )
                            )
                        except TypeError:
                            if off > 0:
                                return []
                            return list(
                                favorites_reader.search_favorites(query, limit=lim).get(
                                    "favorites", []
                                )
                            )

                    idx_hits, _ = _filter_paged_items(
                        _fetch_idx_page,
                        _idx_visible,
                        limit=eff_limit,
                        offset=0,
                        max_batch=200,
                    )
                    idx_res = {"mode": idx_mode_seen[0] if idx_mode_seen else ("hybrid" if semantic else "lexical")}
                    fav_hits, _ = (
                        _filter_paged_items(
                            _fetch_fav_page,
                            lambda f: _fav_visible(policy, f, meta_map),
                            limit=eff_limit,
                            offset=0,
                            max_batch=500,
                        )
                        if favorites_reader.available()
                        else ([], False)
                    )
                payload["index_results"] = idx_hits
                payload["index_matches"] = len(idx_hits)
                if semantic:
                    payload["index_mode"] = idx_res.get("mode", "lexical")
                payload["favorite_results"] = fav_hits
                payload["favorite_matches"] = len(fav_hits)
            return payload
        return safe(_impl)

    def _resolve_imported_paths() -> tuple[Path, Path]:
        archive_db = resolve_imported_archive_path(config, ignore_env=demo_mode)
        return archive_db, archive_db.parent / "media"

    def _imported_hit_visible(
        policy: PrivacyPolicy,
        hit: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        sess_val = str(hit.get("session") or "").strip()
        if sess_val and _is_target_excluded_with_name_fallback(policy, sess_val, meta_map):
            return False
        sender_val = str(hit.get("sender") or "").strip()
        if sender_val and _is_target_excluded_with_name_fallback(
            policy, sender_val, meta_map, is_group=False
        ):
            return False
        return True

    def _sanitize_imported_hit_redacted(
        hit: Mapping[str, Any],
        query_tokens: List[str],
    ) -> Optional[Dict[str, Any]]:
        clean_hit, _ = redact_message(dict(hit))
        for fld in ("sender", "source_file"):
            if isinstance(clean_hit.get(fld), str) and clean_hit[fld]:
                clean_hit[fld] = redact_sensitive(redact_text(clean_hit[fld])[0])
        raw_atts = clean_hit.get("attachments")
        if isinstance(raw_atts, list):
            safe_atts: List[Dict[str, Any]] = []
            for att in raw_atts:
                if not isinstance(att, Mapping):
                    continue
                att_copy = {k: v for k, v in att.items() if k != "extracted_path"}
                for att_fld in ("name", "zip_entry", "ref"):
                    if isinstance(att_copy.get(att_fld), str) and att_copy[att_fld]:
                        att_copy[att_fld] = redact_sensitive(redact_text(att_copy[att_fld])[0])
                safe_atts.append(att_copy)
            clean_hit["attachments"] = safe_atts

        if query_tokens:
            haystack = f"{clean_hit.get('sender') or ''}\n{clean_hit.get('body') or ''}".casefold()
            if not all(tok in haystack for tok in query_tokens):
                return None
        return clean_hit

    @server.tool()
    def wechat_core_import_zip(
        zip_path: str,
        session_name: Optional[str] = None,
    ) -> dict:
        """Import a WeChat 4.1.13+ merge-forward ZIP safely into the configured private SQLite archive."""
        def _impl() -> dict:
            if not isinstance(zip_path, str) or not zip_path.strip() or "\x00" in zip_path:
                raise ValueError("zip_path must be a non-empty file path")
            zp = Path(zip_path).expanduser()
            if zp.is_symlink():
                raise PermissionError("Refusing symlink ZIP path")
            if not zp.is_file():
                raise FileNotFoundError("ZIP archive file not found")
            archive_db, media_dir = _resolve_imported_paths()
            res = import_forward_zip(
                zp,
                archive_db,
                media_dir=media_dir,
                session_label=session_name,
            )
            return {
                "schema": "wechat.core.v1",
                **res,
            }
        return safe(_impl)

    @server.tool()
    def wechat_core_imported_search(
        query: str,
        session: Optional[str] = None,
        limit: int = 50,
        redact: bool = False,
    ) -> dict:
        """Search imported merge-forward ZIP chat archives with PrivacyPolicy filtering and optional redaction."""
        def _impl() -> dict:
            eff_limit = max(1, min(int(limit), 500))
            archive_db, _ = _resolve_imported_paths()
            if archive_db.is_symlink():
                raise PermissionError("Refusing symlink imported archive path")
            archive_reader = ImportedArchiveReader(archive_db)
            if not archive_reader.available():
                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "session": session,
                    "results": [],
                    "count": 0,
                    "total": 0,
                    "limit": eff_limit,
                    "archive_present": False,
                    "redacted": bool(redact),
                    "freshness": int(time.time()),
                }

            policy = _get_privacy_policy()
            meta_map: Dict[str, Dict[str, Any]] = {}
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if session and _is_target_excluded_with_name_fallback(policy, session, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "query": query,
                        "session": session,
                        "results": [],
                        "count": 0,
                        "total": 0,
                        "limit": eff_limit,
                        "archive_present": True,
                        "excluded": True,
                        "redacted": bool(redact),
                        "freshness": int(time.time()),
                    }

            if not query or not str(query).strip():
                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "session": session,
                    "results": [],
                    "count": 0,
                    "total": 0,
                    "limit": eff_limit,
                    "archive_present": True,
                    "redacted": bool(redact),
                    "freshness": int(time.time()),
                }

            needs_post_filter = (not policy.is_empty) or bool(redact)
            fetch_limit = 500 if needs_post_filter else eff_limit
            raw = archive_reader.search(query, session=session, limit=fetch_limit)
            hits = list(raw.get("results") or [])
            tokenizer = raw.get("tokenizer")
            if not policy.is_empty:
                hits = policy.filter_messages(
                    [h for h in hits if _imported_hit_visible(policy, h, meta_map)],
                    session_meta_map=meta_map,
                )
            if redact:
                q_tokens = [tok.casefold() for tok in str(query).split() if tok]
                redacted_hits: List[Dict[str, Any]] = []
                for h in hits:
                    sanitized = _sanitize_imported_hit_redacted(h, q_tokens)
                    if sanitized is not None:
                        redacted_hits.append(sanitized)
                hits = redacted_hits
            total = len(hits) if needs_post_filter else int(raw.get("total") or len(hits))
            hits = hits[:eff_limit]

            return {
                "schema": "wechat.core.v1",
                "query": query,
                "session": session,
                "results": hits,
                "count": len(hits),
                "total": total,
                "limit": eff_limit,
                "archive_present": True,
                "redacted": bool(redact),
                "tokenizer": tokenizer,
                "freshness": int(time.time()),
            }
        return safe(_impl)

    def _is_moment_author_excluded(
        policy: PrivacyPolicy,
        post: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        if policy.is_empty:
            return False
        author_id = str(
            post.get("user_name") or post.get("username") or post.get("author") or ""
        ).strip()
        nickname = str(
            post.get("nickname") or post.get("nick_name") or post.get("display_name") or ""
        ).strip()
        if _is_session_excluded(
            policy,
            author_id,
            meta_map,
            extra_display=nickname,
            extra_nick=nickname,
            is_group=False,
        ):
            return True
        if author_id not in meta_map and nickname:
            for entry in _resolve_meta_matches_by_name(nickname, meta_map):
                if _is_session_excluded(
                    policy, str(entry.get("username") or ""), meta_map, is_group=False
                ):
                    return True
        return False

    def _find_moment_post_by_tid(tid: int) -> Optional[Mapping[str, Any]]:
        all_fn = getattr(moments_reader, "_all", None)
        if callable(all_fn):
            try:
                for post in all_fn() or []:
                    if isinstance(post, Mapping) and post.get("tid") == tid:
                        return post
                return None
            except Exception as exc:
                logger.debug("Moments _all lookup note during policy check: %s", exc)
        scan_offset = 0
        for _ in range(25):
            try:
                page = moments_reader.posts(limit=200, offset=scan_offset)
            except TypeError:
                page = moments_reader.posts(limit=200) if scan_offset == 0 else {}
            posts_list = page.get("posts", []) if isinstance(page, Mapping) else []
            if not posts_list:
                break
            for post in posts_list:
                if isinstance(post, Mapping) and post.get("tid") == tid:
                    return post
            if len(posts_list) < 200:
                break
            scan_offset += len(posts_list)
        return None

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
            if refresh:
                reader.refresh()
            policy = _get_privacy_policy()
            if policy.is_empty:
                return moments_reader.posts(
                    limit=limit, offset=offset, user=user, since=since, until=until
                )
            eff_limit = max(1, min(int(limit), 200))
            eff_offset = max(0, int(offset))
            meta_map = _build_session_meta_map()
            if user and _is_target_excluded_with_name_fallback(
                policy, user, meta_map, is_group=False
            ):
                return {
                    "schema": "wechat.core.v1",
                    "posts": [],
                    "total": 0,
                    "offset": eff_offset,
                    "limit": eff_limit,
                    "has_more": False,
                    "excluded": True,
                    "freshness": int(time.time()),
                }

            def _fetch_moments_page(lim: int, off: int) -> List[Dict[str, Any]]:
                try:
                    res = moments_reader.posts(
                        limit=lim, offset=off, user=user, since=since, until=until
                    )
                except TypeError:
                    res = (
                        moments_reader.posts(limit=lim, user=user, since=since, until=until)
                        if off == 0
                        else {}
                    )
                return list(res.get("posts", [])) if isinstance(res, Mapping) else []

            posts_page, has_more = _filter_paged_items(
                _fetch_moments_page,
                lambda p: not _is_moment_author_excluded(policy, p, meta_map),
                limit=eff_limit,
                offset=eff_offset,
                max_batch=200,
            )
            return {
                "schema": "wechat.core.v1",
                "posts": posts_page,
                "total": len(posts_page),
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": has_more,
                "freshness": int(time.time()),
            }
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
            if refresh:
                reader.refresh()
            policy = _get_privacy_policy()
            if policy.is_empty:
                return moments_reader.search(query, limit=limit, offset=offset, user=user)
            eff_limit = max(1, min(int(limit), 200))
            eff_offset = max(0, int(offset))
            meta_map = _build_session_meta_map()
            if user and _is_target_excluded_with_name_fallback(
                policy, user, meta_map, is_group=False
            ):
                return {
                    "schema": "wechat.core.v1",
                    "query": query,
                    "posts": [],
                    "matches": 0,
                    "offset": eff_offset,
                    "limit": eff_limit,
                    "has_more": False,
                    "excluded": True,
                }

            def _fetch_moments_search(lim: int, off: int) -> List[Dict[str, Any]]:
                try:
                    res = moments_reader.search(query, limit=lim, offset=off, user=user)
                except TypeError:
                    res = (
                        moments_reader.search(query, limit=lim, user=user)
                        if off == 0
                        else {}
                    )
                return list(res.get("posts", [])) if isinstance(res, Mapping) else []

            posts_page, has_more = _filter_paged_items(
                _fetch_moments_search,
                lambda p: not _is_moment_author_excluded(policy, p, meta_map),
                limit=eff_limit,
                offset=eff_offset,
                max_batch=200,
            )
            return {
                "schema": "wechat.core.v1",
                "query": query,
                "posts": posts_page,
                "matches": len(posts_page),
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": has_more,
            }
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
            if refresh:
                reader.refresh()
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                post = _find_moment_post_by_tid(tid)
                if post is not None and _is_moment_author_excluded(policy, post, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "status": "excluded",
                        "tid": tid,
                        "excluded": True,
                    }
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
            if refresh:
                reader.refresh()
            output = (
                config.media_export_dir / "moments"
                if (config is not None and config.media_export_dir is not None)
                else Path.home() / ".local/share/wechat-mcp/moments_export"
            )
            policy = _get_privacy_policy()
            if policy.is_empty:
                return moments_reader.export_cache(output, limit=limit)

            meta_map = _build_session_meta_map()
            all_posts: List[Mapping[str, Any]] = []
            all_fn = getattr(moments_reader, "_all", None)
            if callable(all_fn):
                try:
                    all_posts = [p for p in (all_fn() or []) if isinstance(p, Mapping)]
                except Exception as exc:
                    logger.debug("Moments _all lookup note during cache export: %s", exc)
            else:
                scan_offset = 0
                for _ in range(25):
                    try:
                        page = moments_reader.posts(limit=200, offset=scan_offset)
                    except TypeError:
                        page = moments_reader.posts(limit=200) if scan_offset == 0 else {}
                    batch = page.get("posts", []) if isinstance(page, Mapping) else []
                    if not batch:
                        break
                    all_posts.extend(p for p in batch if isinstance(p, Mapping))
                    if len(batch) < 200:
                        break
                    scan_offset += len(batch)

            token_to_posts: Dict[str, List[Mapping[str, Any]]] = {}

            def _add_token(tok: Any, post_obj: Mapping[str, Any]) -> None:
                s = str(tok or "").strip()
                if not s:
                    return
                token_to_posts.setdefault(s.lower(), []).append(post_obj)

            for post in all_posts:
                _add_token(post.get("id"), post)
                if post.get("tid") is not None:
                    _add_token(post.get("tid"), post)
                for media_item in post.get("media") or ():
                    if isinstance(media_item, Mapping):
                        _add_token(media_item.get("id"), post)
                        _add_token(media_item.get("md5"), post)

            known_users_by_token: Dict[str, List[str]] = {}
            candidate_users = set(meta_map.keys()) | {
                str(p.get("user_name") or "").strip() for p in all_posts if p.get("user_name")
            }
            for uname in candidate_users:
                if not uname:
                    continue
                known_users_by_token.setdefault(uname.lower(), []).append(uname)
                uname_md5 = hashlib.md5(uname.encode("utf-8")).hexdigest().lower()
                known_users_by_token.setdefault(uname_md5, []).append(uname)

            skipped_excluded = 0
            skipped_unattributable = 0

            def _allow_cache_item(item: Mapping[str, Any]) -> bool:
                nonlocal skipped_excluded, skipped_unattributable
                raw_path = item.get("path")
                if not raw_path:
                    skipped_unattributable += 1
                    return False
                p = Path(str(raw_path))
                keys = {k for k in (p.name.lower(), p.stem.lower()) if k}
                matched_posts: List[Mapping[str, Any]] = []
                for k in keys:
                    matched_posts.extend(token_to_posts.get(k, ()))
                if matched_posts:
                    if any(
                        _is_moment_author_excluded(policy, post, meta_map)
                        for post in matched_posts
                    ):
                        skipped_excluded += 1
                        return False
                    return True

                matched_users: List[str] = []
                for k in keys:
                    matched_users.extend(known_users_by_token.get(k, ()))
                if matched_users:
                    if any(
                        _is_session_excluded(policy, uname, meta_map, is_group=False)
                        for uname in matched_users
                    ):
                        skipped_excluded += 1
                        return False
                    return True

                skipped_unattributable += 1
                return False

            try:
                res = moments_reader.export_cache(
                    output, limit=limit, item_filter=_allow_cache_item
                )
            except TypeError:
                return {
                    "schema": "wechat.core.v1",
                    "exported": [],
                    "count": 0,
                    "privacy_filtered": True,
                    "excluded_count": 0,
                    "skipped_unattributable": 0,
                }
            if isinstance(res, Mapping):
                out_res = dict(res)
                out_res["privacy_filtered"] = True
                out_res["excluded_count"] = skipped_excluded
                out_res["skipped_unattributable"] = skipped_unattributable
                return out_res
            return res
        return safe(_impl)

    @server.tool()
    def wechat_core_refresh() -> dict:
        """Refresh configured group history and durable discovery events; never sends."""
        def _impl() -> dict:
            res = reader.refresh()
            payload: Dict[str, Any] = {
                "schema": "wechat.core.v1",
                "refreshed": True,
                "new_events": 0,
                "timestamp": int(time.time()),
                "status": "synced",
            }
            if isinstance(res, Mapping) and isinstance(res.get("sync_summary"), Mapping):
                payload["sync_summary"] = dict(res["sync_summary"])
            return payload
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
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_target_excluded_with_name_fallback(policy, group, meta_map):
                    return {
                        "schema": "wechat.core.events.v1",
                        "group": group,
                        "events": [],
                        "head_cursor": "0",
                        "next_cursor": cursor or "0",
                        "has_more": False,
                        "excluded": True,
                    }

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
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_target_excluded_with_name_fallback(policy, group, meta_map):
                    return {
                        "schema": "wechat.core.v1",
                        "media_schema": "wechat.media.v1",
                        "recipient": group,
                        "server_id": source_server_id,
                        "found_message": False,
                        "media_type": None,
                        "media_bytes_available": False,
                        "encrypted_container": False,
                        "resources": [],
                        "acquisition_plan": {"type": "excluded", "verified": False},
                        "excluded": True,
                    }
            return active_media.media_status(
                group=group,
                source_server_id=source_server_id,
                verify_after_open=verify_after_open,
            )
        return safe(_impl)

    def _media_item_visible(
        policy: PrivacyPolicy,
        item: Mapping[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> bool:
        sess = str(item.get("session") or "").strip()
        if sess and _is_session_excluded(policy, sess, meta_map):
            return False
        sender_id = str(item.get("sender_wxid") or "").strip()
        sender_name = str(item.get("sender") or "").strip()
        if (sender_id or sender_name) and _is_session_excluded(
            policy, sender_id, meta_map, extra_display=sender_name, is_group=False
        ):
            return False
        return True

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
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            if policy.is_empty:
                return active_media.media_inbox(
                    session=session, since=since, until=until, limit=limit
                )
            eff_limit = max(1, min(int(limit), 1000))
            meta_map = _build_session_meta_map()
            if session and _is_target_excluded_with_name_fallback(policy, session, meta_map):
                return {
                    "schema": "wechat.core.v1",
                    "media_schema": "wechat.media.v1",
                    "items": [],
                    "total": 0,
                    "excluded": True,
                    "freshness": int(time.time()),
                }
            internal_limit = eff_limit if session else min(5000, max(eff_limit * 10, 500))
            raw = active_media.media_inbox(
                session=session, since=since, until=until, limit=internal_limit
            )
            items = [
                it
                for it in (raw.get("items") or [])
                if isinstance(it, Mapping) and _media_item_visible(policy, it, meta_map)
            ][:eff_limit]
            out = dict(raw)
            out["items"] = items
            out["total"] = len(items)
            return out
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

    def _enforce_media_session(policy: PrivacyPolicy, session: str) -> Optional[Dict[str, Any]]:
        if policy.is_empty:
            return None
        meta_map = _build_session_meta_map()
        if _is_target_excluded_with_name_fallback(policy, session, meta_map):
            return safe_error(
                PermissionError("Session is excluded by privacy policy."),
                error_type="PrivacyPolicyExcluded",
                details={"excluded": True},
            )
        return None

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
            _ensure_fresh(refresh)
            policy = _get_privacy_policy()
            if policy.is_empty:
                return active_media.media_retention(
                    session=session,
                    since=since,
                    until=until,
                    limit=limit,
                    retention_seconds=retention_seconds,
                )
            eff_limit = max(1, min(int(limit), 1000))
            meta_map = _build_session_meta_map()
            if session and _is_target_excluded_with_name_fallback(policy, session, meta_map):
                return {
                    "schema": "wechat.core.v1",
                    "media_schema": "wechat.media.v1",
                    "items": [],
                    "total": 0,
                    "expired": 0,
                    "retention_seconds": retention_seconds,
                    "excluded": True,
                    "freshness": int(time.time()),
                }
            internal_limit = eff_limit if session else min(5000, max(eff_limit * 10, 500))
            raw = active_media.media_retention(
                session=session,
                since=since,
                until=until,
                limit=internal_limit,
                retention_seconds=retention_seconds,
            )
            items = [
                it
                for it in (raw.get("items") or [])
                if isinstance(it, Mapping) and _media_item_visible(policy, it, meta_map)
            ][:eff_limit]
            out = dict(raw)
            out["items"] = items
            out["total"] = len(items)
            out["expired"] = sum(
                1
                for it in items
                if it.get("expired") or int(it.get("age_seconds") or 0) >= int(retention_seconds)
            )
            return out
        return safe(_impl)

    @server.tool()
    def wechat_core_media_export(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
        extract_text: bool = False,
        max_chars: int = 20000,
        page_start: int = 1,
        page_limit: int = 10,
    ) -> dict:
        """Export unchanged local bytes to a private configured directory; optionally extract document text when extract_text=True."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
            blocked = _enforce_media_session(_get_privacy_policy(), session)
            if blocked is not None:
                return blocked
            res = active_media.export_media(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
            if not extract_text:
                return res
            out_res = dict(res)
            if res.get("media_type") == "file" and res.get("exported_path"):
                eff_chars = max(100, min(int(max_chars), 100_000))
                eff_start = max(1, int(page_start))
                eff_pages = max(1, min(int(page_limit), 50))
                out_res["document_text"] = extract_document_text(
                    Path(res["exported_path"]),
                    max_chars=eff_chars,
                    page_start=eff_start,
                    page_limit=eff_pages,
                )
            else:
                out_res["document_text"] = {
                    "status": "unsupported",
                    "format": str(res.get("media_type") or "unknown"),
                    "error": "extract_text is only supported for file attachments",
                }
            return out_res
        return safe(_impl)

    @server.tool()
    def wechat_core_audio_derive(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
        transcribe: bool = False,
    ) -> dict:
        """Derive bounded WAV from exact local SILK or OPUS_RAW_V1 voice; optionally transcribe locally when transcribe=True."""
        def _impl() -> dict:
            _ensure_fresh(refresh)
            blocked = _enforce_media_session(_get_privacy_policy(), session)
            if blocked is not None:
                return blocked
            res = active_media.derive_audio(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
            if not transcribe:
                return res
            from wechat_mcp.db.multimodal_index import select_transcriber

            model_p = (config.whisper_model_path if config else None) or os.environ.get(
                "WECHAT_WHISPER_MODEL"
            )
            cmd_str = (config.transcribe_cmd if config else None) or os.environ.get(
                "WECHAT_TRANSCRIBE_CMD"
            )
            backend = select_transcriber(model_path=model_p, transcribe_cmd=cmd_str)
            out_res = dict(res)
            out_res["transcriber"] = backend.name
            if backend.available():
                out_res["transcriber_available"] = True
                out_res["transcript"] = backend.transcribe(Path(res["wav_path"]))
            else:
                out_res["transcriber_available"] = False
                out_res["transcript"] = ""
                out_res["transcriber_reason"] = backend.reason()
            return out_res
        return safe(_impl)

    _image_tool_kwargs: dict[str, Any] = (
        {"structured_output": False}
        if "structured_output" in inspect.signature(server.tool).parameters
        else {}
    )

    @server.tool(**_image_tool_kwargs)
    def wechat_core_image_derive(
        resource_id: str,
        session: str,
        source_server_id: str,
        refresh: bool = False,
        ocr: bool = False,
        ocr_backend: str = "auto",
        return_image: bool = False,
        max_dimension: int = 1280,
    ) -> Any:
        """Decode an exact local V1/V2/XOR DAT image; optionally extract OCR text (ocr=True) or return native MCP ImageContent (return_image=True)."""
        def _impl() -> Any:
            _ensure_fresh(refresh)
            blocked = _enforce_media_session(_get_privacy_policy(), session)
            if blocked is not None:
                return blocked
            res = active_media.derive_image(
                resource_id=resource_id,
                session=session,
                source_server_id=source_server_id,
            )
            out_res = dict(res)
            img_p = Path(res["image_path"])
            if ocr:
                from wechat_mcp.db.multimodal_index import select_ocr_backend

                backend = select_ocr_backend(ocr_backend)
                out_res["ocr_backend"] = backend.name
                if backend.available():
                    out_res["ocr_available"] = True
                    extracted = backend.extract_batch([img_p])
                    out_res["ocr_text"] = extracted.get(str(img_p), "")
                else:
                    out_res["ocr_available"] = False
                    out_res["ocr_text"] = ""
                    out_res["ocr_reason"] = "No local OCR backend available (Apple Vision or Tesseract)"
            if not return_image:
                return out_res

            eff_dim = max(128, min(int(max_dimension), 2048))
            img_bytes, mime_type, out_w, out_h, resized = prepare_inline_image(
                img_p,
                max_dimension=eff_dim,
            )
            b64_data = base64.b64encode(img_bytes).decode("ascii")
            out_res["inline_image"] = {
                "included": True,
                "mime_type": mime_type,
                "bytes": len(img_bytes),
                "width": out_w,
                "height": out_h,
                "resized": resized,
            }
            return [
                mcp_types.TextContent(
                    type="text",
                    text=json.dumps(out_res, ensure_ascii=False),
                ),
                mcp_types.ImageContent(
                    type="image",
                    data=b64_data,
                    mimeType=mime_type,
                ),
            ]
        return safe(_impl)

    @server.tool()
    def wechat_core_send_text(
        body: str,
        idempotency_key: str,
        target: str,
        draft_only: bool = False,
        display_name: str = "",
    ) -> dict:
        """Send or stage (draft_only=True) one text via the configured send adapter; same key never sends twice."""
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
                draft_only=draft_only,
                display_name=display_name or None,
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
                "last_error": redact_sensitive(rec["last_error"]) if rec["last_error"] else None,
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
            _ensure_fresh(refresh)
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

    if not resolved_core_only:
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

    def _filter_dossier_payload(
        policy: PrivacyPolicy,
        built: Dict[str, Any],
        meta_map: Mapping[str, Mapping[str, Any]],
    ) -> Dict[str, Any]:
        """Defense-in-depth filtering of dossier candidates, shared groups, recalls, moments, and favorites."""
        if policy.is_empty:
            return built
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
            is_group=False,
        ):
            return {"schema": "wechat.core.v1", "found": False, "excluded": True}

        out = dict(built)
        name_index = policy.build_name_meta_index(meta_map)
        if isinstance(out.get("direct_messages"), list):
            out["direct_messages"] = [
                filtered_dm
                for filtered_dm in (
                    policy.filter_message(
                        dm, session_meta_map=meta_map, _name_index=name_index
                    )
                    for dm in out["direct_messages"]
                    if isinstance(dm, Mapping)
                )
                if filtered_dm is not None
            ]
        if isinstance(out.get("candidates"), list):
            out["candidates"] = [
                cand
                for cand in out["candidates"]
                if isinstance(cand, Mapping)
                and not _is_session_excluded(
                    policy,
                    str(cand.get("username") or ""),
                    meta_map,
                    extra_display=str(cand.get("display_name") or ""),
                    extra_remark=str(cand.get("remark") or ""),
                    extra_nick=str(cand.get("nick_name") or ""),
                    extra_alias=str(cand.get("alias") or ""),
                    is_group=None,
                )
            ]
        if isinstance(out.get("shared_groups"), list):
            filtered_groups = [
                grp
                for grp in out["shared_groups"]
                if isinstance(grp, Mapping)
                and not _is_session_excluded(
                    policy,
                    str(grp.get("group_id") or grp.get("username") or ""),
                    meta_map,
                    extra_display=str(grp.get("display_name") or ""),
                    is_group=True,
                )
            ]
            out["shared_groups"] = filtered_groups
            if isinstance(out.get("relationship"), Mapping):
                rel = dict(out["relationship"])
                rel["shared_group_count"] = len(filtered_groups)
                out["relationship"] = rel
        if isinstance(out.get("favorites"), list):
            out["favorites"] = [
                fav
                for fav in out["favorites"]
                if isinstance(fav, Mapping) and _fav_visible(policy, fav, meta_map)
            ]
        if isinstance(out.get("moments"), list):
            out["moments"] = [
                post
                for post in out["moments"]
                if isinstance(post, Mapping) and not _is_moment_author_excluded(policy, post, meta_map)
            ]
        if isinstance(out.get("recalls"), list):
            filtered_recalls: List[Any] = []
            for rec in out["recalls"]:
                if not isinstance(rec, Mapping):
                    filtered_recalls.append(rec)
                    continue
                if not _is_recall_visible(policy, rec, meta_map):
                    continue
                cleaned_rec = policy.filter_message(
                    rec, session_meta_map=meta_map, _name_index=name_index
                )
                if cleaned_rec is not None:
                    filtered_recalls.append(cleaned_rec)
            out["recalls"] = filtered_recalls
        return out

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
            meta_map: Dict[str, Dict[str, Any]] = {}
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if _is_target_excluded_with_name_fallback(
                    policy, decoded, meta_map, is_group=False
                ):
                    return {"schema": "wechat.core.v1", "found": False, "excluded": True}
            built = _new_dossier_builder(policy).build(decoded)
            if not policy.is_empty and isinstance(built, dict):
                return _filter_dossier_payload(policy, built, meta_map)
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

    def _build_open_loops_digest(days: int = 14) -> str:
        def _impl() -> str:
            _ensure_fresh(False)
            policy = _get_privacy_policy()
            eff_days = max(1, min(int(days), 90))
            tracker = OpenLoopsTracker(
                reader,
                self_wxid=config.wxid if config else None,
            )
            scanned = tracker.scan(
                days=eff_days,
                limit=30,
                include_groups=True,
                privacy_policy=policy,
            )
            return format_open_loops_markdown(scanned)

        res = safe(_impl)
        if isinstance(res, dict):
            return json.dumps(res, ensure_ascii=False)
        return str(res)

    @server.resource(
        "wechat-core://open-loops",
        name="wechat_open_loops",
        description="Pending 14-day DM unanswered questions, unaddressed group @mentions, and open commitments",
        mime_type="text/markdown",
    )
    def resource_open_loops() -> str:
        return _build_open_loops_digest(14)

    @server.resource(
        "wechat-core://open-loops/{days}",
        name="wechat_open_loops_window",
        description="Open loops across authorized chats for a custom lookback window in days (1-90)",
        mime_type="text/markdown",
    )
    def resource_open_loops_window(days: str) -> str:
        try:
            parsed_days = int(str(days).strip())
        except ValueError:
            parsed_days = 14
        return _build_open_loops_digest(parsed_days)

    # Native MCP Prompts
    @server.prompt(
        name="open_loops_triage",
        description="Prioritize unanswered DMs, group @mentions, and open commitments without auto-sending",
    )
    def prompt_open_loops_triage(days: int = 14) -> str:
        eff_days = max(1, min(int(days), 90))
        digest = _build_open_loops_digest(eff_days)
        return (
            f"Review the {eff_days}-day open loops below. Cross-check urgent items with "
            "`wechat_core_unread` and `wechat_core_dossier` if additional context is needed, "
            "prioritize what needs a response first, and draft suggested replies ONLY for the user "
            "to approve (do NOT send anything automatically).\n\n"
            f"{digest}"
        )
    @server.prompt(
        name="pre_meeting_brief",
        description="Assemble a concise pre-meeting briefing from a contact's offline WeChat dossier",
    )
    def prompt_pre_meeting_brief(contact: str, days: int = 90) -> str:
        policy = _get_privacy_policy()
        meta_map = _build_session_meta_map() if not policy.is_empty else {}
        if not policy.is_empty and _is_target_excluded_with_name_fallback(
            policy, contact, meta_map, is_group=False
        ):
            return "Contact is excluded by privacy policy."
        dossier = safe(_new_dossier_builder(policy).build, contact, days=days)
        if dossier.get("schema") == "wechat.core.error.v1":
            return f"Could not build dossier for '{contact}': {dossier.get('message', '')}"
        if not policy.is_empty and isinstance(dossier, dict):
            dossier = _filter_dossier_payload(policy, dossier, meta_map)
            if dossier.get("excluded"):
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
            matched_chat: Optional[Mapping[str, Any]] = None
            chats = _list_all_chats()
            group_low = group.strip().lower()

            # Prefer exact username match across ALL chats (group or DM), then group display match, then any display match.
            for chat in chats:
                uname = str(chat.get("username") or "").strip()
                if uname and uname == group:
                    matched_chat = chat
                    target = uname
                    group_name = str(chat.get("display_name") or "") or uname
                    break
            if matched_chat is None and group_low:
                for prefer_room in (True, False):
                    for chat in chats:
                        uname = str(chat.get("username") or "").strip()
                        dname = str(chat.get("display_name") or "").strip()
                        is_room = bool(chat.get("is_group")) or uname.lower().endswith(
                            ("@chatroom", "@im.chatroom")
                        )
                        if prefer_room and not is_room:
                            continue
                        if group_low in dname.lower():
                            matched_chat = chat
                            target = uname or group
                            group_name = dname or target
                            break
                    if matched_chat is not None:
                        break

            policy = _get_privacy_policy()
            if not policy.is_empty:
                meta_map = _build_session_meta_map()
                if matched_chat is None:
                    meta_matches = _resolve_meta_matches_by_name(group, meta_map)
                    if meta_matches:
                        for m in meta_matches:
                            m_uname = str(m.get("username") or "")
                            m_is_group = bool(m.get("is_group")) or m_uname.lower().endswith(
                                ("@chatroom", "@im.chatroom")
                            )
                            if _is_session_excluded(
                                policy,
                                m_uname,
                                meta_map,
                                extra_display=group_name,
                                is_group=m_is_group,
                            ):
                                return "Session is excluded by privacy policy."
                        chosen = meta_matches[0]
                        target = str(chosen.get("username") or group)
                        group_name = str(chosen.get("display_name") or "") or target
                        resolved_is_group: Optional[bool] = bool(chosen.get("is_group")) or target.lower().endswith(
                            ("@chatroom", "@im.chatroom")
                        )
                    else:
                        if _is_session_excluded(
                            policy, target, meta_map, extra_display=group_name, is_group=False
                        ) or _is_session_excluded(
                            policy, target, meta_map, extra_display=group_name, is_group=True
                        ):
                            return "Session is excluded by privacy policy."
                        resolved_is_group = target.lower().endswith(("@chatroom", "@im.chatroom"))
                else:
                    resolved_is_group = bool(matched_chat.get("is_group")) or target.lower().endswith(
                        ("@chatroom", "@im.chatroom")
                    )

                if _is_session_excluded(
                    policy,
                    target,
                    meta_map,
                    extra_display=group_name,
                    is_group=resolved_is_group,
                ):
                    return (
                        "Group is excluded by privacy policy."
                        if resolved_is_group
                        else "Session is excluded by privacy policy."
                    )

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
        if resolved_core_only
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
