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

"""FastAPI REST query service hosted on port 8300 for local background intake scripts."""
from __future__ import annotations

import contextlib
import logging
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Mapping, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from wechat_mcp import __version__
from wechat_mcp.config import Config, get_user_home, load_config
from wechat_mcp.crypto.sync import SyncManager
from wechat_mcp.db.dossier import DossierBuilder
from wechat_mcp.db.embeddings import build_embedding_client
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.open_loops import OpenLoopsTracker
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.privacy import PrivacyPolicy, redact_sensitive
from wechat_mcp.privacy_scope import (
    PolicyProvider,
    PrivacyMetadataError,
    SessionMetaIndex,
    filter_dossier_payload,
    filter_favorite,
    filter_paged_items,
    filter_recall,
    filter_transform_paged_items,
    is_index_hit_visible,
    is_session_excluded,
    is_target_excluded,
)
from wechat_mcp.private_files import open_private_input, private_output
from wechat_mcp.watcher.recall import RecallArchive

logger = logging.getLogger("wechat_mcp.api.server")
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1


def load_api_token(path: Path) -> str:
    """Create a stable local credential on first use and load it thereafter."""
    try:
        with open_private_input(path, require_owner=True) as file:
            token = file.read(128).strip()
    except FileNotFoundError:
        try:
            with private_output(path, "w", replace=False) as file:
                file.write(secrets.token_urlsafe(32) + "\n")
        except FileExistsError:
            pass  # Another process started the REST API first.
        with open_private_input(path, require_owner=True) as file:
            token = file.read(128).strip()

    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("Invalid REST API token file")
    return token


def create_api_app(
    config: Optional[Config] = None,
    reader: Optional[HistoryReader] = None,
    *,
    api_token: str | None = None,
) -> FastAPI:
    """Create the authenticated REST query service."""

    if reader is None:
        if config is None:
            try:
                config = load_config()
                reader = HistoryReader(config.decrypted_dir)
            except Exception as e:
                logger.warning("Could not load config for HistoryReader: %s", e)
                reader = HistoryReader(Path("decrypted"))
        else:
            reader = HistoryReader(config.decrypted_dir)

    if api_token is None:
        default_runtime = get_user_home() / ".local/share/wechat-mcp/runtime"
        runtime_dir = config.runtime_dir if config else Path(
            os.environ.get("WECHAT_RUNTIME_DIR", default_runtime)
        ).expanduser()
        api_token = load_api_token(runtime_dir / "api-token")
    if not isinstance(api_token, str) or not api_token.strip():
        raise ValueError("A non-empty REST API token is required")

    expected = api_token.encode("utf-8")
    bearer = HTTPBearer(auto_error=False)
    sync_lock = threading.Lock()

    def require_token(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> None:
        if credentials is None or not secrets.compare_digest(
            credentials.credentials.encode("utf-8"), expected
        ):
            raise HTTPException(
                status_code=401,
                detail="A valid REST API bearer token is required",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            shards = getattr(reader, "shards", None)
            close_fn = getattr(shards, "close", None)
            if callable(close_fn):
                close_fn()

    app = FastAPI(
        title="WeChat MCP REST Service",
        version=__version__,
        dependencies=[Depends(require_token)],
        lifespan=lifespan,
    )

    base_data_dir = Path(
        getattr(reader, "db_dir", None) or (config.decrypted_dir if config else "decrypted")
    )
    favorites_reader = FavoritesReader(base_data_dir, reader=reader)
    multimodal_index = MultimodalIndex(base_data_dir)
    try:
        moments_reader = MomentsReader(
            base_data_dir, container_dir=config.wechat_base_dir if config else None
        )
    except Exception:
        moments_reader = None
    recall_path = (
        config.recall_archive_path
        if config is not None and config.recall_archive_path is not None
        else (base_data_dir / "recall-archive.sqlite")
    )
    def _get_recall_archive() -> Optional[RecallArchive]:
        if recall_path.is_file() and not recall_path.is_symlink():
            try:
                return RecallArchive(
                    base_data_dir,
                    archive_path=recall_path,
                    reader=reader,
                    create_if_missing=False,
                )
            except Exception:
                return None
        return None

    policy_provider = PolicyProvider(config)

    @app.exception_handler(PrivacyMetadataError)
    async def _handle_privacy_metadata_error(_request: Any, exc: PrivacyMetadataError) -> JSONResponse:
        logger.warning("Privacy metadata unavailable (fail-closed): %s", redact_sensitive(str(exc)))
        return JSONResponse(
            status_code=503,
            content={"detail": "Privacy metadata unavailable; request blocked fail-closed."},
        )

    def _new_dossier_builder(policy: PrivacyPolicy) -> DossierBuilder:
        return DossierBuilder(
            reader,
            moments_reader=moments_reader,
            recall_archive=_get_recall_archive(),
            favorites_reader=favorites_reader,
            self_wxid=config.wxid if config else None,
            privacy_policy=policy,
        )

    @app.get("/api/stats")
    def get_stats() -> Dict[str, Any]:
        """Aggregate statistics across chats, messages, and contacts."""
        try:
            return reader.get_stats()
        except (FileNotFoundError, Exception) as e:
            logger.debug("Stats fallback on empty storage: %s", e)
            return {
                "chats": 0,
                "messages": 0,
                "contacts": 0,
                "from": 0,
                "to": int(time.time()),
                "shard_count": 0,
            }

    @app.get("/api/chats")
    def get_chats(
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
        q: str = Query(""),
        is_group: Optional[bool] = Query(None),
        unread_only: bool = Query(False),
        since_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
    ) -> List[Dict[str, Any]]:
        """List active chat sessions sorted by last_timestamp descending."""
        policy = policy_provider.get()
        chat_kw: Dict[str, Any] = {}
        if q:
            chat_kw["query"] = q
        if is_group is not None:
            chat_kw["is_group"] = is_group
        if unread_only:
            chat_kw["unread_only"] = True
        if since_time is not None:
            chat_kw["since_time"] = since_time
        if policy.is_empty:
            return reader.list_chats(limit=limit, offset=offset, **chat_kw)

        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        paged = filter_transform_paged_items(
            lambda lim, off: reader.list_chats(limit=lim, offset=off, **chat_kw),
            lambda sess: (
                policy.sanitize_session(
                    sess,
                    session_meta_map=meta_index.meta_map,
                    _name_index=meta_index.name_index,
                )
                if not is_session_excluded(
                    policy,
                    str(sess.get("username") or ""),
                    meta_index,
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
            limit=limit,
            offset=offset,
            max_batch=1000,
        )
        return paged.items

    @app.get("/api/sessions/resolve")
    def resolve_session_endpoint(
        q: str = Query(..., min_length=1),
        limit: int = Query(10, ge=1, le=100),
    ) -> Dict[str, Any]:
        """Resolve a fuzzy name, remark, alias, or wxid into ranked session candidates."""
        policy = policy_provider.get()
        res = reader.resolve_session(q, limit=min(100, limit * 3 if not policy.is_empty else limit))
        if policy.is_empty or not isinstance(res, dict):
            return res
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        cands = [
            dict(c)
            for c in (res.get("candidates") or [])
            if isinstance(c, Mapping)
            and not is_session_excluded(
                policy,
                str(c.get("username") or c.get("session") or ""),
                meta_index,
                extra_display=str(c.get("display_name") or ""),
                extra_remark=str(c.get("remark") or ""),
                extra_nick=str(c.get("nick_name") or ""),
                extra_alias=str(c.get("alias") or ""),
                extra_tags=c.get("tags"),
                is_group=c.get("is_group") if isinstance(c.get("is_group"), bool) else None,
            )
        ][:limit]
        out = dict(res)
        out["candidates"] = cands
        out["found"] = bool(cands)
        out["ambiguous"] = len(cands) > 1
        out["session"] = cands[0].get("username") if cands else None
        out["display_name"] = cands[0].get("display_name") if cands else None
        out["is_group"] = bool(cands[0].get("is_group")) if cands else False
        return out

    @app.get("/api/chats/{username}/messages")
    def get_chat_messages(
        username: str,
        limit: int = Query(100, ge=_INT64_MIN, le=_INT64_MAX),
        offset: int = Query(0, ge=_INT64_MIN, le=_INT64_MAX),
        since_id: int = Query(0, ge=_INT64_MIN, le=_INT64_MAX),
        type_: Optional[int] = Query(None, alias="type", ge=_INT64_MIN, le=_INT64_MAX),
        since_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        until_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        order: str = Query("asc", pattern="^(asc|desc)$"),
        latest: bool = Query(False),
        compact: bool = Query(False),
        sender: Optional[str] = Query(None),
    ) -> Dict[str, Any]:
        """Paged conversation message retrieval with optional since_id and type filter."""
        # Enforce memory bounds
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if not policy.is_empty and (
            is_target_excluded(policy, username, meta_index)
            or (sender and is_target_excluded(policy, sender, meta_index, is_group=False))
        ):
            return {
                "session": username,
                "count": 0,
                "total": 0,
                "messages": [],
                "excluded": True,
            }

        msg_kw: Dict[str, Any] = {
            "username": username,
            "limit": limit,
            "offset": offset,
            "since_time": since_time,
            "since_id": since_id,
            "type_": type_,
        }
        if until_time is not None:
            msg_kw["until_time"] = until_time
        if order != "asc":
            msg_kw["order"] = order
        if latest:
            msg_kw["latest"] = True
        if compact:
            msg_kw["compact"] = True
        if sender is not None:
            msg_kw["sender"] = sender
        res = reader.get_messages(**msg_kw)
        if not policy.is_empty and isinstance(res, dict) and isinstance(res.get("messages"), list):
            filtered = policy.filter_messages(res["messages"], session_meta_map=meta_index.meta_map)
            out = dict(res)
            out["messages"] = filtered
            out["count"] = len(filtered)
            return out
        return res

    @app.get("/api/chats/{username}/context")
    def get_chat_context(
        username: str,
        server_id: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        around_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        before: int = Query(10, ge=0, le=100),
        after: int = Query(10, ge=0, le=100),
        compact: bool = Query(True),
    ) -> Dict[str, Any]:
        """Fetch chronological messages around an anchor server_id or timestamp."""
        if server_id is None and around_time is None:
            raise HTTPException(
                status_code=422, detail="Provide either server_id or around_time"
            )
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if not policy.is_empty and is_target_excluded(policy, username, meta_index):
            return {"session": username, "messages": [], "excluded": True}
        res = reader.get_context(
            username,
            server_id=server_id,
            around_time=around_time,
            before=before,
            after=after,
            compact=compact,
        )
        if not policy.is_empty and isinstance(res, dict) and isinstance(res.get("messages"), list):
            out = dict(res)
            out["messages"] = policy.filter_messages(
                res["messages"], session_meta_map=meta_index.meta_map
            )
            return out
        return res

    @app.get("/api/contacts")
    def get_contacts(
        q: str = "",
        limit: int = Query(50, ge=1, le=1000),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
    ) -> List[Dict[str, Any]]:
        """Search local contact directory filtered by nickname, remark, or alias."""
        policy = policy_provider.get()
        if policy.is_empty:
            return reader.list_contacts(query=q, limit=limit, offset=offset)
        meta_index = SessionMetaIndex.build(reader, include_chats=False, policy=policy)
        paged = filter_paged_items(
            lambda lim, off: reader.list_contacts(query=q, limit=lim, offset=off),
            lambda c: not is_session_excluded(
                policy,
                str(c.get("username") or "").strip(),
                meta_index,
                extra_display=str(c.get("remark") or c.get("nick_name") or c.get("username") or ""),
                extra_remark=str(c.get("remark") or ""),
                extra_nick=str(c.get("nick_name") or ""),
                extra_alias=str(c.get("alias") or ""),
                extra_tags=c.get("tags"),
            ),
            limit=limit,
            offset=offset,
            max_batch=1000,
        )
        return paged.items

    @app.get("/api/search")
    def search_endpoint(
        q: str = Query(..., min_length=1),
        limit: int = Query(50, ge=1, le=1000),
        session: Optional[str] = Query(None),
        since_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        until_time: Optional[int] = Query(None, ge=_INT64_MIN, le=_INT64_MAX),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
        type_: Optional[int] = Query(None, alias="type", ge=_INT64_MIN, le=_INT64_MAX),
        sender: Optional[str] = Query(None),
        compact: bool = Query(False),
    ) -> List[Dict[str, Any]]:
        """Global message content search across conversation tables."""
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if not policy.is_empty:
            if session and is_target_excluded(policy, session, meta_index):
                return []
            if sender and is_target_excluded(policy, sender, meta_index, is_group=False):
                return []

        base_kw: Dict[str, Any] = {"query": q}
        if session is not None:
            base_kw["session"] = session
        if since_time is not None:
            base_kw["since_time"] = since_time
        if until_time is not None:
            base_kw["until_time"] = until_time
        if type_ is not None:
            base_kw["type_"] = type_
        if sender is not None:
            base_kw["sender"] = sender
        if compact:
            base_kw["compact"] = True

        if policy.is_empty:
            call_kw = dict(base_kw, limit=limit)
            if offset > 0:
                call_kw["offset"] = offset
            return reader.search_messages(**call_kw)

        def _fetch_search(lim: int, off: int) -> List[Dict[str, Any]]:
            try:
                return list(reader.search_messages(limit=lim, offset=off, **base_kw))
            except TypeError:
                if off > 0:
                    return []
                return list(reader.search_messages(limit=lim, **base_kw))

        paged = filter_transform_paged_items(
            _fetch_search,
            lambda msg: policy.filter_message(
                msg,
                session_meta_map=meta_index.meta_map,
                _name_index=meta_index.name_index,
                query=q,
            ),
            limit=limit,
            offset=offset,
            max_batch=1000,
        )
        return paged.items

    @app.get("/api/dossier/{contact}")
    def dossier_endpoint(
        contact: str,
        days: int = Query(90, ge=0, le=3650),
        max_messages: int = Query(100, ge=1, le=500),
    ) -> Dict[str, Any]:
        """Build an offline pre-meeting person dossier for a contact."""
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if not policy.is_empty and is_target_excluded(policy, contact, meta_index, is_group=False):
            return {"schema": "wechat.core.v1", "found": False, "excluded": True}
        built = _new_dossier_builder(policy).build(contact, days=days, max_messages=max_messages)
        if policy.is_empty or not isinstance(built, dict):
            return built
        return filter_dossier_payload(policy, built, meta_index)

    @app.get("/api/favorites")
    def favorites_endpoint(
        q: Optional[str] = Query(None),
        limit: int = Query(20, ge=1, le=500),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
        fav_type: Optional[str] = Query(None, alias="type"),
        tag: Optional[str] = Query(None),
    ) -> Dict[str, Any]:
        """List or search parsed WeChat Favorites from decrypted favorite.db."""
        policy = policy_provider.get()
        if policy.is_empty:
            if q and q.strip():
                return favorites_reader.search_favorites(
                    q, limit=limit, offset=offset, type_filter=fav_type, tag=tag
                )
            return favorites_reader.list_favorites(
                limit=limit, offset=offset, type_filter=fav_type, tag=tag
            )

        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        envelope_box: Dict[str, Any] = {}

        def _fetch_favs(lim: int, off: int) -> List[Dict[str, Any]]:
            if q and q.strip():
                raw = favorites_reader.search_favorites(
                    q, limit=lim, offset=off, type_filter=fav_type, tag=tag
                )
            else:
                raw = favorites_reader.list_favorites(
                    limit=lim, offset=off, type_filter=fav_type, tag=tag
                )
            if isinstance(raw, Mapping):
                if not envelope_box:
                    envelope_box.update(raw)
                favs = raw.get("favorites")
                return list(favs) if isinstance(favs, list) else []
            return []

        paged = filter_transform_paged_items(
            _fetch_favs,
            lambda fav: filter_favorite(policy, fav, meta_index),
            limit=limit,
            offset=offset,
            max_batch=500,
            count_total=True,
        )
        out = dict(envelope_box) if envelope_box else {
            "schema": "wechat.core.v1",
            "available": favorites_reader.available(),
            "freshness": int(time.time()),
        }
        out["favorites"] = paged.items
        out["total"] = paged.total
        out["offset"] = offset
        out["limit"] = limit
        out["has_more"] = paged.has_more
        return out

    @app.get("/api/index/stats")
    def index_stats_endpoint() -> Dict[str, Any]:
        """Return status and counts of the private FTS5 multimodal index."""
        return multimodal_index.stats()

    @app.get("/api/index/search")
    def index_search_endpoint(
        q: str = Query(..., min_length=1),
        kind: Optional[str] = Query(None),
        session: Optional[str] = Query(None),
        mode: str = Query("lexical", pattern="^(lexical|semantic|hybrid)$"),
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
    ) -> Dict[str, Any]:
        """Search Favorites, OCR images, voice transcripts, and files in lexical, semantic, or hybrid mode."""
        policy = policy_provider.get()
        embed_client = build_embedding_client(config) if mode != "lexical" else None
        if policy.is_empty:
            if mode == "lexical":
                return multimodal_index.search(
                    q, kind=kind, session=session, limit=limit, offset=offset
                )
            return multimodal_index.search_hybrid(
                q,
                client=embed_client,
                mode=mode,
                kind=kind,
                session=session,
                limit=limit,
                offset=offset,
            )

        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if session and is_target_excluded(policy, session, meta_index):
            return {
                "schema": "wechat.core.v1",
                "available": multimodal_index.exists(),
                "mode": mode,
                "query": q,
                "results": [],
                "total": 0,
                "offset": offset,
                "limit": limit,
                "has_more": False,
                "excluded": True,
            }

        envelope_box: Dict[str, Any] = {}

        def _fetch_idx(lim: int, off: int) -> List[Dict[str, Any]]:
            if mode == "lexical":
                raw = multimodal_index.search(
                    q, kind=kind, session=session, limit=lim, offset=off
                )
            else:
                raw = multimodal_index.search_hybrid(
                    q,
                    client=embed_client,
                    mode=mode,
                    kind=kind,
                    session=session,
                    limit=lim,
                    offset=off,
                )
            if isinstance(raw, Mapping):
                if not envelope_box:
                    envelope_box.update(raw)
                return list(raw.get("results") or [])
            return []

        paged = filter_paged_items(
            _fetch_idx,
            lambda hit: is_index_hit_visible(policy, hit, meta_index),
            limit=limit,
            offset=offset,
            max_batch=200,
            count_total=True,
        )
        out = dict(envelope_box) if envelope_box else {
            "schema": "wechat.core.v1",
            "available": multimodal_index.exists(),
            "mode": mode,
            "query": q,
        }
        out["results"] = paged.items
        out["total"] = paged.total
        out["offset"] = offset
        out["limit"] = limit
        out["has_more"] = paged.has_more
        return out

    @app.get("/api/open-loops")
    def open_loops_endpoint(
        days: int = Query(14, ge=1, le=90),
        limit: int = Query(20, ge=1, le=100),
        include_groups: bool = Query(True),
        session: Optional[str] = Query(None),
    ) -> Dict[str, Any]:
        """Return cross-session unanswered DM questions, group @mentions, and open commitments."""
        policy = policy_provider.get()
        tracker = OpenLoopsTracker(reader, self_wxid=config.wxid if config else None)
        return tracker.scan(
            days=days,
            limit=limit,
            include_groups=include_groups,
            privacy_policy=policy,
            session_filter=session,
        )

    @app.get("/api/unread")
    def unread_endpoint(
        limit: int = Query(20, ge=1, le=100),
        preview_messages: int = Query(2, ge=0, le=5),
        compact: bool = Query(True),
    ) -> Dict[str, Any]:
        """List unread authorized sessions with bounded recent message previews."""
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        raw_unread = reader.list_chats(limit=500, unread_only=True)
        if policy.is_empty:
            visible_unread = list(raw_unread)
        else:
            visible_unread = [
                policy.sanitize_session(
                    sess,
                    session_meta_map=meta_index.meta_map,
                    _name_index=meta_index.name_index,
                )
                for sess in raw_unread
                if not is_session_excluded(
                    policy,
                    str(sess.get("username") or ""),
                    meta_index,
                    extra_display=str(sess.get("display_name") or ""),
                    extra_remark=str(sess.get("remark") or ""),
                    extra_nick=str(sess.get("nick_name") or ""),
                    extra_alias=str(sess.get("alias") or ""),
                    extra_tags=sess.get("tags"),
                    is_group=sess.get("is_group")
                    if isinstance(sess.get("is_group"), bool)
                    else None,
                )
            ]
        sessions_out: List[Dict[str, Any]] = []
        for sess in visible_unread[:limit]:
            entry = dict(sess)
            uname = str(entry.get("username") or "").strip()
            recent: List[Dict[str, Any]] = []
            if preview_messages > 0 and uname:
                try:
                    msg_res = reader.get_messages(
                        uname,
                        limit=preview_messages,
                        latest=True,
                        compact=compact,
                    )
                    raw_msgs = list(msg_res.get("messages", []) or [])
                    recent = (
                        policy.filter_messages(raw_msgs, session_meta_map=meta_index.meta_map)
                        if not policy.is_empty
                        else raw_msgs
                    )
                except Exception:
                    recent = []
            entry["recent_messages"] = recent
            sessions_out.append(entry)
        return {
            "schema": "wechat.core.v1",
            "unread_session_count": len(visible_unread),
            "total_unread_messages": sum(
                int(s.get("unread_count") or 0) for s in visible_unread
            ),
            "sessions": sessions_out,
        }

    @app.get("/api/recalls")
    def recalls_endpoint(
        limit: int = Query(20, ge=1, le=100),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
        chatroom: Optional[str] = Query(None),
        session: Optional[str] = Query(None),
        since: int = Query(0, ge=0, le=_INT64_MAX),
    ) -> Dict[str, Any]:
        """List archived recalled messages cleanly without auto-creating archive DB."""
        chat_filter = chatroom or session
        policy = policy_provider.get()
        meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
        if chat_filter and not policy.is_empty and is_target_excluded(
            policy, chat_filter, meta_index
        ):
            return {
                "schema": "wechat.core.v1",
                "available": True,
                "recalls": [],
                "total": 0,
                "limit": limit,
                "offset": offset,
                "has_more": False,
                "excluded": True,
            }
        arch = _get_recall_archive()
        if arch is None:
            return {
                "schema": "wechat.core.v1",
                "available": False,
                "recalls": [],
                "total": 0,
                "limit": limit,
                "offset": offset,
                "has_more": False,
            }
        since_arg = since if since > 0 else None
        if policy.is_empty:
            raw_recalls = arch.list_recalls(
                limit=limit,
                chatroom=chat_filter,
                since=since_arg,
                offset=offset,
                compact=True,
            )
            return {
                "schema": "wechat.core.v1",
                "available": True,
                "recalls": raw_recalls,
                "total": len(raw_recalls),
                "limit": limit,
                "offset": offset,
            }

        paged = filter_transform_paged_items(
            lambda lim, off: arch.list_recalls(
                limit=lim,
                chatroom=chat_filter,
                since=since_arg,
                offset=off,
                compact=True,
            ),
            lambda rec: filter_recall(policy, rec, meta_index),
            limit=limit,
            offset=offset,
            max_batch=1000,
            count_total=True,
        )
        return {
            "schema": "wechat.core.v1",
            "available": True,
            "recalls": paged.items,
            "total": paged.total,
            "limit": limit,
            "offset": offset,
            "has_more": paged.has_more,
        }

    @app.post("/api/sync")
    def post_sync() -> Dict[str, Any]:
        """Trigger database sync and return execution summary."""
        with sync_lock:
            logs = []
            if config is not None:
                try:
                    manager = SyncManager(config)
                    summary = manager.sync_all()
                    logs = [f"Synced {summary.synced}/{summary.total} databases"]
                except Exception as e:
                    safe_err = redact_sensitive(str(e))
                    logger.error("Sync error: %s", safe_err)
                    logs.append(f"Sync error: {safe_err}")

            reader.refresh()
            return {
                "status": "sync_completed",
                "timestamp": int(time.time()),
                "log": logs,
            }

    return app
