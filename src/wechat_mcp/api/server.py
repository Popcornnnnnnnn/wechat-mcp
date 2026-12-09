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
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from wechat_mcp import __version__
from wechat_mcp.config import Config, get_user_home, load_config
from wechat_mcp.crypto.sync import SyncManager
from wechat_mcp.db.dossier import DossierBuilder
from wechat_mcp.db.embeddings import build_embedding_client
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.timeline import TimelineReader
from wechat_mcp.mcp.errors import redact_sensitive
from wechat_mcp.privacy import PrivacyPolicy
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
    recall_archive = None
    if recall_path.is_file() and not recall_path.is_symlink():
        try:
            recall_archive = RecallArchive(
                base_data_dir,
                archive_path=recall_path,
                reader=reader,
                create_if_missing=False,
            )
        except Exception:
            recall_archive = None
    dossier_builder = DossierBuilder(
        reader,
        moments_reader=moments_reader,
        recall_archive=recall_archive,
        favorites_reader=favorites_reader,
        self_wxid=config.wxid if config else None,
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
        chat_kw: Dict[str, Any] = {}
        if q:
            chat_kw["query"] = q
        if is_group is not None:
            chat_kw["is_group"] = is_group
        if unread_only:
            chat_kw["unread_only"] = True
        if since_time is not None:
            chat_kw["since_time"] = since_time
        return reader.list_chats(limit=limit, offset=offset, **chat_kw)

    @app.get("/api/sessions/resolve")
    def resolve_session_endpoint(
        q: str = Query(..., min_length=1),
        limit: int = Query(10, ge=1, le=100),
    ) -> Dict[str, Any]:
        """Resolve a fuzzy name, remark, alias, or wxid into ranked session candidates."""
        return reader.resolve_session(q, limit=limit)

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
        return reader.get_messages(**msg_kw)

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
        return reader.get_context(
            username,
            server_id=server_id,
            around_time=around_time,
            before=before,
            after=after,
            compact=compact,
        )

    @app.get("/api/contacts")
    def get_contacts(
        q: str = "",
        limit: int = Query(50, ge=1, le=1000),
    ) -> List[Dict[str, Any]]:
        """Search local contact directory filtered by nickname, remark, or alias."""
        return reader.list_contacts(query=q, limit=limit)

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
        search_kw: Dict[str, Any] = {"query": q, "limit": limit}
        if session is not None:
            search_kw["session"] = session
        if since_time is not None:
            search_kw["since_time"] = since_time
        if until_time is not None:
            search_kw["until_time"] = until_time
        if offset > 0:
            search_kw["offset"] = offset
        if type_ is not None:
            search_kw["type_"] = type_
        if sender is not None:
            search_kw["sender"] = sender
        if compact:
            search_kw["compact"] = True
        return reader.search_messages(**search_kw)

    @app.get("/api/dossier/{contact}")
    def dossier_endpoint(
        contact: str,
        days: int = Query(90, ge=0, le=3650),
        max_messages: int = Query(100, ge=1, le=500),
    ) -> Dict[str, Any]:
        """Build an offline pre-meeting person dossier for a contact."""
        return dossier_builder.build(contact, days=days, max_messages=max_messages)

    @app.get("/api/favorites")
    def favorites_endpoint(
        q: Optional[str] = Query(None),
        limit: int = Query(20, ge=1, le=500),
        offset: int = Query(0, ge=0, le=_INT64_MAX),
        fav_type: Optional[str] = Query(None, alias="type"),
        tag: Optional[str] = Query(None),
    ) -> Dict[str, Any]:
        """List or search parsed WeChat Favorites from decrypted favorite.db."""
        if q and q.strip():
            return favorites_reader.search_favorites(
                q, limit=limit, offset=offset, type_filter=fav_type, tag=tag
            )
        return favorites_reader.list_favorites(
            limit=limit, offset=offset, type_filter=fav_type, tag=tag
        )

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
        policy = PrivacyPolicy.from_env_and_config(config)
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

        meta_rows = TimelineReader(reader, privacy_policy=policy)._collect_session_metadata()
        meta_map = {
            str(s.get("username") or ""): s
            for s in meta_rows
            if s.get("username")
        }
        over_limit = min(200, max(limit + offset, 50) * 2)
        raw = multimodal_index.search_hybrid(
            q,
            client=embed_client,
            mode=mode,
            kind=kind,
            session=session,
            limit=over_limit,
            offset=0,
        )
        filtered = policy.filter_index_results(raw.get("results", []), meta_map)
        paged = filtered[offset : offset + limit]
        out = dict(raw)
        out["results"] = paged
        out["total"] = len(filtered)
        out["offset"] = offset
        out["limit"] = limit
        out["has_more"] = (offset + len(paged)) < len(filtered)
        return out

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
