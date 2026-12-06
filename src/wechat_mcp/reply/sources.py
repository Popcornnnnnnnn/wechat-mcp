# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Incoming-message sources for the reply engine."""
from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable

from wechat_mcp.reply.models import IncomingMessage

logger = logging.getLogger("wechat_mcp.reply.sources")


@runtime_checkable
class MessageSource(Protocol):
    def poll(self) -> List[IncomingMessage]: ...


class ListSource:
    """Drains a fixed list once (manual feeds and tests)."""

    def __init__(self, messages: Optional[List[IncomingMessage]] = None):
        self.messages = list(messages or [])

    def poll(self) -> List[IncomingMessage]:
        messages = self.messages
        self.messages = []
        return messages


def message_from_row(
    session: str, row: Dict[str, Any], self_wxid: str = ""
) -> IncomingMessage:
    return IncomingMessage(
        session=session,
        msg_id=int(row.get("local_id") or row.get("server_id") or 0),
        sender_wxid=str(row.get("sender_wxid") or ""),
        sender_name=str(row.get("sender") or ""),
        timestamp=int(row.get("create_time") or 0),
        text=str(row.get("content") or ""),
        msg_type=int(row.get("type") or 0),
        is_group=session.endswith("@chatroom"),
        raw=row,
    )


class ReaderPollSource:
    """Polls :class:`HistoryReader` for recent messages per session.

    The first poll only looks back ``lookback_seconds`` so a fresh start never
    replies to old history. Idempotency is enforced by the ledger, so a lost
    cursor costs a redundant read, never a duplicate reply.
    """

    def __init__(
        self,
        reader,
        self_wxid: str = "",
        sessions: Optional[List[str]] = None,
        per_session_limit: int = 50,
        all_sessions_limit: int = 30,
        lookback_seconds: int = 300,
    ):
        self.reader = reader
        self.self_wxid = self_wxid
        self.sessions = list(sessions) if sessions else None
        self.per_session_limit = max(1, int(per_session_limit))
        self.all_sessions_limit = max(1, int(all_sessions_limit))
        self.lookback_seconds = max(0, int(lookback_seconds))
        self._last_ts: Dict[str, int] = {}

    def _resolve_sessions(self) -> List[str]:
        if self.sessions is not None:
            return self.sessions
        try:
            chats = self.reader.list_chats(limit=self.all_sessions_limit)
        except Exception as e:
            logger.debug("list_chats failed: %s", e)
            return []
        return [c.get("username") for c in chats if c.get("username")]

    def poll(self) -> List[IncomingMessage]:
        out: List[IncomingMessage] = []
        now = int(time.time())
        for session in self._resolve_sessions():
            since = self._last_ts.get(session)
            if since is None:
                since = max(0, now - self.lookback_seconds)
            try:
                res = self.reader.get_messages(
                    session, limit=self.per_session_limit, since_time=since or None
                )
            except Exception as e:
                logger.debug("get_messages(%s) failed: %s", session, e)
                continue
            rows = res.get("messages", []) if isinstance(res, dict) else []
            max_ts = since
            for row in rows:
                msg = message_from_row(session, row, self.self_wxid)
                if msg.timestamp > max_ts:
                    max_ts = msg.timestamp
                if not msg.text.strip():
                    continue
                out.append(msg)
            self._last_ts[session] = max_ts
        return out
