# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Auto-reply engine: ingest inbound -> match rules -> enqueue -> deliver."""
from __future__ import annotations

import json
import logging
from typing import Any, Callable, Dict, Iterable, Optional

from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import (
    DeliveryState,
    IncomingMessage,
    OutboundRequest,
    SendResult,
)
from wechat_mcp.reply.rules import RuleSet
from wechat_mcp.reply.sources import MessageSource
from wechat_mcp.reply.transport import NoopTransport, SendTransport

logger = logging.getLogger("wechat_mcp.reply.engine")

_TEXT_TYPE = 1


class ReplyEngine:
    """Turns inbound text into idempotent outbound replies and delivers them."""

    def __init__(
        self,
        ledger: OutboundLedger,
        ruleset: RuleSet,
        self_wxid: str,
        transport: Optional[SendTransport] = None,
        source: Optional[MessageSource] = None,
        max_delivery_per_flush: int = 100,
        resolve_display_name: Optional[Callable[[str], str]] = None,
        allow_empty_self_wxid: bool = False,
    ):
        self.ledger = ledger
        self.ruleset = ruleset
        self.self_wxid = (self_wxid or "").strip()
        self.allow_empty_self_wxid = bool(allow_empty_self_wxid)
        self.transport = transport or NoopTransport()
        self.source = source
        self.max_delivery_per_flush = max(1, int(max_delivery_per_flush))
        self.resolve_display_name = resolve_display_name

    @staticmethod
    def idempotency_key(msg: IncomingMessage) -> str:
        return f"reply:{msg.session}:{msg.msg_id}"

    def _display_name(self, session: str, override: Optional[str]) -> str:
        """Resolve the UI-facing chat name used for search-style transports."""
        if override:
            return override
        if self.resolve_display_name:
            try:
                name = self.resolve_display_name(session)
                if name:
                    return name
            except Exception as e:
                logger.debug("display name resolve failed for %s: %s", session, e)
        return session

    def ingest(self, messages: Iterable[IncomingMessage]) -> Dict[str, int]:
        if not self.self_wxid and not self.allow_empty_self_wxid:
            raise ValueError(
                "self_wxid is required to prevent auto-reply self-loops; configure wxid or pass allow_empty_self_wxid=True"
            )
        stats = {
            "seen": 0,
            "skipped_self": 0,
            "skipped_non_text": 0,
            "skipped_invalid": 0,
            "skipped_no_match": 0,
            "queued": 0,
            "duplicates": 0,
        }
        for msg in messages:
            stats["seen"] += 1
            if msg.msg_id <= 0:
                stats["skipped_invalid"] += 1
                continue
            if not msg.sender_wxid or msg.sender_wxid == self.self_wxid:
                stats["skipped_self"] += 1
                continue
            if msg.msg_type != _TEXT_TYPE:
                stats["skipped_non_text"] += 1
                continue
            match = self.ruleset.match(msg)
            if match is None:
                stats["skipped_no_match"] += 1
                continue
            req = OutboundRequest(
                idempotency_key=self.idempotency_key(msg),
                target=msg.session,
                body=match.body,
                source_msg_id=msg.msg_id,
                reply_to=str(msg.msg_id) if match.rule.reply_quote else None,
                metadata={
                    "rule": match.rule.name,
                    "display_name": self._display_name(msg.session, match.rule.target_name),
                },
            )
            if self.ledger.enqueue(req):
                stats["queued"] += 1
            else:
                stats["duplicates"] += 1
        return stats

    @staticmethod
    def _parse_metadata(raw_meta: Any) -> Dict[str, Any]:
        if isinstance(raw_meta, dict):
            return raw_meta
        if isinstance(raw_meta, str) and raw_meta.strip():
            try:
                parsed = json.loads(raw_meta)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return {}

    def flush(self) -> Dict[str, int]:
        if self.ledger.is_paused():
            return {"paused": 1, "attempted": 0, "sent": 0, "unwired": 0, "failed": 0}
        stats = {"paused": 0, "attempted": 0, "sent": 0, "unwired": 0, "failed": 0}
        for row in self.ledger.claim_deliverable(limit=self.max_delivery_per_flush):
            req = OutboundRequest(
                idempotency_key=row["idempotency_key"],
                target=row["target"],
                body=row["body"],
                source_msg_id=row.get("source_msg_id"),
                reply_to=row.get("reply_to"),
                metadata=self._parse_metadata(row.get("metadata")),
            )
            try:
                result = self.transport.send(req)
            except Exception as e:  # a misbehaving transport must not crash the loop
                logger.error("transport raised: %s", e)
                result = SendResult(DeliveryState.FAILED, str(e))
            stats["attempted"] += 1
            if result.state == DeliveryState.SENT:
                self.ledger.mark_sent(req.idempotency_key)
                stats["sent"] += 1
            elif result.state == DeliveryState.UNWIRED:
                self.ledger.mark_unwired(req.idempotency_key, result.detail)
                stats["unwired"] += 1
            else:
                self.ledger.mark_failed(req.idempotency_key, result.detail)
                stats["failed"] += 1
        return stats

    def run_once(self) -> Dict[str, int]:
        stats: Dict[str, int] = {}
        if self.source is not None:
            ingest = self.ingest(self.source.poll())
            stats.update({f"in_{k}": v for k, v in ingest.items()})
        else:
            stats["in_seen"] = 0
        stats.update({f"out_{k}": v for k, v in self.flush().items()})
        return stats

    def counts(self) -> Dict[str, int]:
        return self.ledger.counts()

    def pause(self) -> None:
        self.ledger.set_paused(True)

    def resume(self) -> None:
        self.ledger.set_paused(False)
