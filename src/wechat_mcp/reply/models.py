# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Typed records shared by the auto-reply pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class DeliveryState(str, Enum):
    """Lifecycle of one outbound reply in the ledger."""

    PENDING = "pending"
    SENDING = "sending"
    STAGED = "staged"
    SENT = "sent"
    FAILED = "failed"
    UNWIRED = "unwired"  # queued correctly, but no real send transport is configured
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"


@dataclass(frozen=True)
class IncomingMessage:
    """One inbound message normalized from the read layer."""

    session: str
    msg_id: int
    sender_wxid: str = ""
    sender_name: str = ""
    timestamp: int = 0
    text: str = ""
    msg_type: int = 1
    is_group: bool = False
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class OutboundRequest:
    """One reply to deliver. ``idempotency_key`` is unique per inbound message."""

    idempotency_key: str
    target: str
    body: str
    source_msg_id: Optional[int] = None
    reply_to: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SendResult:
    """Outcome reported by a transport for one request."""

    state: DeliveryState
    detail: str = ""
