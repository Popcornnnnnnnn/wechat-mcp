# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Auto-reply pipeline: durable outbound ledger + rule engine + pluggable transport."""
from wechat_mcp.reply.engine import ReplyEngine
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import (
    DeliveryState,
    IncomingMessage,
    OutboundRequest,
    SendResult,
)
from wechat_mcp.reply.rules import ReplyRule, RuleMatch, RuleSet
from wechat_mcp.reply.sources import (
    ListSource,
    MessageSource,
    ReaderPollSource,
    message_from_row,
)
from wechat_mcp.reply.transport import (
    CommandTransport,
    HttpSendTransport,
    NoopTransport,
    SendTransport,
)

__all__ = [
    "ReplyEngine",
    "OutboundLedger",
    "DeliveryState",
    "IncomingMessage",
    "OutboundRequest",
    "SendResult",
    "ReplyRule",
    "RuleMatch",
    "RuleSet",
    "ListSource",
    "MessageSource",
    "ReaderPollSource",
    "message_from_row",
    "CommandTransport",
    "HttpSendTransport",
    "NoopTransport",
    "SendTransport",
]
