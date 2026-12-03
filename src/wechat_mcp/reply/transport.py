# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Send transport boundary.

This is the single seam where the real WeChat send primitive plugs in. The
default :class:`NoopTransport` never sends: replies stay ``unwired`` in the
ledger so they can be delivered once a transport is configured. A
:class:`CommandTransport` drives an external helper (for example the
instrumented-client driver produced by the send-path RE) via stdin/stdout JSON.
"""
from __future__ import annotations

import json
import logging
import subprocess
from typing import Protocol, Sequence, runtime_checkable

from wechat_mcp.reply.models import DeliveryState, OutboundRequest, SendResult

logger = logging.getLogger("wechat_mcp.reply.transport")

_VALID_STATES = {state.value for state in DeliveryState}


@runtime_checkable
class SendTransport(Protocol):
    def send(self, req: OutboundRequest) -> SendResult: ...


class NoopTransport:
    """Default transport: validates the request and reports it as unwired."""

    def send(self, req: OutboundRequest) -> SendResult:
        return SendResult(DeliveryState.UNWIRED, "no transport configured")


class CommandTransport:
    """Bridge to an external send helper.

    Writes the request as a JSON object to the child's stdin and reads a JSON
    object on stdout: ``{"state": "sent"|"failed"|"unwired", "detail": "..."}``.
    A non-zero exit code is treated as ``failed``.
    """

    def __init__(self, argv: Sequence[str], timeout: float = 15.0):
        if not argv:
            raise ValueError("CommandTransport requires a non-empty argv")
        self.argv = list(argv)
        self.timeout = float(timeout)

    def send(self, req: OutboundRequest) -> SendResult:
        payload = json.dumps(
            {
                "idempotency_key": req.idempotency_key,
                "target": req.target,
                "body": req.body,
                "source_msg_id": req.source_msg_id,
                "reply_to": req.reply_to,
                "metadata": req.metadata,
            },
            ensure_ascii=False,
        )
        try:
            proc = subprocess.run(
                self.argv,
                input=payload,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except FileNotFoundError as e:
            return SendResult(DeliveryState.FAILED, f"transport not found: {e}")
        except subprocess.TimeoutExpired:
            return SendResult(
                DeliveryState.FAILED, f"transport timed out after {self.timeout}s"
            )
        except OSError as e:
            return SendResult(DeliveryState.FAILED, f"transport error: {e}")

        if proc.returncode != 0:
            detail = (proc.stderr or "").strip()[:500] or f"exit {proc.returncode}"
            return SendResult(DeliveryState.FAILED, detail)

        out = (proc.stdout or "").strip()
        if not out:
            return SendResult(DeliveryState.SENT, "")
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return SendResult(DeliveryState.SENT, out[:200])
        state = str(data.get("state", "sent")).lower()
        if state not in _VALID_STATES:
            return SendResult(DeliveryState.FAILED, f"invalid transport state {state!r}")
        return SendResult(DeliveryState(state), str(data.get("detail", ""))[:500])
