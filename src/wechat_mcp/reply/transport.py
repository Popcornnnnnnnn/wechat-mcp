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
import urllib.error
import urllib.parse
import urllib.request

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
            return SendResult(DeliveryState.FAILED, "empty response from command transport")
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            return SendResult(DeliveryState.FAILED, f"invalid JSON from command transport: {out[:200]}")
        if not isinstance(data, dict) or "state" not in data:
            return SendResult(DeliveryState.FAILED, f"missing state field in command transport response: {out[:200]}")
        state = str(data["state"]).lower()
        if state not in _VALID_STATES:
            return SendResult(DeliveryState.FAILED, f"invalid transport state {state!r}")
        return SendResult(DeliveryState(state), str(data.get("detail", ""))[:500])


class HttpSendTransport:
    """Optional HTTP adapter (e.g. OneBot-compatible ``POST /send_private_msg``).

    Enforces target allowlists/blocklists and strict JSON status verification
    before claiming ``sent``. Never hardcodes credentials or endpoints.
    """

    def __init__(
        self,
        api_url: str,
        token: str | None = None,
        timeout: float = 15.0,
        allowed_targets: Sequence[str] = (),
        blocked_targets: Sequence[str] = (),
    ):
        parsed = urllib.parse.urlparse(api_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("api_url must be a valid http:// or https:// URL")
        self.api_url = api_url
        self.token = token or None
        self.timeout = float(timeout)
        self.allowed_targets = frozenset(t.strip() for t in allowed_targets if t and t.strip())
        self.blocked_targets = frozenset(t.strip() for t in blocked_targets if t and t.strip())

    def send(self, req: OutboundRequest) -> SendResult:
        if req.target in self.blocked_targets:
            return SendResult(DeliveryState.FAILED, "target is blocked")
        if self.allowed_targets and req.target not in self.allowed_targets:
            return SendResult(DeliveryState.FAILED, "target is not in allowed_targets")

        meta = req.metadata if isinstance(req.metadata, dict) else {}
        draft_only = bool(meta.get("draft_only"))
        display_name = str(meta.get("display_name") or "").strip()
        is_group = meta.get("is_group")

        parsed_path = urllib.parse.urlparse(self.api_url).path.rstrip("/")
        use_bridge_schema = draft_only or parsed_path.endswith("/send")
        if use_bridge_schema:
            payload: dict[str, object] = {
                "target": req.target,
                "text": req.body,
                "draft_only": draft_only,
            }
            if display_name:
                payload["display_name"] = display_name
            if isinstance(is_group, bool):
                payload["is_group"] = is_group
        else:
            payload = {
                "user_id": req.target,
                "message": [{"type": "text", "data": {"text": req.body}}],
            }

        request = urllib.request.Request(
            self.api_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            method="POST",
        )
        request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                http_status = getattr(response, "status", None)
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace") if error.fp else str(error)
            return SendResult(DeliveryState.FAILED, f"HTTP {error.code}: {detail.strip()[:400]}")
        except Exception as error:
            return SendResult(DeliveryState.FAILED, repr(error)[:500])

        stripped = raw.strip()
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return SendResult(
                DeliveryState.FAILED, f"invalid JSON response from send adapter: {stripped[:200]}"
            )

        if not isinstance(data, dict):
            return SendResult(DeliveryState.FAILED, f"unexpected response payload: {stripped[:200]}")

        status_str = str(data.get("status", "")).strip().lower()
        if status_str == "approval_required" or (
            http_status == 202 and (data.get("approval_id") or status_str != "ok")
        ):
            approval_id = str(data.get("approval_id") or "").strip()
            detail = (
                f"bridge_approval_required:{approval_id}"
                if approval_id
                else "bridge_approval_required"
            )
            return SendResult(DeliveryState.AWAITING_APPROVAL, detail[:500])

        status_ok = status_str == "ok"
        retcode_ok = "retcode" not in data or data.get("retcode") == 0
        raw_state = data.get("state")
        state_present = raw_state is not None and str(raw_state).strip() != ""
        state_val = str(raw_state or "").strip().lower()

        if draft_only:
            confirmed_staged = (
                state_val == "staged" if state_present else data.get("draft_only") is True
            )
            if status_ok and retcode_ok and confirmed_staged:
                return SendResult(DeliveryState.STAGED, stripped[:500])
            return SendResult(
                DeliveryState.FAILED,
                f"draft_only rejected: adapter did not confirm staged state ({stripped[:400]})",
            )

        if status_ok and retcode_ok:
            if state_val == "staged":
                return SendResult(DeliveryState.STAGED, stripped[:500])
            return SendResult(DeliveryState.SENT, stripped[:500])
        return SendResult(DeliveryState.FAILED, stripped[:500])
