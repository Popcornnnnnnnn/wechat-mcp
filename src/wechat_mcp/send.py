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

"""Hardened outbound text sending through an optional external adapter.

No endpoint URLs, ports, or credentials are hardcoded in this module. Callers
must explicitly configure an adapter URL via arguments, environment variables
(``WECHAT_SEND_API`` / ``ONEBOT_SEND_API``), or ``config.json``
(``send_api_url``). Delivery attempts are serialized through a SQLite WAL
:class:`~wechat_mcp.reply.ledger.OutboundLedger` with atomic idempotency claims,
rate limits, quotas, quiet hours, circuit breaker, and human-approval gating.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import time
from typing import Any, Dict, Iterable, Optional, Sequence, Tuple, Union

from wechat_mcp.config import Config
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import DeliveryState, OutboundRequest
from wechat_mcp.reply.transport import HttpSendTransport
from wechat_mcp.send_policy import (
    SendSafetyPolicy,
    is_group_target,
    parse_non_negative_float,
    parse_targets,
)


class SendAdapterNotConfiguredError(RuntimeError):
    """Raised when outbound sending is requested without a configured send adapter."""


class SendTargetBlockedError(PermissionError):
    """Raised when target violates allowlist, blocklist, or group policy."""


class QueuePausedError(RuntimeError):
    """Raised when outbound delivery is paused in the queue ledger."""


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different target or body."""


class SendRateLimitedError(RuntimeError):
    """Raised when outbound delivery exceeds interval or per-minute rate limits."""


class SendQuotaExceededError(RuntimeError):
    """Raised when outbound delivery exceeds hourly or daily quotas."""


class SendQuietHoursError(PermissionError):
    """Raised when outbound delivery is blocked by quiet hours."""


class SendContentBlockedError(PermissionError):
    """Raised when message content violates length, XML, or duplicate/broadcast rules."""


class SendApprovalRequiredError(PermissionError):
    """Raised when an outbound request is rejected or lacks required approval."""


def _parse_targets(raw: Any) -> Tuple[str, ...]:
    if isinstance(raw, Iterable) and not isinstance(raw, (str, bytes)):
        return parse_targets(raw)
    return parse_targets(raw)


@dataclass(frozen=True)
class SendAdapterConfig:
    """Resolved settings for the optional external outbound send adapter."""

    api_url: Optional[str] = None
    token: Optional[str] = None
    timeout: float = 15.0
    allowed_targets: Tuple[str, ...] = ()
    blocked_targets: Tuple[str, ...] = ()

    @property
    def send_scope(self) -> str:
        if not self.api_url:
            return "disabled"
        if self.allowed_targets:
            return "allowlist"
        return "configured"

    @classmethod
    def from_env_and_config(
        cls,
        config: Optional[Config] = None,
        *,
        api_url: Optional[str] = None,
        token: Optional[str] = None,
        timeout: Optional[float] = None,
        allowed_targets: Optional[Sequence[str]] = None,
        blocked_targets: Optional[Sequence[str]] = None,
    ) -> SendAdapterConfig:
        resolved_url = (
            api_url
            or os.environ.get("WECHAT_SEND_API")
            or os.environ.get("ONEBOT_SEND_API")
            or (config.send_api_url if config else None)
            or None
        )
        resolved_token = (
            token
            or os.environ.get("WECHAT_SEND_TOKEN")
            or os.environ.get("ONEBOT_TOKEN")
            or (config.send_api_token if config else None)
            or None
        )

        env_send_timeout = os.environ.get("WECHAT_SEND_TIMEOUT")
        env_onebot_timeout = os.environ.get("ONEBOT_SEND_TIMEOUT")
        if timeout is not None:
            raw_timeout: Any = timeout
            timeout_name = "timeout"
        elif env_send_timeout is not None and env_send_timeout != "":
            raw_timeout = env_send_timeout
            timeout_name = "WECHAT_SEND_TIMEOUT"
        elif env_onebot_timeout is not None and env_onebot_timeout != "":
            raw_timeout = env_onebot_timeout
            timeout_name = "ONEBOT_SEND_TIMEOUT"
        elif config is not None and config.send_timeout_seconds is not None:
            raw_timeout = config.send_timeout_seconds
            timeout_name = "send_timeout_seconds"
        else:
            raw_timeout = 15.0
            timeout_name = "send_timeout_seconds"
        resolved_timeout = parse_non_negative_float(raw_timeout, name=timeout_name)

        if allowed_targets is not None:
            resolved_allowed = _parse_targets(allowed_targets)
        else:
            env_allowed = os.environ.get("WECHAT_SEND_ALLOWED_TARGETS")
            resolved_allowed = (
                _parse_targets(env_allowed)
                if env_allowed is not None
                else _parse_targets(config.send_allowed_targets if config else ())
            )

        if blocked_targets is not None:
            resolved_blocked = _parse_targets(blocked_targets)
        else:
            env_blocked = os.environ.get("WECHAT_SEND_BLOCKED_TARGETS")
            resolved_blocked = (
                _parse_targets(env_blocked)
                if env_blocked is not None
                else _parse_targets(config.send_blocked_targets if config else ())
            )

        return cls(
            api_url=resolved_url,
            token=resolved_token,
            timeout=resolved_timeout,
            allowed_targets=resolved_allowed,
            blocked_targets=resolved_blocked,
        )


def resolve_outbound_ledger_path(
    config: Optional[Config] = None,
    ledger_path: Optional[Union[Path, str]] = None,
) -> Path:
    """Resolve the SQLite outbound ledger path without creating directories eagerly."""
    if ledger_path:
        return Path(ledger_path).expanduser().resolve()
    env_override = os.environ.get("WECHAT_SEND_LEDGER")
    if env_override:
        return Path(env_override).expanduser().resolve()
    if config is not None:
        return (config.runtime_dir / "outbound.sqlite").resolve()
    return (Path.home() / ".local/share/wechat-mcp/runtime/outbound.sqlite").resolve()


def _raise_policy_error(status: str, info: Optional[Dict[str, Any]], target: str) -> None:
    detail = info or {}
    reason = str(detail.get("reason") or "")
    if status == "conflict":
        raise IdempotencyConflictError(
            "idempotency_key already exists for a different target or body"
        )
    if status == "staged_conflict":
        existing_meta: Dict[str, Any] = {}
        raw_meta = detail.get("metadata")
        if isinstance(raw_meta, dict):
            existing_meta = raw_meta
        elif isinstance(raw_meta, str) and raw_meta.strip():
            try:
                parsed = json.loads(raw_meta)
                if isinstance(parsed, dict):
                    existing_meta = parsed
            except json.JSONDecodeError:
                pass
        if (
            detail.get("state") == DeliveryState.STAGED.value
            and bool(existing_meta.get("draft_only"))
        ):
            raise IdempotencyConflictError(
                "idempotency_key is already staged as a draft; use a new idempotency_key to send for real"
            )
        raise IdempotencyConflictError(
            "idempotency_key is already reserved for a different draft_only mode; use a new idempotency_key"
        )
    if status == "bridge_approval_required":
        raise SendApprovalRequiredError(
            "Outbound request is awaiting approval in the external send bridge; approve or reject it there instead of resending."
        )
    if status == "paused":
        raise QueuePausedError(reason or "Outbound send queue is paused")
    if status in ("target_blocked", "group_disabled", "not_allowlisted"):
        raise SendTargetBlockedError(
            reason or f"Outbound target '{target}' blocked by policy ({status})"
        )
    if status == "content_blocked":
        raise SendContentBlockedError(
            reason or "Outbound message content blocked by policy"
        )
    if status == "quiet_hours":
        raise SendQuietHoursError(
            reason or "Outbound sending blocked during quiet hours"
        )
    if status == "rate_limited":
        raise SendRateLimitedError(reason or "Outbound send rate limit exceeded")
    if status == "quota_exceeded":
        raise SendQuotaExceededError(reason or "Outbound send quota exceeded")
    if status == "rejected":
        err = str(detail.get("last_error") or "rejected")
        raise SendApprovalRequiredError(f"Outbound request was rejected: {err}")
    raise RuntimeError(reason or f"Unexpected outbound claim status: {status}")


def send_text(
    target: str,
    body: str,
    idempotency_key: Optional[str] = None,
    timeout: Optional[float] = None,
    *,
    config: Optional[Config] = None,
    ledger: Optional[OutboundLedger] = None,
    ledger_path: Optional[Union[Path, str]] = None,
    api_url: Optional[str] = None,
    token: Optional[str] = None,
    allowed_targets: Optional[Sequence[str]] = None,
    blocked_targets: Optional[Sequence[str]] = None,
    policy: Optional[SendSafetyPolicy] = None,
    bypass_approval: bool = False,
    draft_only: bool = False,
    display_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Send one text message through the configured optional HTTP adapter.

    Guarantees:
    - Refuses to send if queue is paused, target/content/rate/quota/quiet-hours policy fails,
      or adapter URL is unconfigured.
    - Deduplicates repeated ``idempotency_key`` calls with matching ``(target, body)``.
    - Rejects reusing an existing ``idempotency_key`` for a different ``(target, body)``.
    - Atomically claims the key as ``sending`` so concurrent retries never double-send.
    """
    if not target or not isinstance(target, str) or not target.strip():
        raise ValueError("target is required")
    if not body or not isinstance(body, str):
        raise ValueError("body is required")
    clean_target = target.strip()

    key = (
        idempotency_key.strip()
        if isinstance(idempotency_key, str) and idempotency_key.strip()
        else f"{clean_target}:{int(time.time() * 1000)}:{secrets.token_hex(4)}"
    )

    if ledger is not None and ledger.is_paused():
        qstate = ledger.queue_state()
        reason = qstate.get("paused_reason") or "Outbound send queue is paused"
        raise QueuePausedError(reason)

    adapter = SendAdapterConfig.from_env_and_config(
        config=config,
        api_url=api_url,
        token=token,
        timeout=timeout,
        allowed_targets=allowed_targets,
        blocked_targets=blocked_targets,
    )
    if not adapter.api_url:
        raise SendAdapterNotConfiguredError(
            "Outbound send adapter is not configured. Set WECHAT_SEND_API or config.send_api_url."
        )

    resolved_policy = policy or SendSafetyPolicy.from_env_and_config(
        config,
        allowed_targets=allowed_targets,
        blocked_targets=blocked_targets,
    )

    # Validate adapter URL scheme before touching disk; allowlist enforcement
    # (including filehelper exemption & approval overrides) runs in claim_for_send_guarded.
    transport_allowed: Tuple[str, ...] = ()
    if resolved_policy.require_allowlist and (
        draft_only or (not bypass_approval and resolved_policy.approval_mode == "off")
    ):
        transport_allowed = tuple(sorted(resolved_policy.effective_allowlist()))

    transport = HttpSendTransport(
        api_url=adapter.api_url,
        token=adapter.token,
        timeout=adapter.timeout,
        allowed_targets=transport_allowed,
        blocked_targets=resolved_policy.blocked_targets,
    )

    active_ledger = ledger or OutboundLedger(
        resolve_outbound_ledger_path(config=config, ledger_path=ledger_path)
    )

    meta: Dict[str, Any] = {"is_group": is_group_target(clean_target)}
    if draft_only:
        meta["draft_only"] = True
    clean_display = (
        display_name.strip() if isinstance(display_name, str) and display_name.strip() else ""
    )
    if clean_display:
        meta["display_name"] = clean_display

    req = OutboundRequest(
        idempotency_key=key,
        target=clean_target,
        body=body,
        metadata=meta,
    )
    claim_status, existing = active_ledger.claim_for_send_guarded(
        req,
        resolved_policy,
        bypass_approval=bypass_approval,
        draft_only=draft_only,
    )
    if claim_status == "sent":
        return {
            "schema": "wechat.core.v1",
            "status": "ok",
            "target": clean_target,
            "idempotency_key": key,
            "deduplicated": True,
            "result": (existing or {}).get("last_error") or "",
        }
    if claim_status == "staged":
        return {
            "schema": "wechat.core.v1",
            "status": "staged",
            "draft_only": True,
            "target": clean_target,
            "idempotency_key": key,
            "deduplicated": True,
            "result": (existing or {}).get("last_error") or "staged",
        }
    if claim_status == "in_flight":
        return {
            "schema": "wechat.core.v1",
            "status": "pending",
            "target": clean_target,
            "idempotency_key": key,
            "deduplicated": True,
            "result": "delivery in progress",
        }
    if claim_status == "awaiting_approval":
        out_await: Dict[str, Any] = {
            "schema": "wechat.core.v1",
            "status": "awaiting_approval",
            "target": clean_target,
            "idempotency_key": key,
            "deduplicated": bool((existing or {}).get("deduplicated", False)),
            "result": (existing or {}).get("last_error") or "awaiting human approval",
        }
        if draft_only:
            out_await["draft_only"] = True
        return out_await
    if claim_status != "claimed":
        _raise_policy_error(claim_status, existing, clean_target)

    try:
        outcome = transport.send(req)
    except Exception as exc:
        active_ledger.mark_failed(
            key,
            repr(exc)[:500],
            circuit_breaker_threshold=resolved_policy.circuit_breaker_threshold,
        )
        raise

    if outcome.state == DeliveryState.SENT:
        active_ledger.mark_sent(key)
        status = "ok"
    elif outcome.state == DeliveryState.STAGED:
        active_ledger.mark_staged(key)
        status = "staged"
    elif outcome.state == DeliveryState.AWAITING_APPROVAL:
        active_ledger.mark_awaiting_approval(
            key,
            outcome.detail,
            metadata_update={"bridge_approval_required": True},
        )
        status = "awaiting_approval"
    else:
        active_ledger.mark_failed(
            key,
            outcome.detail,
            circuit_breaker_threshold=resolved_policy.circuit_breaker_threshold,
        )
        status = "failed"

    out: Dict[str, Any] = {
        "schema": "wechat.core.v1",
        "status": status,
        "target": clean_target,
        "idempotency_key": key,
        "deduplicated": False,
        "result": outcome.detail,
    }
    if status == "staged" or draft_only:
        out["draft_only"] = True
    return out


def approve_and_send(
    idempotency_key: str,
    *,
    config: Optional[Config] = None,
    ledger: Optional[OutboundLedger] = None,
    ledger_path: Optional[Union[Path, str]] = None,
    api_url: Optional[str] = None,
    token: Optional[str] = None,
    policy: Optional[SendSafetyPolicy] = None,
) -> Dict[str, Any]:
    """Send a previously ``awaiting_approval`` outbound record without pre-mutating its state."""
    key = (idempotency_key or "").strip()
    if not key:
        raise ValueError("idempotency_key is required")

    active_ledger = ledger or OutboundLedger(
        resolve_outbound_ledger_path(config=config, ledger_path=ledger_path)
    )
    row = active_ledger.get(key)
    if row is None:
        raise ValueError(f"Outbound request '{key}' not found")

    state = row.get("state")
    parsed_meta: Dict[str, Any] = {}
    raw_meta = row.get("metadata")
    if isinstance(raw_meta, dict):
        parsed_meta = raw_meta
    elif isinstance(raw_meta, str) and raw_meta.strip():
        try:
            parsed = json.loads(raw_meta)
            if isinstance(parsed, dict):
                parsed_meta = parsed
        except json.JSONDecodeError:
            pass

    if parsed_meta.get("bridge_approval_required"):
        raise SendApprovalRequiredError(
            "Outbound request is awaiting approval in the external send bridge; approve or reject it there instead of resending."
        )

    is_preapproved = False
    if state in (DeliveryState.PENDING.value, DeliveryState.FAILED.value):
        is_preapproved = bool(parsed_meta.get("approved"))

    if state != DeliveryState.AWAITING_APPROVAL.value and not is_preapproved:
        raise SendApprovalRequiredError(
            f"Outbound request '{key}' is in state '{state}', not awaiting_approval"
        )

    return send_text(
        row["target"],
        row["body"],
        idempotency_key=row["idempotency_key"],
        config=config,
        ledger=active_ledger,
        api_url=api_url,
        token=token,
        policy=policy,
        bypass_approval=True,
    )
