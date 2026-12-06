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
:class:`~wechat_mcp.reply.ledger.OutboundLedger` with atomic idempotency keys
and target allowlist/blocklist checks.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import time
from typing import Any, Dict, Iterable, Optional, Sequence, Tuple, Union

from wechat_mcp.config import Config
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import DeliveryState, OutboundRequest
from wechat_mcp.reply.transport import HttpSendTransport


class SendAdapterNotConfiguredError(RuntimeError):
    """Raised when outbound sending is requested without a configured send adapter."""


class SendTargetBlockedError(PermissionError):
    """Raised when target violates send_allowed_targets or send_blocked_targets."""


class QueuePausedError(RuntimeError):
    """Raised when outbound delivery is paused in the queue ledger."""


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different target or body."""


def _parse_targets(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return tuple(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, Iterable):
        return tuple(str(item).strip() for item in raw if str(item).strip())
    return ()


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

        raw_timeout = (
            timeout
            if timeout is not None
            else os.environ.get("WECHAT_SEND_TIMEOUT")
            or os.environ.get("ONEBOT_SEND_TIMEOUT")
            or (config.send_timeout_seconds if config else 15.0)
        )
        resolved_timeout = float(raw_timeout)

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


def _check_target_policy(target: str, adapter: SendAdapterConfig) -> None:
    if target in adapter.blocked_targets:
        raise SendTargetBlockedError(f"Outbound target '{target}' is in send_blocked_targets")
    if adapter.allowed_targets and target not in adapter.allowed_targets:
        raise SendTargetBlockedError(f"Outbound target '{target}' is not in send_allowed_targets")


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
) -> Dict[str, Any]:
    """Send one text message through the configured optional HTTP adapter.

    Guarantees:
    - Refuses to send if queue is paused, target violates policy, or adapter URL is unconfigured.
    - Deduplicates repeated ``idempotency_key`` calls with matching ``(target, body)``.
    - Rejects reusing an existing ``idempotency_key`` for a different ``(target, body)``.
    """
    if not target or not isinstance(target, str) or not target.strip():
        raise ValueError("target is required")
    if not body or not isinstance(body, str):
        raise ValueError("body is required")

    key = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else f"{target}:{int(time.time() * 1000)}"

    active_ledger = ledger or OutboundLedger(resolve_outbound_ledger_path(config=config, ledger_path=ledger_path))

    if active_ledger.is_paused():
        raise QueuePausedError("Outbound send queue is paused")

    existing = active_ledger.get(key)
    if existing is not None:
        if existing["target"] != target or existing["body"] != body:
            raise IdempotencyConflictError(
                "idempotency_key already exists for a different target or body"
            )
        if existing["state"] == DeliveryState.SENT.value:
            return {
                "schema": "wechat.core.v1",
                "status": "ok",
                "target": target,
                "idempotency_key": key,
                "deduplicated": True,
                "result": existing.get("last_error") or "",
            }
        if existing["state"] == DeliveryState.PENDING.value:
            return {
                "schema": "wechat.core.v1",
                "status": "pending",
                "target": target,
                "idempotency_key": key,
                "deduplicated": True,
                "result": "delivery in progress",
            }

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

    _check_target_policy(target, adapter)

    req = OutboundRequest(idempotency_key=key, target=target, body=body)
    inserted = active_ledger.enqueue(req)
    if not inserted:
        # Another concurrent writer inserted this key; re-read before deciding.
        raced = active_ledger.get(key)
        if raced is not None:
            if raced["target"] != target or raced["body"] != body:
                raise IdempotencyConflictError(
                    "idempotency_key already exists for a different target or body"
                )
            if raced["state"] == DeliveryState.SENT.value:
                return {
                    "schema": "wechat.core.v1",
                    "status": "ok",
                    "target": target,
                    "idempotency_key": key,
                    "deduplicated": True,
                    "result": raced.get("last_error") or "",
                }
            if raced["state"] == DeliveryState.PENDING.value:
                return {
                    "schema": "wechat.core.v1",
                    "status": "pending",
                    "target": target,
                    "idempotency_key": key,
                    "deduplicated": True,
                    "result": "delivery in progress",
                }

    transport = HttpSendTransport(
        api_url=adapter.api_url,
        token=adapter.token,
        timeout=adapter.timeout,
        allowed_targets=adapter.allowed_targets,
        blocked_targets=adapter.blocked_targets,
    )
    outcome = transport.send(req)
    if outcome.state == DeliveryState.SENT:
        active_ledger.mark_sent(key)
        status = "ok"
    else:
        active_ledger.mark_failed(key, outcome.detail)
        status = "failed"

    return {
        "schema": "wechat.core.v1",
        "status": status,
        "target": target,
        "idempotency_key": key,
        "deduplicated": False,
        "result": outcome.detail,
    }
