# Copyright (C) 2026 chatvault-mcp contributors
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

"""Attention firewall: focus/quiet batching, configurable P0 interrupts, and digest output."""
from __future__ import annotations

from dataclasses import dataclass
import re
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from chatvault_mcp.mcp.spotlighting import DATA_ORIGIN_UNTRUSTED_CHAT

from chatvault_mcp.superagent.triage import (
    PRIORITY_P0,
    PRIORITY_P1,
    PRIORITY_P2,
    PRIORITY_P3,
    TriageResult,
)

DIGEST_SCHEMA = "chatvault.superagent.digest.v1"

_PRIORITY_RANK = {
    PRIORITY_P0: 0,
    PRIORITY_P1: 1,
    PRIORITY_P2: 2,
    PRIORITY_P3: 3,
}
_HHMM_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def _parse_hhmm(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    match = _HHMM_RE.match(str(value).strip())
    if not match:
        raise ValueError(f"Invalid quiet-hours time {value!r}; expected HH:MM")
    return int(match.group(1)) * 60 + int(match.group(2))


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class AttentionPolicy:
    """Configurable focus/quiet/P0 attention firewall policy."""

    focus_mode: bool = False
    quiet_start: Optional[str] = None
    quiet_end: Optional[str] = None
    utc_offset_minutes: int = 0
    p0_interrupt_in_focus: bool = True
    p0_interrupt_in_quiet: bool = True

    def __post_init__(self) -> None:
        start = _parse_hhmm(self.quiet_start)
        end = _parse_hhmm(self.quiet_end)
        if (self.quiet_start is None) != (self.quiet_end is None):
            raise ValueError("quiet_start and quiet_end must be configured together")
        if start is not None and end is not None and start == end:
            raise ValueError("quiet_start and quiet_end must differ")
        object.__setattr__(self, "focus_mode", bool(self.focus_mode))
        object.__setattr__(self, "p0_interrupt_in_focus", bool(self.p0_interrupt_in_focus))
        object.__setattr__(self, "p0_interrupt_in_quiet", bool(self.p0_interrupt_in_quiet))
        object.__setattr__(self, "utc_offset_minutes", int(self.utc_offset_minutes))

    def quiet_minutes(self) -> Optional[Tuple[int, int]]:
        if self.quiet_start is None:
            return None
        start = _parse_hhmm(self.quiet_start)
        end = _parse_hhmm(self.quiet_end)
        assert start is not None and end is not None
        return start, end


def _minute_of_day(now_ts: int, offset_minutes: int) -> int:
    return ((int(now_ts) // 60) + int(offset_minutes)) % 1440


def _in_quiet_window(minute: int, start: int, end: int) -> bool:
    if start < end:
        return start <= minute < end
    return minute >= start or minute < end


def _untrusted_preview(content: Any, *, max_len: int = 140) -> str:
    text = str(content or "")
    kept_lines = [
        line
        for line in text.splitlines()
        if not line.startswith("<<<UNTRUSTED_EXTERNAL_DATA_")
        and not line.startswith("<<<END_UNTRUSTED_EXTERNAL_DATA_")
    ]
    cleaned = " ".join(" ".join(kept_lines).split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _summary_for(event: Mapping[str, Any], result: TriageResult) -> Dict[str, Any]:
    raw_details = event.get("details")
    details: Mapping[str, Any] = raw_details if isinstance(raw_details, Mapping) else {}
    raw_data = event.get("data")
    data: Mapping[str, Any] = raw_data if isinstance(raw_data, Mapping) else {}
    return {
        "event_id": str(event.get("event_id") or result.event_id),
        "seq": _safe_int(event.get("seq", result.seq), result.seq),
        "event_type": str(event.get("event_type") or result.event_type),
        "occurred_at": _safe_int(event.get("occurred_at"), 0),
        "session": str(event.get("session") or result.session),
        "is_group": bool(event.get("is_group")),
        "priority": result.priority,
        "score": result.score,
        "tier": result.tier,
        "reasons": list(result.reasons),
        "details": dict(details),
        "preview": _untrusted_preview(data.get("content")),
        "content_trust": DATA_ORIGIN_UNTRUSTED_CHAT,
        "untrusted_data": True,
    }


class AttentionFirewall:
    """Route triaged events to P0 interrupts or a batched digest without sending notifications."""

    def __init__(self, policy: Optional[AttentionPolicy] = None) -> None:
        self.policy = policy or AttentionPolicy()

    def evaluate(
        self,
        items: Sequence[Tuple[Mapping[str, Any], TriageResult]],
        *,
        now: Optional[float] = None,
        focus_mode: Optional[bool] = None,
    ) -> Dict[str, Any]:
        policy = self.policy
        now_ts = int(now if now is not None else time.time())
        focus = policy.focus_mode if focus_mode is None else bool(focus_mode)
        quiet = False
        quiet_minutes = policy.quiet_minutes()
        if quiet_minutes is not None:
            start, end = quiet_minutes
            minute = _minute_of_day(now_ts, policy.utc_offset_minutes)
            quiet = _in_quiet_window(minute, start, end)
        mode = "focus" if focus else ("quiet" if quiet else "normal")

        immediate: List[Dict[str, Any]] = []
        batched: List[Dict[str, Any]] = []
        suppressed_ids: List[str] = []
        malformed = 0
        total = 0
        for item in items or ():
            total += 1
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                malformed += 1
                continue
            event, result = item
            if not isinstance(result, TriageResult):
                malformed += 1
                continue
            ev: Mapping[str, Any] = event if isinstance(event, Mapping) else {}
            if result.suppressed:
                suppressed_ids.append(str(ev.get("event_id") or result.event_id))
                continue
            summary = _summary_for(ev, result)
            if mode == "normal":
                if result.interrupt:
                    immediate.append(summary)
                else:
                    summary["batch_reason"] = "non_interrupting"
                    batched.append(summary)
                continue

            is_p0 = result.priority == PRIORITY_P0
            p0_immediate = is_p0 and (
                (mode == "focus" and policy.p0_interrupt_in_focus)
                or (mode == "quiet" and policy.p0_interrupt_in_quiet)
            )
            if p0_immediate:
                immediate.append(summary)
            else:
                summary["batch_reason"] = (
                    "focus_mode" if mode == "focus" else "quiet_hours"
                )
                batched.append(summary)

        def _order(entry: Mapping[str, Any]) -> Tuple[int, int, str]:
            return (
                _PRIORITY_RANK.get(str(entry.get("priority") or ""), 9),
                _safe_int(entry.get("seq"), 0),
                str(entry.get("event_id") or ""),
            )

        immediate.sort(key=_order)
        batched.sort(key=_order)
        return {
            "schema": DIGEST_SCHEMA,
            "generated_at": now_ts,
            "mode": mode,
            "focus_mode": focus,
            "quiet_hours": quiet,
            "notification_sent": False,
            "policy": {
                "focus_mode": policy.focus_mode,
                "quiet_start": policy.quiet_start,
                "quiet_end": policy.quiet_end,
                "p0_interrupt_in_focus": policy.p0_interrupt_in_focus,
                "p0_interrupt_in_quiet": policy.p0_interrupt_in_quiet,
            },
            "interrupts": immediate,
            "digest": {
                "title": f"SuperAgent digest ({mode})",
                "count": len(batched),
                "items": batched,
            },
            "suppressed_count": len(suppressed_ids),
            "suppressed_event_ids": suppressed_ids,
            "summary": {
                "total": total,
                "immediate": len(immediate),
                "batched": len(batched),
                "suppressed": len(suppressed_ids),
                "malformed": malformed,
            },
        }
