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

"""Pluggable multi-tier triage: deterministic Tier 0 rules and opt-in Tier 1/2 hooks."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

from chatvault_mcp.superagent.events import (
    EVENT_FILE_RECEIVED,
    EVENT_MENTION_OR_IMPLICIT_ASK,
    EVENT_MESSAGE_ARRIVED,
    EVENT_THREAD_HEATED_UP,
)

TRIAGE_SCHEMA = "chatvault.superagent.triage.v1"
PRIORITY_P0 = "P0"
PRIORITY_P1 = "P1"
PRIORITY_P2 = "P2"
PRIORITY_P3 = "P3"

_EVENT_BASE_SCORES: Dict[str, int] = {
    EVENT_MESSAGE_ARRIVED: 10,
    EVENT_MENTION_OR_IMPLICIT_ASK: 30,
    EVENT_FILE_RECEIVED: 35,
    EVENT_THREAD_HEATED_UP: 45,
}


def _str_tuple(values: Any) -> Tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        return tuple(v.strip() for v in values.split(",") if v.strip())
    return tuple(str(v).strip() for v in values if str(v).strip())


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Tier0Rules:
    """Configurable deterministic Tier 0 scoring and suppression rules."""

    urgent_keywords: Tuple[str, ...] = ("urgent", "asap", "blocker", "紧急", "立刻", "马上")
    p0_keywords: Tuple[str, ...] = ()
    p0_senders: Tuple[str, ...] = ()
    p0_sessions: Tuple[str, ...] = ()
    p0_direct_mention: bool = False
    muted_sessions: Tuple[str, ...] = ()
    muted_senders: Tuple[str, ...] = ()
    muted_groups: bool = False
    do_not_disturb: bool = False
    keyword_score: int = 15
    max_keyword_score: int = 30
    p1_threshold: int = 60
    p2_threshold: int = 25
    p0_score: int = 95
    p0_score_cap: int = 89
    interrupt_p1: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "urgent_keywords",
            "p0_keywords",
            "p0_senders",
            "p0_sessions",
            "muted_sessions",
            "muted_senders",
        ):
            object.__setattr__(self, field_name, _str_tuple(getattr(self, field_name)))
        for field_name in ("p0_direct_mention", "muted_groups", "do_not_disturb", "interrupt_p1"):
            object.__setattr__(self, field_name, bool(getattr(self, field_name)))
        keyword_score = int(self.keyword_score)
        max_keyword_score = int(self.max_keyword_score)
        p1_threshold = int(self.p1_threshold)
        p2_threshold = int(self.p2_threshold)
        p0_score = int(self.p0_score)
        p0_score_cap = int(self.p0_score_cap)
        if keyword_score < 0 or max_keyword_score < 0:
            raise ValueError("keyword score bounds must be non-negative")
        if not 0 <= p2_threshold <= p1_threshold <= 100:
            raise ValueError("thresholds must satisfy 0 <= p2_threshold <= p1_threshold <= 100")
        if not p1_threshold < p0_score <= 100:
            raise ValueError("p0_score must exceed p1_threshold and be <= 100")
        if not 0 <= p0_score_cap < p0_score:
            raise ValueError("p0_score_cap must be below p0_score")
        object.__setattr__(self, "keyword_score", keyword_score)
        object.__setattr__(self, "max_keyword_score", max_keyword_score)
        object.__setattr__(self, "p1_threshold", p1_threshold)
        object.__setattr__(self, "p2_threshold", p2_threshold)
        object.__setattr__(self, "p0_score", p0_score)
        object.__setattr__(self, "p0_score_cap", p0_score_cap)


@dataclass(frozen=True)
class TriageResult:
    """Structured triage decision for one canonical event."""

    schema: str = TRIAGE_SCHEMA
    event_id: str = ""
    seq: int = 0
    event_type: str = ""
    session: str = ""
    tier: int = 0
    score: int = 0
    priority: str = PRIORITY_P3
    interrupt: bool = False
    suppressed: bool = False
    reasons: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "event_id": self.event_id,
            "seq": self.seq,
            "event_type": self.event_type,
            "session": self.session,
            "tier": self.tier,
            "score": self.score,
            "priority": self.priority,
            "interrupt": self.interrupt,
            "suppressed": self.suppressed,
            "reasons": list(self.reasons),
        }


class Tier0RuleTriage:
    """Deterministic rule evaluator; untrusted text can only contribute bounded keyword score."""

    tier = 0

    def __init__(self, rules: Optional[Tier0Rules] = None) -> None:
        self.rules = rules or Tier0Rules()

    def evaluate(
        self,
        event: Mapping[str, Any],
        *,
        do_not_disturb: Optional[bool] = None,
    ) -> TriageResult:
        rules = self.rules
        is_mapping = isinstance(event, Mapping)
        ev: Mapping[str, Any] = event if is_mapping else {}
        event_id = str(ev.get("event_id") or "")
        seq = _safe_int(ev.get("seq"), 0)
        event_type = str(ev.get("event_type") or "")
        session = str(ev.get("session") or "")
        sender_wxid = str(ev.get("sender_wxid") or "")
        is_group = bool(ev.get("is_group"))
        raw_details = ev.get("details")
        details: Mapping[str, Any] = raw_details if isinstance(raw_details, Mapping) else {}
        raw_data = ev.get("data")
        data: Mapping[str, Any] = raw_data if isinstance(raw_data, Mapping) else {}
        content = str(data.get("content") or "")
        content_cf = content.casefold()
        reasons: List[str] = []

        if not is_mapping:
            reasons.append("malformed_event")
        if event_type not in _EVENT_BASE_SCORES:
            reasons.append("unknown_event_type")

        score = int(_EVENT_BASE_SCORES.get(event_type, 0))
        if event_type == EVENT_MENTION_OR_IMPLICIT_ASK:
            if details.get("direct_mention"):
                score = 60
                reasons.append("direct_mention")
            else:
                score = 30
                reasons.append("implicit_question")
        if event_type == EVENT_THREAD_HEATED_UP:
            reasons.append("thread_heated_up")

        urgent_hits = [kw for kw in rules.urgent_keywords if kw.casefold() in content_cf]
        if urgent_hits:
            bonus = min(rules.max_keyword_score, rules.keyword_score * len(urgent_hits))
            score += bonus
            for kw in urgent_hits[:3]:
                reasons.append(f"keyword:{kw}")
            if bonus:
                reasons.append(f"keyword_bonus:{bonus}")

        sender_cf = sender_wxid.casefold()
        session_cf = session.casefold()
        p0_reasons: List[str] = []
        if sender_cf and any(s.casefold() == sender_cf for s in rules.p0_senders):
            p0_reasons.append("p0_sender")
        if session_cf and any(s.casefold() == session_cf for s in rules.p0_sessions):
            p0_reasons.append("p0_session")
        if rules.p0_keywords and any(k.casefold() in content_cf for k in rules.p0_keywords):
            p0_reasons.append("p0_keyword")
        if (
            rules.p0_direct_mention
            and event_type == EVENT_MENTION_OR_IMPLICIT_ASK
            and details.get("direct_mention")
            and details.get("mention_via") == "atuserlist"
        ):
            p0_reasons.append("p0_direct_mention")

        if p0_reasons:
            reasons.extend(p0_reasons)
            score = max(score, rules.p0_score)
            priority = PRIORITY_P0
        else:
            score = min(score, rules.p0_score_cap)
            if score >= rules.p1_threshold:
                priority = PRIORITY_P1
            elif score >= rules.p2_threshold:
                priority = PRIORITY_P2
            else:
                priority = PRIORITY_P3

        suppressed_reasons: List[str] = []
        if session_cf and any(s.casefold() == session_cf for s in rules.muted_sessions):
            suppressed_reasons.append("muted_session")
        if sender_cf and any(s.casefold() == sender_cf for s in rules.muted_senders):
            suppressed_reasons.append("muted_sender")
        if rules.muted_groups and is_group:
            suppressed_reasons.append("muted_group")
        dnd = rules.do_not_disturb if do_not_disturb is None else bool(do_not_disturb)
        if dnd:
            suppressed_reasons.append("do_not_disturb")

        suppressed = bool(suppressed_reasons)
        if suppressed:
            reasons.extend(suppressed_reasons)
            priority = PRIORITY_P3

        interrupt = (
            not suppressed
            and (
                priority == PRIORITY_P0
                or (rules.interrupt_p1 and priority == PRIORITY_P1)
            )
        )
        return TriageResult(
            event_id=event_id,
            seq=seq,
            event_type=event_type,
            session=session,
            tier=self.tier,
            score=max(0, min(100, int(score))),
            priority=priority,
            interrupt=interrupt,
            suppressed=suppressed,
            reasons=tuple(reasons),
        )


@runtime_checkable
class TriageHook(Protocol):
    """Optional Tier 1 (context) / Tier 2 (worker) hook interface."""

    tier: int

    def evaluate(
        self,
        event: Mapping[str, Any],
        previous: TriageResult,
    ) -> TriageResult: ...


class TriageEngine:
    """Tier 0 deterministic triage with opt-in Tier 1/2 hooks (no network/model by default)."""

    def __init__(
        self,
        rules: Optional[Tier0Rules] = None,
        *,
        tier1_hook: Optional[TriageHook] = None,
        tier2_hook: Optional[TriageHook] = None,
    ) -> None:
        self.rules = rules or Tier0Rules()
        self.tier0 = Tier0RuleTriage(self.rules)
        self.tier1_hook = tier1_hook
        self.tier2_hook = tier2_hook

    @staticmethod
    def _run_hook(
        hook: TriageHook,
        event: Mapping[str, Any],
        previous: TriageResult,
        *,
        expected_tier: int,
    ) -> TriageResult:
        updated = hook.evaluate(event, previous)
        if not isinstance(updated, TriageResult):
            raise TypeError(f"Tier {expected_tier} triage hook must return TriageResult")
        if updated.tier < expected_tier:
            updated = replace(updated, tier=expected_tier)
        return updated

    def evaluate(
        self,
        event: Mapping[str, Any],
        *,
        do_not_disturb: Optional[bool] = None,
    ) -> TriageResult:
        result = self.tier0.evaluate(event, do_not_disturb=do_not_disturb)
        if not result.suppressed and self.tier1_hook is not None:
            result = self._run_hook(
                self.tier1_hook,
                event,
                result,
                expected_tier=1,
            )
        if (
            not result.suppressed
            and self.tier2_hook is not None
            and (
                result.tier >= 1
                or result.priority in (PRIORITY_P0, PRIORITY_P1)
            )
        ):
            result = self._run_hook(
                self.tier2_hook,
                event,
                result,
                expected_tier=2,
            )
        return result

    def evaluate_many(
        self,
        events: Sequence[Mapping[str, Any]],
        *,
        do_not_disturb: Optional[bool] = None,
    ) -> List[TriageResult]:
        return [
            self.evaluate(event, do_not_disturb=do_not_disturb)
            for event in events
        ]
