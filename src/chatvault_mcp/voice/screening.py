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

"""Conservative, explicitly opt-in voice-call screening policy and orchestration.

The module never drives the desktop client by itself. A host supplies a
``CallScreeningBackend`` (for example an accessibility/audio adapter) and a
policy that is disabled by default, only auto-answers named allowlisted
callers, and always speaks a disclosure before listening.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import time
from typing import Any, Callable, Mapping, Optional, Protocol, Sequence, Tuple

DEFAULT_DISCLOSURE = "你好，我是机主的本地 AI 助理，请问有什么事、急不急？"
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _clean_text(value: object, *, max_len: int = 300) -> str:
    text = _CTRL_RE.sub(" ", str(value or ""))
    return " ".join(text.split()).strip()[:max_len]


def _entries(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return tuple(p.strip() for p in raw.split(",") if p.strip())
    if isinstance(raw, Sequence):
        return tuple(str(x).strip() for x in raw if str(x).strip())
    raise TypeError(f"Expected string or list of strings, got {type(raw).__name__}")


def _norm(value: object) -> str:
    return str(value or "").strip().casefold()


@dataclass(frozen=True)
class ScreeningPolicy:
    """Fail-closed call screening configuration; disabled unless explicitly enabled."""

    enabled: bool = False
    auto_answer: bool = False
    disclosure: str = DEFAULT_DISCLOSURE
    allowlist: Tuple[str, ...] = ()
    blocklist: Tuple[str, ...] = ()
    allow_any: bool = False
    human_only: Tuple[str, ...] = ()
    max_call_seconds: int = 120

    def __post_init__(self) -> None:
        object.__setattr__(self, "disclosure", _clean_text(self.disclosure))
        object.__setattr__(self, "allowlist", _entries(self.allowlist))
        object.__setattr__(self, "blocklist", _entries(self.blocklist))
        object.__setattr__(self, "human_only", _entries(self.human_only))
        object.__setattr__(self, "max_call_seconds", max(10, min(int(self.max_call_seconds), 3600)))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "ScreeningPolicy":
        if not isinstance(raw, Mapping):
            raise TypeError("ScreeningPolicy source must be a mapping")
        return cls(
            enabled=bool(raw.get("enabled", False)),
            auto_answer=bool(raw.get("auto_answer", False)),
            disclosure=str(raw.get("disclosure", DEFAULT_DISCLOSURE)),
            allowlist=_entries(raw.get("allowlist")),
            blocklist=_entries(raw.get("blocklist")),
            allow_any=bool(raw.get("allow_any", False)),
            human_only=_entries(raw.get("human_only") or raw.get("vip") or ()),
            max_call_seconds=int(raw.get("max_call_seconds", 120)),
        )


@dataclass(frozen=True)
class ScreeningDecision:
    action: str
    reason: str
    disclosure: Optional[str] = None


def decide_incoming_call(
    *,
    policy: ScreeningPolicy,
    caller_keys: Sequence[str],
) -> ScreeningDecision:
    """Decide whether to ignore, notify the human, or auto-answer with disclosure."""
    keys = {_norm(k) for k in caller_keys if _norm(k)}
    blocked = {_norm(x) for x in policy.blocklist}
    human = {_norm(x) for x in policy.human_only}
    allowed = {_norm(x) for x in policy.allowlist}

    if not policy.enabled:
        return ScreeningDecision("notify", "disabled")
    if keys & blocked:
        return ScreeningDecision("ignore", "blocked")
    if not policy.auto_answer:
        return ScreeningDecision("notify", "auto_answer_disabled")
    if keys & human:
        return ScreeningDecision("notify", "human_only")
    if not policy.allow_any and not (keys & allowed):
        return ScreeningDecision("notify", "not_allowlisted")
    if not policy.disclosure:
        return ScreeningDecision("notify", "missing_disclosure")
    return ScreeningDecision("auto_answer", "allowlisted", policy.disclosure)


class CallerEnded(Exception):
    """The caller disconnected during routing, recognition or playback."""


class CallScreeningBackend(Protocol):
    """Client/audio adapter used only after the policy approves auto-answer."""

    def accept_call(self) -> bool: ...

    def speak(self, text: str) -> None: ...

    def converse(self, disclosure: str, *, max_seconds: int) -> str: ...

    def hang_up(self) -> None: ...


@dataclass
class ScreeningOutcome:
    action: str
    reason: str
    answered: bool = False
    disclosure: Optional[str] = None
    transcript: str = ""
    error: Optional[str] = None
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "answered": self.answered,
            "disclosure": self.disclosure,
            "transcript": self.transcript,
            "error": self.error,
            "events": list(self.events),
        }


class VoiceCallScreener:
    """Run one call through policy, disclosure, bounded dialogue and hang-up."""

    def __init__(
        self,
        policy: ScreeningPolicy,
        *,
        notifier: Optional[Callable[[str], None]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.policy = policy
        self.notifier = notifier
        self.clock = clock

    def _event(self, outcome: ScreeningOutcome, name: str, **fields: Any) -> None:
        outcome.events.append({"event": name, "at": self.clock(), **fields})

    def _notify(self, outcome: ScreeningOutcome, reason: str) -> None:
        if self.notifier is None:
            return
        try:
            self.notifier(reason)
            self._event(outcome, "notified", reason=reason)
        except Exception as exc:  # pragma: no cover - defensive boundary
            outcome.error = _clean_text(exc)
            self._event(outcome, "notify_error", reason=reason)

    def screen_incoming_call(
        self,
        backend: Optional[CallScreeningBackend],
        *,
        caller_keys: Sequence[str],
    ) -> ScreeningOutcome:
        decision = decide_incoming_call(policy=self.policy, caller_keys=caller_keys)
        outcome = ScreeningOutcome(
            action=decision.action,
            reason=decision.reason,
            disclosure=decision.disclosure if decision.action == "auto_answer" else None,
        )
        self._event(outcome, "decision", action=decision.action, reason=decision.reason)
        if decision.action != "auto_answer":
            if decision.action == "notify":
                self._notify(outcome, decision.reason)
            return outcome
        if backend is None:
            outcome.action = "notify"
            outcome.reason = "backend_missing"
            outcome.disclosure = None
            self._notify(outcome, outcome.reason)
            return outcome

        accepted = False
        try:
            accepted = bool(backend.accept_call())
            if not accepted:
                outcome.action = "notify"
                outcome.reason = "accept_failed"
                outcome.disclosure = None
                self._notify(outcome, outcome.reason)
                return outcome
            outcome.answered = True
            self._event(outcome, "accepted")
            assert decision.disclosure is not None
            backend.speak(decision.disclosure)
            self._event(outcome, "disclosure_spoken")
            transcript = backend.converse(
                decision.disclosure,
                max_seconds=self.policy.max_call_seconds,
            )
            outcome.transcript = _clean_text(transcript, max_len=4000)
            self._event(outcome, "conversation_finished")
        except CallerEnded:
            outcome.answered = True
            outcome.reason = "ended_by_caller"
            self._event(outcome, "ended_by_caller")
        except Exception as exc:
            outcome.error = _clean_text(exc)
            outcome.reason = "backend_error"
            self._event(outcome, "error")
            if not outcome.answered:
                outcome.action = "notify"
                self._notify(outcome, outcome.reason)
        finally:
            if outcome.answered:
                try:
                    backend.hang_up()
                    self._event(outcome, "hangup")
                except Exception as exc:  # pragma: no cover - defensive boundary
                    outcome.error = _clean_text(exc)
                    self._event(outcome, "hangup_error")
        return outcome


__all__ = [
    "CallScreeningBackend",
    "CallerEnded",
    "DEFAULT_DISCLOSURE",
    "ScreeningDecision",
    "ScreeningOutcome",
    "ScreeningPolicy",
    "VoiceCallScreener",
    "decide_incoming_call",
]
