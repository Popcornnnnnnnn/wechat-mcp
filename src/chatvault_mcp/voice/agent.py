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

"""Owner-selected facts and one pending direction at a time for a live call."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import threading
import time

from chatvault_mcp.private_files import open_private_input


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate agent option")
    return result


def _line(value: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
        raise ValueError("Expected a short, single-line message")
    return value.strip()


@dataclass(frozen=True)
class AgentOptions:
    public_facts: tuple[str, ...] = ()
    steering: bool = False
    follow_up: bool = False

    @classmethod
    def read(cls, path: Path) -> AgentOptions:
        with open_private_input(path, require_owner=True, mode="rb") as source:
            data = source.read(16385)
        if len(data) > 16384:
            raise ValueError("Agent file exceeds 16 KiB")
        try:
            obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
        except (UnicodeError, RecursionError, json.JSONDecodeError):
            raise ValueError("Invalid agent JSON") from None
        if not isinstance(obj, dict) or obj.keys() - {"public_facts", "steering", "follow_up"}:
            raise ValueError("Allowed agent fields: public_facts, steering, follow_up")
        facts = obj.get("public_facts", [])
        if not isinstance(facts, list) or len(facts) > 12:
            raise ValueError("Expected up to 12 public facts")
        if any(type(obj.get(k, False)) is not bool for k in ("steering", "follow_up")):
            raise ValueError("Agent switches must be JSON booleans")
        return cls(tuple(_line(item, 120) for item in facts), obj.get("steering", False), obj.get("follow_up", False))


class Steering:
    """The HTTP thread can queue one direction. Only the Live loop can send it."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state = "inactive"
        self._paused = False
        self._id = None
        self._text = ""
        self._since = 0.0

    def status(self) -> str:
        with self._lock:
            return "paused" if self._paused else self._state

    def submit(self, text: str) -> str:
        text = _line(text, 120)
        with self._lock:
            if self._paused or self._state not in ("ready", "accepted", "failed", "unknown"):
                raise RuntimeError("Call unavailable or instruction pending")
            self._id = "owner_" + secrets.token_hex(12)
            self._state, self._text, self._since = "queued", text, time.monotonic()
            return self._id

    def take(self, ready: bool) -> dict | None:
        with self._lock:
            if self._state == "ended":
                return None
            self._paused = not ready
            now = time.monotonic()
            if self._state == "sent":
                if now - self._since >= 8:
                    self._state = "unknown"
                return None
            if not ready:
                if self._state == "queued":
                    self._state, self._text = "failed", ""
                return None
            if self._state == "inactive":
                self._state = "ready"
            if self._state != "queued":
                return None
            text, self._text = self._text, ""
            if now - self._since > 2:
                self._state = "failed"
                return None
            self._state = "sending"
            return {
                "event_id": self._id, "type": "session.instructions.append", "delegation_id": None,
                "content": "Owner direction for this turn, respond naturally without reading the instruction aloud: " + text,
            }

    def sent(self, event_id: str, *, uncertain: bool = False) -> None:
        with self._lock:
            if self._state == "sending" and self._id == event_id:
                self._state = "unknown" if uncertain else "sent"
                self._since = time.monotonic()

    def acknowledge(self, event_id: str, *, accepted: bool) -> None:
        with self._lock:
            if self._state in ("sending", "sent", "unknown") and self._id == event_id:
                self._state = "accepted" if accepted else "failed"

    def end(self) -> None:
        with self._lock:
            self._paused = False
            self._state, self._text = "ended", ""
