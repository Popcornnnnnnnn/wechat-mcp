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

"""Minimal SuperAgent vertical slice pipeline: ingest -> triage -> attention firewall."""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional, Sequence

from chatvault_mcp.superagent.events import EventStore
from chatvault_mcp.superagent.firewall import AttentionFirewall
from chatvault_mcp.superagent.triage import TriageEngine

CYCLE_SCHEMA = "chatvault.superagent.cycle.v1"


class SuperAgent:
    """Facade wiring the durable event queue, triage engine, and attention firewall."""

    def __init__(
        self,
        store: EventStore,
        *,
        triage: Optional[TriageEngine] = None,
        firewall: Optional[AttentionFirewall] = None,
    ) -> None:
        self.store = store
        self.triage = triage or TriageEngine()
        self.firewall = firewall or AttentionFirewall()

    def ingest_messages(
        self,
        messages: Iterable[Any],
        *,
        session: Optional[str] = None,
        session_display_name: Optional[str] = None,
        is_group: Optional[bool] = None,
        source: str = "default",
        self_wxid: str = "",
        self_names: Sequence[str] = (),
        spotlight_mode: str = "delimited",
        heat_threshold: int = 4,
        heat_min_senders: int = 2,
        heat_window_seconds: int = 120,
        heat_cooldown_seconds: int = 300,
    ) -> Dict[str, Any]:
        return self.store.ingest_messages(
            messages,
            session=session,
            session_display_name=session_display_name,
            is_group=is_group,
            source=source,
            self_wxid=self_wxid,
            self_names=self_names,
            spotlight_mode=spotlight_mode,
            heat_threshold=heat_threshold,
            heat_min_senders=heat_min_senders,
            heat_window_seconds=heat_window_seconds,
            heat_cooldown_seconds=heat_cooldown_seconds,
        )

    def ingest_from_reader(
        self,
        reader: Any,
        *,
        source: str = "reader",
        chat_limit: int = 30,
        messages_per_session: int = 40,
        self_wxid: str = "",
        self_names: Sequence[str] = (),
        spotlight_mode: str = "delimited",
        heat_threshold: int = 4,
        heat_min_senders: int = 2,
        heat_window_seconds: int = 120,
        heat_cooldown_seconds: int = 300,
        sessions: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        return self.store.ingest_from_reader(
            reader,
            source=source,
            chat_limit=chat_limit,
            messages_per_session=messages_per_session,
            self_wxid=self_wxid,
            self_names=self_names,
            spotlight_mode=spotlight_mode,
            heat_threshold=heat_threshold,
            heat_min_senders=heat_min_senders,
            heat_window_seconds=heat_window_seconds,
            heat_cooldown_seconds=heat_cooldown_seconds,
            sessions=sessions,
        )

    def process_once(
        self,
        *,
        consumer: str = "superagent",
        limit: int = 100,
        now: Optional[float] = None,
        focus_mode: Optional[bool] = None,
        do_not_disturb: Optional[bool] = None,
        ack: bool = True,
    ) -> Dict[str, Any]:
        events = self.store.drain(consumer=consumer, limit=limit)
        results = [
            self.triage.evaluate(event, do_not_disturb=do_not_disturb)
            for event in events
        ]
        pairs = list(zip(events, results))
        digest = self.firewall.evaluate(
            pairs,
            now=now,
            focus_mode=focus_mode,
        )
        last_seq = (
            int(events[-1]["seq"])
            if events
            else self.store.cursor(consumer)
        )
        acked = False
        if ack and events:
            self.store.ack(consumer, last_seq)
            acked = True
        return {
            "schema": CYCLE_SCHEMA,
            "processed": len(events),
            "acked": acked,
            "cursor": last_seq,
            "events": events,
            "triage": [result.to_dict() for result in results],
            "digest": digest,
        }
