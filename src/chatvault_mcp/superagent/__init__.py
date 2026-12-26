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

"""SuperAgent event-bus and attention-firewall design spike."""
from chatvault_mcp.superagent.events import (
    EVENT_FILE_RECEIVED,
    EVENT_MENTION_OR_IMPLICIT_ASK,
    EVENT_MESSAGE_ARRIVED,
    EVENT_SCHEMA,
    EVENT_THREAD_HEATED_UP,
    EVENT_TYPES,
    INGEST_SCHEMA,
    EventStore,
    generate_message_events,
)
from chatvault_mcp.superagent.firewall import (
    DIGEST_SCHEMA,
    AttentionFirewall,
    AttentionPolicy,
)
from chatvault_mcp.superagent.pipeline import CYCLE_SCHEMA, SuperAgent
from chatvault_mcp.superagent.triage import (
    PRIORITY_P0,
    PRIORITY_P1,
    PRIORITY_P2,
    PRIORITY_P3,
    TRIAGE_SCHEMA,
    Tier0RuleTriage,
    Tier0Rules,
    TriageEngine,
    TriageHook,
    TriageResult,
)

__all__ = [
    "CYCLE_SCHEMA",
    "DIGEST_SCHEMA",
    "EVENT_FILE_RECEIVED",
    "EVENT_MENTION_OR_IMPLICIT_ASK",
    "EVENT_MESSAGE_ARRIVED",
    "EVENT_SCHEMA",
    "EVENT_THREAD_HEATED_UP",
    "EVENT_TYPES",
    "INGEST_SCHEMA",
    "PRIORITY_P0",
    "PRIORITY_P1",
    "PRIORITY_P2",
    "PRIORITY_P3",
    "TRIAGE_SCHEMA",
    "AttentionFirewall",
    "AttentionPolicy",
    "EventStore",
    "SuperAgent",
    "Tier0RuleTriage",
    "Tier0Rules",
    "TriageEngine",
    "TriageHook",
    "TriageResult",
    "generate_message_events",
]
