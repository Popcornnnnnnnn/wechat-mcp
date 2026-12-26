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

"""Policy-verified bidirectional business workflow runtime (issue #65 spike)."""

from chatvault_mcp.workflow.adapters import (
    AdapterError,
    ConflictError,
    InMemoryOrderAdapter,
    ResourceState,
    WorkflowAdapter,
)
from chatvault_mcp.workflow.ledger import (
    ApprovalConflictError,
    ExecutionLedger,
    ExecutionState,
    IdempotencyConflictError,
    InvalidTransitionError,
    LedgerError,
    LedgerRecord,
    NoAutoReplayError,
    SupersededProposalError,
    record_projection,
)
from chatvault_mcp.workflow.model import (
    ActionProposal,
    EvidenceRef,
    FieldChange,
    Precondition,
    proposal_digest,
    seal_proposal,
    supersede_proposal,
)
from chatvault_mcp.workflow.parser import (
    IngestResult,
    ProposalBook,
    WorkflowMessage,
    message_evidence,
    parse_update_order_proposal,
)
from chatvault_mcp.workflow.policy import (
    FieldRule,
    PolicyError,
    WorkflowPolicy,
    default_field_rules,
    redact_proposal,
)
from chatvault_mcp.workflow.runtime import WorkflowRuntime

__all__ = [
    "ActionProposal",
    "AdapterError",
    "ApprovalConflictError",
    "ConflictError",
    "EvidenceRef",
    "ExecutionLedger",
    "ExecutionState",
    "FieldChange",
    "FieldRule",
    "IdempotencyConflictError",
    "IngestResult",
    "InMemoryOrderAdapter",
    "InvalidTransitionError",
    "LedgerError",
    "LedgerRecord",
    "NoAutoReplayError",
    "PolicyError",
    "Precondition",
    "ProposalBook",
    "ResourceState",
    "SupersededProposalError",
    "WorkflowAdapter",
    "WorkflowMessage",
    "WorkflowPolicy",
    "WorkflowRuntime",
    "default_field_rules",
    "message_evidence",
    "parse_update_order_proposal",
    "proposal_digest",
    "record_projection",
    "redact_proposal",
    "seal_proposal",
    "supersede_proposal",
]
