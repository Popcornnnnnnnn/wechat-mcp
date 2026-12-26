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

"""Small integration facade wiring parser, proposal book, ledger, and adapter."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from chatvault_mcp.workflow.adapters import ConflictError, WorkflowAdapter
from chatvault_mcp.workflow.ledger import ExecutionLedger, LedgerRecord
from chatvault_mcp.workflow.model import ActionProposal
from chatvault_mcp.workflow.parser import IngestResult, ProposalBook, WorkflowMessage
from chatvault_mcp.workflow.policy import WorkflowPolicy


class WorkflowRuntime:
    """Synthetic end-to-end workflow driver; no real ERP, calendar, or network calls."""

    def __init__(
        self,
        *,
        adapter: WorkflowAdapter,
        policy: WorkflowPolicy | None = None,
        ledger: ExecutionLedger | None = None,
        book: ProposalBook | None = None,
    ):
        self.adapter = adapter
        self.policy = policy or WorkflowPolicy()
        self.book = book or ProposalBook()
        self.ledger = ledger or ExecutionLedger(policy=self.policy, adapters={adapter.name: adapter})

    def ingest(
        self,
        message: WorkflowMessage,
        *,
        target: str,
        yesterday_orders: Sequence[Mapping[str, Any]] = (),
    ) -> IngestResult:
        state = self.adapter.read(target)
        if state is None:
            raise ConflictError(f"resource missing: {target}")
        result = self.book.ingest(
            message,
            adapter=self.adapter.name,
            target=target,
            current_fields=state.fields,
            revision=state.revision,
            yesterday_orders=yesterday_orders,
        )
        for old in result.superseded:
            self.ledger.mark_superseded(old.proposal_id, by=result.proposal.proposal_id)
        return result

    def preview(self, proposal: ActionProposal, idempotency_key: str) -> LedgerRecord:
        return self.ledger.preview(proposal, idempotency_key)

    def approve(self, idempotency_key: str, approver: str) -> LedgerRecord:
        return self.ledger.approve(idempotency_key, approver)

    def apply(self, idempotency_key: str) -> LedgerRecord:
        return self.ledger.apply(idempotency_key)

    def rollback(self, idempotency_key: str, actor: str) -> LedgerRecord:
        return self.ledger.rollback(idempotency_key, actor)

    def audit_log(self) -> list[dict[str, Any]]:
        return self.ledger.audit_log()
