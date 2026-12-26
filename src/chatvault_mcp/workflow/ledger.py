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

"""In-memory idempotent execution ledger with approval state transitions and audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import re
import threading
import time
from typing import Any, Callable, Mapping

from chatvault_mcp.privacy import redact_data, redact_sensitive
from chatvault_mcp.workflow.adapters import AdapterError, ConflictError, WorkflowAdapter
from chatvault_mcp.workflow.model import ActionProposal, proposal_digest
from chatvault_mcp.workflow.policy import PolicyError, WorkflowPolicy

_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class ExecutionState(str, Enum):
    PREVIEW = "preview"
    APPROVED = "approved"
    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    UNCERTAIN = "uncertain"
    ROLLED_BACK = "rolled_back"


class LedgerError(Exception):
    """Base class for workflow ledger errors."""


class IdempotencyConflictError(LedgerError):
    """The same idempotency key was reused for a different proposal."""


class InvalidTransitionError(LedgerError):
    """The requested state transition is not permitted."""


class ApprovalConflictError(LedgerError):
    """An already-approved proposal was claimed by a different approver."""


class SupersededProposalError(LedgerError):
    """The proposal was superseded or cancelled and must not be executed."""


class NoAutoReplayError(LedgerError):
    """A failed, uncertain, or rolled-back operation cannot be replayed with the same key."""


@dataclass
class LedgerRecord:
    idempotency_key: str = field(repr=False)
    request_hash: str
    proposal: ActionProposal
    state: ExecutionState
    approver: str | None = None
    reason: str | None = None
    attempts: int = 0
    created_at: float = 0.0
    updated_at: float = 0.0
    receipt: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    at: float
    event: str
    key: str | None = field(repr=False)
    proposal_id: str | None
    actor: str | None
    state: str | None
    detail: str


def _key_hash(key: str | None) -> str | None:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16] if key else None


def record_projection(record: LedgerRecord) -> dict[str, Any]:
    """Return a redacted, payload-safe view suitable for logs and receipts."""
    proposal = record.proposal
    data = {
        "idempotency_key_hash": _key_hash(record.idempotency_key),
        "proposal_id": proposal.proposal_id,
        "proposal_status": proposal.status,
        "state": record.state.value,
        "reason": record.reason,
        "approver": record.approver,
        "attempts": record.attempts,
        "intent": proposal.intent,
        "adapter": proposal.adapter,
        "target": proposal.target,
        "summary": proposal.summary,
        "requires_confirmation": proposal.requires_confirmation,
        "confidence": proposal.confidence,
        "missing_fields": list(proposal.missing_fields),
        "preconditions": proposal.preconditions.model_dump(mode="json"),
        "pre_state": proposal.pre_state,
        "post_state": proposal.post_state,
        "diff": [change.model_dump(mode="json") for change in proposal.diff],
        "evidence": [item.model_dump(mode="json") for item in proposal.evidence],
        "supersedes": proposal.supersedes,
        "superseded_by": proposal.superseded_by,
        "receipt": record.receipt,
    }
    return redact_data(data)


class ExecutionLedger:
    """Single-process ledger: preview -> approved -> applied/failed/rolled_back."""

    def __init__(
        self,
        *,
        policy: WorkflowPolicy,
        adapters: Mapping[str, WorkflowAdapter],
        clock: Callable[[], float] | None = None,
    ):
        self.policy = policy
        self._adapters = dict(adapters)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._records: dict[str, LedgerRecord] = {}
        self._superseded: dict[str, str | None] = {}
        self._audit: list[AuditEvent] = []

    @staticmethod
    def _check_key(idempotency_key: str) -> None:
        if not isinstance(idempotency_key, str) or not _KEY_RE.match(idempotency_key):
            raise LedgerError("invalid idempotency key")

    def _now(self) -> float:
        return float(self._clock())

    def _append_audit(
        self,
        event: str,
        *,
        key: str | None,
        proposal_id: str | None,
        actor: str | None = None,
        state: str | None = None,
        detail: str = "",
    ) -> None:
        self._audit.append(
            AuditEvent(
                seq=len(self._audit) + 1,
                at=self._now(),
                event=event,
                key=key,
                proposal_id=proposal_id,
                actor=actor,
                state=state,
                detail=redact_sensitive(detail),
            )
        )

    def _audit_record(self, event: str, record: LedgerRecord, *, actor: str | None = None, detail: str = "") -> None:
        self._append_audit(
            event,
            key=record.idempotency_key,
            proposal_id=record.proposal.proposal_id,
            actor=actor,
            state=record.state.value,
            detail=detail,
        )

    def get(self, idempotency_key: str) -> LedgerRecord | None:
        with self._lock:
            return self._records.get(idempotency_key)

    def preview(self, proposal: ActionProposal, idempotency_key: str) -> LedgerRecord:
        self._check_key(idempotency_key)
        if proposal.status != "preview":
            raise InvalidTransitionError("only preview proposals can enter the ledger")
        if proposal.proposal_id in self._superseded:
            raise SupersededProposalError(proposal.proposal_id)
        self.policy.validate_proposal(proposal)
        if proposal.adapter not in self._adapters:
            raise PolicyError(f"adapter_not_registered:{proposal.adapter}")
        request_hash = proposal_digest(proposal)
        with self._lock:
            existing = self._records.get(idempotency_key)
            if existing is not None:
                if existing.request_hash != request_hash:
                    raise IdempotencyConflictError(
                        "idempotency key already bound to a different proposal"
                    )
                return existing
            now = self._now()
            record = LedgerRecord(
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                proposal=proposal,
                state=ExecutionState.PREVIEW,
                created_at=now,
                updated_at=now,
            )
            self._records[idempotency_key] = record
            self._audit_record("previewed", record, detail="proposal recorded for review")
            return record

    def mark_superseded(self, proposal_id: str, *, by: str | None) -> None:
        """Close pending records for a superseded proposal; applied effects stay visible."""
        with self._lock:
            self._superseded[proposal_id] = by
            matched = False
            for record in self._records.values():
                if record.proposal.proposal_id != proposal_id:
                    continue
                matched = True
                if record.state in (ExecutionState.PREVIEW, ExecutionState.APPROVED):
                    record.state = ExecutionState.FAILED
                    record.reason = "superseded"
                    record.updated_at = self._now()
                    self._audit_record(
                        "superseded",
                        record,
                        detail=f"superseded_by={by or 'cancelled'}",
                    )
            if not matched:
                self._append_audit(
                    "superseded",
                    key=None,
                    proposal_id=proposal_id,
                    detail=f"superseded_by={by or 'cancelled'}",
                )

    def approve(self, idempotency_key: str, approver: str) -> LedgerRecord:
        self._check_key(idempotency_key)
        self.policy.validate_approver(approver)
        with self._lock:
            record = self._records.get(idempotency_key)
            if record is None:
                raise InvalidTransitionError("unknown idempotency key")
            if record.proposal.proposal_id in self._superseded:
                raise SupersededProposalError(record.proposal.proposal_id)
            if record.state == ExecutionState.APPROVED:
                if record.approver != approver:
                    raise ApprovalConflictError("already approved by a different approver")
                return record
            if record.state != ExecutionState.PREVIEW:
                raise InvalidTransitionError(f"cannot approve from state {record.state.value}")
            self.policy.validate_proposal(record.proposal)
            record.state = ExecutionState.APPROVED
            record.approver = approver
            record.updated_at = self._now()
            self._audit_record("approved", record, actor=approver, detail="explicit human approval")
            return record

    def apply(self, idempotency_key: str) -> LedgerRecord:
        self._check_key(idempotency_key)
        with self._lock:
            record = self._records.get(idempotency_key)
            if record is None:
                raise InvalidTransitionError("unknown idempotency key")
            if record.proposal.proposal_id in self._superseded:
                raise SupersededProposalError(record.proposal.proposal_id)
            if record.state == ExecutionState.APPLIED:
                return record
            if record.state in (
                ExecutionState.FAILED,
                ExecutionState.UNCERTAIN,
                ExecutionState.ROLLED_BACK,
            ):
                raise NoAutoReplayError(
                    f"operation in state {record.state.value} must not be replayed with the same key"
                )
            if record.state != ExecutionState.APPROVED:
                raise InvalidTransitionError(f"approval required before apply (state {record.state.value})")
            self.policy.validate_proposal(record.proposal)
            adapter = self._adapters.get(record.proposal.adapter)
            if adapter is None:
                raise PolicyError(f"adapter_not_registered:{record.proposal.adapter}")

            proposal = record.proposal
            record.state = ExecutionState.APPLYING
            record.attempts += 1
            record.updated_at = self._now()
            self._audit_record("apply_started", record, actor=record.approver)
            try:
                adapter.apply(
                    proposal.target,
                    preconditions=proposal.preconditions,
                    post_state=dict(proposal.post_state),
                    idempotency_key=idempotency_key,
                )
            except ConflictError as exc:
                record.state = ExecutionState.FAILED
                record.reason = exc.reason
                record.receipt = {"adapter": adapter.name, "error": redact_sensitive(str(exc))}
                record.updated_at = self._now()
                self._audit_record("rejected_conflict", record, actor=record.approver, detail=str(exc))
                return record
            except AdapterError as exc:
                record.state = ExecutionState.UNCERTAIN if exc.uncertain else ExecutionState.FAILED
                record.reason = exc.reason
                record.receipt = {"adapter": adapter.name, "error": redact_sensitive(str(exc))}
                record.updated_at = self._now()
                event = "uncertain" if exc.uncertain else "failed"
                self._audit_record(event, record, actor=record.approver, detail=str(exc))
                return record
            except Exception as exc:  # noqa: BLE001 - unexpected adapter errors may have side effects
                record.state = ExecutionState.UNCERTAIN
                record.reason = "unexpected_adapter_error"
                record.receipt = {"adapter": adapter.name, "error": redact_sensitive(type(exc).__name__)}
                record.updated_at = self._now()
                self._audit_record("uncertain", record, actor=record.approver, detail=type(exc).__name__)
                return record

            record.state = ExecutionState.APPLIED
            record.reason = None
            record.receipt = {"adapter": adapter.name}
            record.updated_at = self._now()
            self._audit_record("applied", record, actor=record.approver)
            return record

    def rollback(self, idempotency_key: str, actor: str) -> LedgerRecord:
        self._check_key(idempotency_key)
        self.policy.validate_approver(actor)
        with self._lock:
            record = self._records.get(idempotency_key)
            if record is None:
                raise InvalidTransitionError("unknown idempotency key")
            if record.state not in (
                ExecutionState.APPLIED,
                ExecutionState.FAILED,
                ExecutionState.UNCERTAIN,
            ):
                raise InvalidTransitionError(
                    f"cannot roll back from state {record.state.value}"
                )
            adapter = self._adapters.get(record.proposal.adapter)
            if adapter is None:
                raise PolicyError(f"adapter_not_registered:{record.proposal.adapter}")
            proposal = record.proposal
            try:
                adapter.rollback(
                    proposal.target,
                    pre_state=dict(proposal.pre_state),
                    idempotency_key=idempotency_key,
                    expected_post_state=dict(proposal.post_state),
                )
                restored = adapter.read(proposal.target)
                if restored is None or restored.fields != proposal.pre_state:
                    raise AdapterError(
                        "rollback verification failed",
                        uncertain=True,
                        reason="rollback_verification_failed",
                    )
            except AdapterError as exc:
                if exc.uncertain or record.state == ExecutionState.APPLIED:
                    record.state = ExecutionState.UNCERTAIN
                    record.reason = exc.reason
                else:
                    record.reason = f"rollback_blocked:{exc.reason}"
                record.receipt = {"adapter": adapter.name, "error": redact_sensitive(str(exc))}
                record.updated_at = self._now()
                self._audit_record("rollback_failed", record, actor=actor, detail=str(exc))
                raise
            record.state = ExecutionState.ROLLED_BACK
            record.reason = "rolled_back"
            record.receipt = {"adapter": adapter.name, "pre_state_restored": True}
            record.updated_at = self._now()
            self._audit_record("rolled_back", record, actor=actor)
            return record

    def audit_log(self) -> list[dict[str, Any]]:
        with self._lock:
            events = [
                {
                    "seq": item.seq,
                    "at": item.at,
                    "event": item.event,
                    "idempotency_key_hash": _key_hash(item.key),
                    "proposal_id": item.proposal_id,
                    "actor": item.actor,
                    "state": item.state,
                    "detail": item.detail,
                }
                for item in self._audit
            ]
        return redact_data(events)
