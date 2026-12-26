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

"""Issue #65 spike: deterministic intent-to-diff, policy checks, ledger, and audit."""

from __future__ import annotations

import hashlib
import json

import pytest
from pydantic import ValidationError

from chatvault_mcp.workflow import (
    ActionProposal,
    ApprovalConflictError,
    EvidenceRef,
    ExecutionState,
    IdempotencyConflictError,
    InMemoryOrderAdapter,
    InvalidTransitionError,
    NoAutoReplayError,
    PolicyError,
    SupersededProposalError,
    WorkflowMessage,
    WorkflowPolicy,
    WorkflowRuntime,
    record_projection,
    redact_proposal,
    seal_proposal,
)

TARGET = "orders/ORD-1001"
ORDER = {
    "order_id": "ORD-1001",
    "sku": "TS-001",
    "product": "T恤",
    "color": "蓝色",
    "size": "L",
    "quantity": 300,
    "unit_price": 12.5,
    "quote_status": "quoted",
    "quote_version": 3,
}
YESTERDAY = [{"order_id": "ORD-0999", "sku": "TS-001", "quantity": 500}]


def make_runtime(order: dict | None = None, policy: WorkflowPolicy | None = None):
    current = dict(ORDER if order is None else order)
    adapter = InMemoryOrderAdapter({TARGET: current})
    runtime = WorkflowRuntime(adapter=adapter, policy=policy)
    return runtime, adapter


def msg(text: str, *, message_id: str = "m-1", attachments: tuple[EvidenceRef, ...] = ()) -> WorkflowMessage:
    return WorkflowMessage(
        message_id=message_id,
        session="synthetic-ops",
        sender="buyer_a",
        text=text,
        attachments=attachments,
    )


def approved(proposal: ActionProposal, key: str, runtime: WorkflowRuntime) -> None:
    runtime.preview(proposal, key)
    runtime.approve(key, "ops_owner")


def test_parse_change_to_exact_diff() -> None:
    runtime, adapter = make_runtime()
    text = "还是昨天的数量，蓝色换黑色，重新报价"
    result = runtime.ingest(msg(text), target=TARGET, yesterday_orders=YESTERDAY)
    proposal = result.proposal

    assert proposal.status == "preview"
    assert proposal.intent == "UpdateOrderRow"
    assert proposal.adapter == "fake-erp"
    assert proposal.target == TARGET
    assert proposal.requires_confirmation is True
    assert proposal.missing_fields == []
    assert proposal.confidence == 0.85

    diff = {change.field: (change.before, change.after) for change in proposal.diff}
    assert diff == {
        "color": ("蓝色", "黑色"),
        "quantity": (300, 500),
        "quote_status": ("quoted", "pending_requote"),
        "quote_version": (3, 4),
    }
    assert proposal.pre_state == ORDER
    assert proposal.post_state == {
        **ORDER,
        "color": "黑色",
        "quantity": 500,
        "quote_status": "pending_requote",
        "quote_version": 4,
    }
    assert proposal.preconditions.expected_revision == 1
    assert proposal.preconditions.expected_fields == {
        "color": "蓝色",
        "quantity": 300,
        "quote_status": "quoted",
        "quote_version": 3,
    }
    assert len(proposal.evidence) == 1
    evidence = proposal.evidence[0]
    assert evidence.kind == "message"
    assert evidence.ref_id == "m-1"
    assert evidence.session == "synthetic-ops"
    assert evidence.sender == "buyer_a"
    assert evidence.sha256 == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert "数量 300→500" in proposal.summary
    assert "颜色 蓝色→黑色" in proposal.summary

    state = adapter.read(TARGET)
    assert state is not None
    assert state.revision == 1
    assert state.fields == ORDER
    assert adapter.apply_calls == 0

    second_runtime, _ = make_runtime()
    second = second_runtime.ingest(msg(text), target=TARGET, yesterday_orders=YESTERDAY).proposal
    assert second.proposal_id == proposal.proposal_id


def test_parse_color_and_requote_without_punctuation() -> None:
    runtime, _ = make_runtime()
    proposal = runtime.ingest(msg("蓝色换黑色重新报价"), target=TARGET).proposal
    assert proposal.status == "preview"
    diff = {change.field: (change.before, change.after) for change in proposal.diff}
    assert diff == {
        "color": ("蓝色", "黑色"),
        "quote_status": ("quoted", "pending_requote"),
        "quote_version": (3, 4),
    }
    assert proposal.post_state["quantity"] == 300


def test_ambiguity_requires_clarification_without_guessing() -> None:
    runtime, adapter = make_runtime()
    result = runtime.ingest(
        msg("还是昨天的数量，蓝色换黑色，重新报价"),
        target=TARGET,
        yesterday_orders=(),
    )
    missing = result.proposal
    assert missing.status == "needs_clarification"
    assert missing.missing_fields == ["quantity"]
    assert missing.diff == []
    assert missing.post_state == missing.pre_state == ORDER
    assert missing.requires_confirmation is False
    assert missing.confidence == 0.0
    assert "需要澄清" in missing.summary
    assert adapter.read(TARGET).fields == ORDER

    ambiguous = runtime.ingest(
        msg("还是昨天的数量", message_id="m-ambiguous"),
        target=TARGET,
        yesterday_orders=[{"quantity": 500}, {"quantity": 450}],
    ).proposal
    assert ambiguous.status == "needs_clarification"
    assert ambiguous.missing_fields == ["quantity"]

    conflicting = runtime.ingest(
        msg("数量改成500，不对，改成600", message_id="m-conflict"),
        target=TARGET,
    ).proposal
    assert conflicting.status == "needs_clarification"
    assert conflicting.missing_fields == ["quantity"]

    unknown = runtime.ingest(
        msg("帮我把这个订单处理一下", message_id="m-unknown"),
        target=TARGET,
    ).proposal
    assert unknown.status == "needs_clarification"
    assert unknown.missing_fields == ["intent"]

    mismatch_runtime, mismatch_adapter = make_runtime({**ORDER, "color": "红色"})
    mismatch = mismatch_runtime.ingest(
        msg("蓝色换黑色", message_id="m-mismatch"),
        target=TARGET,
    ).proposal
    assert mismatch.status == "needs_clarification"
    assert mismatch.missing_fields == ["color"]
    assert mismatch_adapter.read(TARGET).fields["color"] == "红色"
    assert mismatch_adapter.apply_calls == 0


def test_correction_supersedes_previous_proposal() -> None:
    runtime, adapter = make_runtime()
    old = runtime.ingest(msg("数量改成500，蓝色换黑色", message_id="m-1"), target=TARGET).proposal
    assert old.status == "preview"
    runtime.preview(old, "k-old")

    corrected = runtime.ingest(msg("修正：数量改成600", message_id="m-2"), target=TARGET)
    new = corrected.proposal
    assert new.status == "preview"
    assert new.supersedes == old.proposal_id
    assert new.confidence == 0.95
    diff = {change.field: (change.before, change.after) for change in new.diff}
    assert diff == {"color": ("蓝色", "黑色"), "quantity": (300, 600)}
    assert {item.ref_id for item in new.evidence} == {"m-1", "m-2"}
    assert [item.proposal_id for item in corrected.superseded] == [old.proposal_id]

    stored_old = runtime.book.get(old.proposal_id)
    assert stored_old is not None
    assert stored_old.status == "superseded"
    assert stored_old.superseded_by == new.proposal_id
    assert runtime.book.active("synthetic-ops", TARGET).proposal_id == new.proposal_id

    old_record = runtime.ledger.get("k-old")
    assert old_record is not None
    assert old_record.state == ExecutionState.FAILED
    assert old_record.reason == "superseded"
    with pytest.raises(SupersededProposalError):
        runtime.approve("k-old", "ops_owner")
    with pytest.raises(SupersededProposalError):
        runtime.apply("k-old")
    assert any(event["event"] == "superseded" for event in runtime.audit_log())

    approved(new, "k-new", runtime)
    applied = runtime.apply("k-new")
    assert applied.state == ExecutionState.APPLIED
    state = adapter.read(TARGET)
    assert state is not None
    assert state.fields["quantity"] == 600
    assert state.fields["color"] == "黑色"


def test_cancel_supersedes_pending_proposal() -> None:
    runtime, adapter = make_runtime()
    old = runtime.ingest(msg("数量改成500，蓝色换黑色", message_id="m-1"), target=TARGET).proposal
    runtime.preview(old, "k-old")

    cancelled = runtime.ingest(msg("取消刚才的修改", message_id="m-2"), target=TARGET)
    notice = cancelled.proposal
    assert notice.status == "cancelled"
    assert notice.intent == "CancelOrderChange"
    assert notice.diff == []
    assert notice.pre_state == notice.post_state == ORDER
    assert notice.supersedes == old.proposal_id
    assert notice.requires_confirmation is False
    assert {item.ref_id for item in notice.evidence} == {"m-1", "m-2"}
    assert [item.proposal_id for item in cancelled.superseded] == [old.proposal_id]
    assert runtime.book.get(old.proposal_id).status == "superseded"
    assert runtime.book.get(old.proposal_id).superseded_by == notice.proposal_id
    assert runtime.book.active("synthetic-ops", TARGET) is None
    assert runtime.ledger.get("k-old").state == ExecutionState.FAILED
    assert runtime.ledger.get("k-old").reason == "superseded"

    nothing = runtime.ingest(msg("算了，不改了", message_id="m-3"), target=TARGET).proposal
    assert nothing.status == "needs_clarification"
    assert nothing.missing_fields == ["active_proposal"]
    assert adapter.read(TARGET).fields == ORDER


def test_approval_state_machine_and_idempotent_apply() -> None:
    runtime, adapter = make_runtime()
    proposal = runtime.ingest(
        msg("还是昨天的数量，蓝色换黑色，重新报价"),
        target=TARGET,
        yesterday_orders=YESTERDAY,
    ).proposal

    record = runtime.preview(proposal, "k-1")
    assert record.state == ExecutionState.PREVIEW
    assert runtime.preview(proposal, "k-1").state == ExecutionState.PREVIEW

    with pytest.raises(InvalidTransitionError):
        runtime.apply("k-1")
    with pytest.raises(PolicyError):
        runtime.approve("k-1", "mallory")

    approved_record = runtime.approve("k-1", "ops_owner")
    assert approved_record.state == ExecutionState.APPROVED
    assert approved_record.approver == "ops_owner"
    assert runtime.approve("k-1", "ops_owner").state == ExecutionState.APPROVED

    applied = runtime.apply("k-1")
    assert applied.state == ExecutionState.APPLIED
    assert applied.reason is None
    assert applied.attempts == 1
    assert adapter.apply_calls == 1
    assert adapter.read(TARGET).fields == proposal.post_state
    assert adapter.read(TARGET).revision == 2

    replayed = runtime.apply("k-1")
    assert replayed.state == ExecutionState.APPLIED
    assert adapter.apply_calls == 1
    assert runtime.preview(proposal, "k-1").state == ExecutionState.APPLIED

    other = runtime.ingest(msg("数量改成700", message_id="m-2"), target=TARGET).proposal
    with pytest.raises(IdempotencyConflictError):
        runtime.preview(other, "k-1")

    events = runtime.audit_log()
    assert [event["event"] for event in events][:4] == [
        "previewed",
        "approved",
        "apply_started",
        "applied",
    ]
    assert sum(1 for event in events if event["event"] == "applied") == 1
    assert all(event["idempotency_key_hash"] for event in events if event["event"] != "superseded")
    assert "k-1" not in json.dumps(events, ensure_ascii=False)


def test_approval_conflict_between_approvers() -> None:
    policy = WorkflowPolicy(allowed_approvers=frozenset({"ops_owner", "reviewer_b"}))
    runtime, _ = make_runtime(policy=policy)
    proposal = runtime.ingest(msg("数量改成500"), target=TARGET).proposal
    runtime.preview(proposal, "k-approvers")
    runtime.approve("k-approvers", "ops_owner")
    with pytest.raises(ApprovalConflictError):
        runtime.approve("k-approvers", "reviewer_b")


def test_adapter_failure_before_side_effect_marks_failed_no_replay() -> None:
    runtime, adapter = make_runtime()
    proposal = runtime.ingest(msg("数量改成500"), target=TARGET).proposal
    approved(proposal, "k-fail", runtime)
    adapter.inject_apply_failure("before", "Bearer OUTAGE_TOKEN synthetic outage")

    failed = runtime.apply("k-fail")
    assert failed.state == ExecutionState.FAILED
    assert failed.reason == "adapter_failure"
    assert adapter.apply_calls == 1
    assert adapter.read(TARGET).revision == 1
    assert adapter.read(TARGET).fields == ORDER

    with pytest.raises(NoAutoReplayError):
        runtime.apply("k-fail")
    assert adapter.apply_calls == 1

    rollback = runtime.rollback("k-fail", "ops_owner")
    assert rollback.state == ExecutionState.ROLLED_BACK
    assert rollback.reason == "rolled_back"
    assert adapter.rollback_calls == 1
    assert adapter.read(TARGET).fields == ORDER
    assert [event["event"] for event in runtime.audit_log()] == [
        "previewed",
        "approved",
        "apply_started",
        "failed",
        "rolled_back",
    ]


def test_adapter_failure_after_side_effect_is_uncertain_and_rollback_restores_pre_state() -> None:
    runtime, adapter = make_runtime()
    proposal = runtime.ingest(
        msg("还是昨天的数量，蓝色换黑色，重新报价"),
        target=TARGET,
        yesterday_orders=YESTERDAY,
    ).proposal
    approved(proposal, "k-uncertain", runtime)
    adapter.inject_apply_failure("after", "ack timeout after write")

    uncertain = runtime.apply("k-uncertain")
    assert uncertain.state == ExecutionState.UNCERTAIN
    assert uncertain.reason == "adapter_ack_lost"
    assert adapter.apply_calls == 1
    assert adapter.read(TARGET).fields == proposal.post_state
    assert adapter.read(TARGET).revision == 2

    with pytest.raises(NoAutoReplayError):
        runtime.apply("k-uncertain")
    assert adapter.apply_calls == 1

    rolled = runtime.rollback("k-uncertain", "ops_owner")
    assert rolled.state == ExecutionState.ROLLED_BACK
    assert adapter.rollback_calls == 1
    assert adapter.read(TARGET).fields == ORDER
    assert adapter.read(TARGET).revision == 3

    with pytest.raises(InvalidTransitionError):
        runtime.rollback("k-uncertain", "ops_owner")
    with pytest.raises(NoAutoReplayError):
        runtime.apply("k-uncertain")
    events = [event["event"] for event in runtime.audit_log()]
    assert events == ["previewed", "approved", "apply_started", "uncertain", "rolled_back"]


def test_conflict_rejected_when_revision_changed() -> None:
    runtime, adapter = make_runtime()
    proposal = runtime.ingest(msg("数量改成500，蓝色换黑色"), target=TARGET).proposal
    approved(proposal, "k-conflict", runtime)
    adapter.put_external(TARGET, {**ORDER, "quantity": 250, "color": "白色"})

    failed = runtime.apply("k-conflict")
    assert failed.state == ExecutionState.FAILED
    assert failed.reason == "precondition_conflict"
    assert failed.receipt["adapter"] == "fake-erp"
    state = adapter.read(TARGET)
    assert state.revision == 2
    assert state.fields["quantity"] == 250
    assert state.fields["color"] == "白色"

    with pytest.raises(NoAutoReplayError):
        runtime.apply("k-conflict")
    assert adapter.apply_calls == 1
    assert any(event["event"] == "rejected_conflict" for event in runtime.audit_log())
    projection = record_projection(failed)
    assert projection["state"] == "failed"
    assert projection["reason"] == "precondition_conflict"


def proposal_payload(**overrides):
    payload = {
        "intent": "UpdateOrderRow",
        "adapter": "fake-erp",
        "target": TARGET,
        "summary": "变更提案 orders/ORD-1001：数量 300→500",
        "status": "preview",
        "preconditions": {"expected_revision": 1, "expected_fields": {"quantity": 300}},
        "pre_state": {"quantity": 300},
        "post_state": {"quantity": 500},
        "diff": [{"field": "quantity", "before": 300, "after": 500}],
        "evidence": [
            {
                "kind": "message",
                "ref_id": "m-1",
                "session": "synthetic-ops",
                "sender": "buyer_a",
            }
        ],
        "requires_confirmation": True,
        "confidence": 0.9,
        "missing_fields": [],
    }
    payload.update(overrides)
    return payload


def test_policy_rejects_disallowed_adapter_field_range_and_approver() -> None:
    adapter = InMemoryOrderAdapter({TARGET: ORDER})
    policy = WorkflowPolicy()
    runtime = WorkflowRuntime(adapter=adapter, policy=policy)

    with pytest.raises(PolicyError, match="adapter_not_allowed"):
        runtime.preview(seal_proposal(proposal_payload(adapter="shell-exec")), "k-adapter")

    with pytest.raises(PolicyError, match="field_not_allowed:secret_flag"):
        runtime.preview(
            seal_proposal(
                proposal_payload(
                    pre_state={"secret_flag": False, "quantity": 300},
                    post_state={"secret_flag": True, "quantity": 300},
                    preconditions={"expected_revision": 1, "expected_fields": {"secret_flag": False}},
                    diff=[{"field": "secret_flag", "before": False, "after": True}],
                )
            ),
            "k-field",
        )

    with pytest.raises(PolicyError, match="field_invalid:quantity:below_min"):
        runtime.preview(
            seal_proposal(
                proposal_payload(
                    post_state={"quantity": 0},
                    diff=[{"field": "quantity", "before": 300, "after": 0}],
                )
            ),
            "k-range",
        )

    with pytest.raises(PolicyError, match="confidence_below_threshold"):
        runtime.preview(seal_proposal(proposal_payload(confidence=0.1)), "k-confidence")

    ghost_policy = WorkflowPolicy(allowed_adapters=frozenset({"fake-erp", "ghost-erp"}))
    ghost_runtime = WorkflowRuntime(adapter=adapter, policy=ghost_policy)
    with pytest.raises(PolicyError, match="adapter_not_registered:ghost-erp"):
        ghost_runtime.preview(seal_proposal(proposal_payload(adapter="ghost-erp")), "k-ghost")

    valid = seal_proposal(proposal_payload())
    runtime.preview(valid, "k-approver")
    with pytest.raises(PolicyError, match="approver_not_allowed"):
        runtime.approve("k-approver", "mallory")


def test_proposal_schema_rejects_inconsistent_diff() -> None:
    with pytest.raises(ValidationError):
        seal_proposal(proposal_payload(post_state={"quantity": 600}))
    with pytest.raises(ValidationError):
        seal_proposal(
            proposal_payload(
                pre_state={"quantity": 300},
                post_state={"quantity": 500},
                diff=[{"field": "quantity", "before": 999, "after": 500}],
            )
        )
    with pytest.raises(ValidationError):
        seal_proposal(proposal_payload(status="needs_clarification", diff=[], post_state={"quantity": 300}, requires_confirmation=False))


def test_privacy_redaction_in_projection_and_audit() -> None:
    runtime, adapter = make_runtime()
    attachment = EvidenceRef(
        kind="file",
        ref_id="file-quote-1",
        sha256="b" * 64,
        note="Bearer FILE_SECRET_TOKEN /Users/test_user/private/quote.xlsx",
    )
    text = "数量改成500，蓝色换黑色"
    proposal = runtime.ingest(msg(text, attachments=(attachment,)), target=TARGET).proposal
    approved(proposal, "k-privacy", runtime)
    adapter.inject_apply_failure(
        "before",
        "upstream rejected token Bearer LEAKED_TOKEN at /Users/test_user/secret",
    )
    record = runtime.apply("k-privacy")
    assert record.state == ExecutionState.FAILED

    projection_text = json.dumps(record_projection(record), ensure_ascii=False)
    assert "FILE_SECRET_TOKEN" not in projection_text
    assert "LEAKED_TOKEN" not in projection_text
    assert "/Users/test_user" not in projection_text
    assert "Bearer [REDACTED_TOKEN]" in projection_text
    assert "k-privacy" not in projection_text
    assert text not in projection_text

    proposal_text = json.dumps(redact_proposal(proposal), ensure_ascii=False)
    assert "FILE_SECRET_TOKEN" not in proposal_text
    assert "/Users/test_user" not in proposal_text
    assert "[REDACTED_TOKEN]" in proposal_text

    audit_text = json.dumps(runtime.audit_log(), ensure_ascii=False)
    assert "FILE_SECRET_TOKEN" not in audit_text
    assert "LEAKED_TOKEN" not in audit_text
    assert "/Users/test_user" not in audit_text
    assert "k-privacy" not in audit_text
