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

"""Deterministic intent-to-diff parsing for synthetic multi-turn work messages.

This spike intentionally uses explicit pattern matching rather than a language
model. Missing or conflicting fields return a clarification proposal; the parser
never guesses quantities, prices, or colors. Corrections and cancellations
supersede the prior pending proposal for the same target.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import re
from typing import Any, Iterable, Mapping, Sequence

from chatvault_mcp.workflow.model import ActionProposal, EvidenceRef, seal_proposal, supersede_proposal

_QTY_WORD_RE = re.compile(r"数量\s*(?:改成|改为|改到|换成|调整为|调成|设为|设成|是|为)?\s*(\d+)")
_QTY_UNIT_RE = re.compile(r"(?:改成|改为|改到|换成|调整为|调成|设为|设成)\s*(\d+)\s*(?:件|个|套|条|pcs|PCS)?")
_QTY_BARE_UNIT_RE = re.compile(r"(\d+)\s*(?:件|个|套|条|pcs|PCS)")
_YESTERDAY_QTY_RE = re.compile(r"(?:还是|照|按|同)?昨天(?:的)?(?:那个)?(?:数量|件数)|(?:数量|件数)(?:还)?(?:是|照|按)昨天")
_CLAUSE_BOUNDARY = r"(?=$|[，。；,;.\s!！?？]|重新报价|重新报个价|再报价|数量|件数|改成|改为|然后|同时|并且)"
_COLOR_SWAP_RE = re.compile(
    r"([\u4e00-\u9fffA-Za-z0-9]{1,8})换(?:成|为)?([\u4e00-\u9fffA-Za-z0-9]{1,16}?)" + _CLAUSE_BOUNDARY
)
_COLOR_SET_RE = re.compile(
    r"颜色\s*(?:改成|改为|换成|调整为|设为|用)\s*([\u4e00-\u9fffA-Za-z0-9]{1,16}?)" + _CLAUSE_BOUNDARY
)
_REQUOTE_RE = re.compile(r"重新报价|重新报个价|重报价|再报个价|重新核算|重新出报价|重新出个报价")
_CANCEL_RE = re.compile(r"(?:取消|撤销).{0,12}(?:修改|变更|提案|改单)|(?:算了|不改了|不用改了|先别改)")

_FIELD_LABELS = {
    "quantity": "数量",
    "color": "颜色",
    "size": "尺码",
    "unit_price": "单价",
    "quote_status": "报价状态",
    "quote_version": "报价版本",
}


@dataclass(frozen=True)
class WorkflowMessage:
    """Synthetic message input; attachments are file evidence references, not bytes."""

    message_id: str
    session: str
    sender: str
    text: str
    timestamp: int = 0
    attachments: tuple[EvidenceRef, ...] = ()


@dataclass(frozen=True)
class IngestResult:
    proposal: ActionProposal
    superseded: tuple[ActionProposal, ...] = ()


def message_evidence(message: WorkflowMessage) -> EvidenceRef:
    return EvidenceRef(
        kind="message",
        ref_id=message.message_id,
        session=message.session,
        sender=message.sender,
        sha256=hashlib.sha256((message.text or "").encode("utf-8")).hexdigest(),
    )


def _merge_evidence(*groups: Iterable[EvidenceRef]) -> list[EvidenceRef]:
    seen: set[tuple[str, str]] = set()
    merged: list[EvidenceRef] = []
    for group in groups:
        for item in group:
            key = (item.kind, item.ref_id)
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
    return merged


def _summarize(target: str, changes: Sequence[Mapping[str, Any]]) -> str:
    parts = [
        f"{_FIELD_LABELS.get(str(change['field']), change['field'])} {change['before']}→{change['after']}"
        for change in changes
    ]
    return f"变更提案 {target}：" + "，".join(parts)


def _extract_quantities(text: str) -> list[int]:
    values: list[int] = []
    for pattern in (_QTY_WORD_RE, _QTY_UNIT_RE, _QTY_BARE_UNIT_RE):
        values.extend(int(match.group(1)) for match in pattern.finditer(text))
    return values


def _yesterday_quantity(yesterday_orders: Sequence[Mapping[str, Any]]) -> tuple[int | None, str | None]:
    candidates: list[int] = []
    for row in yesterday_orders:
        if not isinstance(row, Mapping):
            continue
        value = row.get("quantity")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            candidates.append(value)
    if not candidates:
        return None, "缺少昨日数量，无法确定"
    if len(candidates) > 1:
        return None, "昨日数量不唯一，无法确定"
    return candidates[0], None


def _clarification(
    *,
    adapter: str,
    target: str,
    current_fields: Mapping[str, Any],
    revision: int,
    missing: Mapping[str, str],
    evidence: Sequence[EvidenceRef],
) -> ActionProposal:
    pre_state = copy.deepcopy(dict(current_fields))
    summary = "需要澄清：" + "；".join(f"{name}（{reason}）" for name, reason in sorted(missing.items()))
    return seal_proposal(
        {
            "intent": "UpdateOrderRow",
            "adapter": adapter,
            "target": target,
            "summary": summary,
            "status": "needs_clarification",
            "preconditions": {"expected_revision": revision, "expected_fields": {}},
            "pre_state": pre_state,
            "post_state": copy.deepcopy(pre_state),
            "diff": [],
            "evidence": [item.model_dump() for item in evidence],
            "requires_confirmation": False,
            "confidence": 0.0,
            "missing_fields": sorted(missing),
            "supersedes": None,
            "superseded_by": None,
        }
    )


def parse_update_order_proposal(
    message: WorkflowMessage,
    *,
    adapter: str,
    target: str,
    current_fields: Mapping[str, Any],
    revision: int,
    yesterday_orders: Sequence[Mapping[str, Any]] = (),
    prior: ActionProposal | None = None,
    supersedes: str | None = None,
) -> ActionProposal:
    """Derive an exact UpdateOrderRow diff, or ask for clarification without guessing."""
    text = message.text or ""
    pre_state = copy.deepcopy(dict(current_fields))
    if prior is not None and set(prior.post_state) == set(pre_state):
        base_state = copy.deepcopy(dict(prior.post_state))
    else:
        base_state = copy.deepcopy(pre_state)
    post_state = copy.deepcopy(base_state)
    missing: dict[str, str] = {}
    resolved_reference = False

    explicit_quantities = _extract_quantities(text)
    wants_yesterday = bool(_YESTERDAY_QTY_RE.search(text))
    quantity_requested = bool(explicit_quantities) or wants_yesterday
    if quantity_requested:
        distinct = sorted(set(explicit_quantities))
        target_quantity: int | None = None
        if len(distinct) > 1:
            missing["quantity"] = "消息中包含多个不同的数量"
        elif wants_yesterday:
            yesterday_value, problem = _yesterday_quantity(yesterday_orders)
            if yesterday_value is None:
                missing["quantity"] = problem or "缺少昨日数量，无法确定"
            elif distinct and distinct[0] != yesterday_value:
                missing["quantity"] = "明确数量与昨日数量冲突"
            else:
                target_quantity = yesterday_value
                resolved_reference = True
        elif distinct:
            target_quantity = distinct[0]
        if target_quantity is not None:
            post_state["quantity"] = target_quantity

    swap_matches: list[tuple[str, str]] = []
    for match in _COLOR_SWAP_RE.finditer(text):
        before = match.group(1).lstrip("把将")
        after = match.group(2)
        if before:
            swap_matches.append((before, after))
    set_matches = [match.group(1) for match in _COLOR_SET_RE.finditer(text)]
    color_requested = bool(swap_matches or set_matches)
    if color_requested:
        targets = {after for _, after in swap_matches} | set(set_matches)
        precondition_colors = {before for before, _ in swap_matches}
        if len(targets) > 1:
            missing["color"] = "消息中包含多个不同的颜色"
        elif len(precondition_colors) > 1:
            missing["color"] = "消息中包含多个不同的颜色前置值"
        else:
            target_color = next(iter(targets)) if targets else None
            if "color" not in pre_state:
                missing["color"] = "当前订单缺少颜色字段"
            elif precondition_colors:
                expected_before = next(iter(precondition_colors))
                if pre_state["color"] != expected_before:
                    missing["color"] = "当前颜色与消息前置不一致"
            if target_color is not None and "color" not in missing and "color" in pre_state:
                post_state["color"] = target_color

    requote_requested = bool(_REQUOTE_RE.search(text))
    if requote_requested:
        if "quote_status" not in pre_state:
            missing["quote_status"] = "当前订单缺少报价状态字段"
        if "quote_version" not in pre_state:
            missing["quote_version"] = "当前订单缺少报价版本字段"
        version = pre_state.get("quote_version")
        if "quote_version" in pre_state and (
            isinstance(version, bool) or not isinstance(version, int) or version < 0
        ):
            missing["quote_version"] = "报价版本不是有效整数"
        if "quote_status" in pre_state and "quote_version" not in missing:
            post_state["quote_status"] = "pending_requote"
            post_state["quote_version"] = int(version) + 1

    if not (quantity_requested or color_requested or requote_requested):
        missing["intent"] = "未识别到明确的字段变更指令（如数量、颜色、重新报价）"

    base_evidence = _merge_evidence([message_evidence(message)], message.attachments)
    if missing:
        return _clarification(
            adapter=adapter,
            target=target,
            current_fields=pre_state,
            revision=revision,
            missing=missing,
            evidence=base_evidence,
        )

    if set(post_state) != set(pre_state):
        post_state = {name: post_state.get(name, pre_state[name]) for name in pre_state}

    diff_payload: list[dict[str, Any]] = []
    changes = []
    for name in sorted(pre_state):
        if pre_state[name] != post_state[name]:
            change = {"field": name, "before": pre_state[name], "after": post_state[name]}
            changes.append(change)
            diff_payload.append(change)
    if not changes:
        return _clarification(
            adapter=adapter,
            target=target,
            current_fields=pre_state,
            revision=revision,
            missing={"change": "消息未产生实际字段变更"},
            evidence=base_evidence,
        )

    evidence = _merge_evidence(base_evidence, prior.evidence if prior is not None else [])
    preconditions = {
        "expected_revision": revision,
        "expected_fields": {change["field"]: change["before"] for change in changes},
    }
    summary = _summarize(target, changes)
    return seal_proposal(
        {
            "intent": "UpdateOrderRow",
            "adapter": adapter,
            "target": target,
            "summary": summary,
            "status": "preview",
            "preconditions": preconditions,
            "pre_state": pre_state,
            "post_state": post_state,
            "diff": diff_payload,
            "evidence": [item.model_dump() for item in evidence],
            "requires_confirmation": True,
            "confidence": 0.85 if resolved_reference else 0.95,
            "missing_fields": [],
            "supersedes": supersedes,
            "superseded_by": None,
        }
    )


class ProposalBook:
    """Tracks the latest pending proposal per conversation target so revisions supersede."""

    def __init__(self) -> None:
        self._by_id: dict[str, ActionProposal] = {}
        self._active: dict[tuple[str, str], str] = {}

    def get(self, proposal_id: str) -> ActionProposal | None:
        return self._by_id.get(proposal_id)

    def active(self, session: str, target: str) -> ActionProposal | None:
        proposal_id = self._active.get((session, target))
        return self._by_id.get(proposal_id) if proposal_id else None

    def ingest(
        self,
        message: WorkflowMessage,
        *,
        adapter: str,
        target: str,
        current_fields: Mapping[str, Any],
        revision: int,
        yesterday_orders: Sequence[Mapping[str, Any]] = (),
    ) -> IngestResult:
        key = (message.session, target)
        active = self.active(message.session, target)
        text = message.text or ""

        if _CANCEL_RE.search(text):
            if active is None:
                cancel_missing = _clarification(
                    adapter=adapter,
                    target=target,
                    current_fields=current_fields,
                    revision=revision,
                    missing={"active_proposal": "没有可取消的待确认提案"},
                    evidence=_merge_evidence([message_evidence(message)], message.attachments),
                )
                self._by_id[cancel_missing.proposal_id] = cancel_missing
                return IngestResult(proposal=cancel_missing)
            evidence = _merge_evidence(
                [message_evidence(message)],
                message.attachments,
                active.evidence,
            )
            pre_state = copy.deepcopy(dict(current_fields))
            cancel = seal_proposal(
                {
                    "intent": "CancelOrderChange",
                    "adapter": adapter,
                    "target": target,
                    "summary": f"取消待确认提案 {active.proposal_id}",
                    "status": "cancelled",
                    "preconditions": {"expected_revision": revision, "expected_fields": {}},
                    "pre_state": pre_state,
                    "post_state": copy.deepcopy(pre_state),
                    "diff": [],
                    "evidence": [item.model_dump() for item in evidence],
                    "requires_confirmation": False,
                    "confidence": 0.95,
                    "missing_fields": [],
                    "supersedes": active.proposal_id,
                    "superseded_by": None,
                }
            )
            marked = supersede_proposal(active, by=cancel.proposal_id)
            self._by_id[active.proposal_id] = marked
            self._by_id[cancel.proposal_id] = cancel
            self._active.pop(key, None)
            return IngestResult(proposal=cancel, superseded=(marked,))

        snapshot = copy.deepcopy(dict(current_fields))
        prior = (
            active
            if active is not None
            and active.preconditions.expected_revision == revision
            and active.pre_state == snapshot
            else None
        )
        supersedes = active.proposal_id if active is not None else None
        proposal = parse_update_order_proposal(
            message,
            adapter=adapter,
            target=target,
            current_fields=snapshot,
            revision=revision,
            yesterday_orders=yesterday_orders,
            prior=prior,
            supersedes=supersedes,
        )
        self._by_id[proposal.proposal_id] = proposal
        if proposal.status != "preview":
            return IngestResult(proposal=proposal)

        superseded: list[ActionProposal] = []
        if active is not None:
            marked = supersede_proposal(active, by=proposal.proposal_id)
            self._by_id[active.proposal_id] = marked
            superseded.append(marked)
        self._active[key] = proposal.proposal_id
        return IngestResult(proposal=proposal, superseded=tuple(superseded))
