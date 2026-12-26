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

"""Workflow policy validation and privacy-safe proposal projections."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from types import MappingProxyType
from typing import Any, Literal, Mapping, Sequence

from chatvault_mcp.privacy import redact_data, redact_sensitive
from chatvault_mcp.workflow.model import ActionProposal

FieldKind = Literal["int", "float", "str", "choice"]


class PolicyError(Exception):
    """Raised when a proposal, adapter, field, value, or actor violates policy."""

    def __init__(self, violations: Sequence[str] | str):
        items = [violations] if isinstance(violations, str) else list(violations)
        self.violations = tuple(items)
        super().__init__(redact_sensitive("; ".join(self.violations)))


@dataclass(frozen=True)
class FieldRule:
    kind: FieldKind
    min_value: float | None = None
    max_value: float | None = None
    max_length: int | None = None
    choices: tuple[str, ...] = ()

    def problem(self, value: Any) -> str | None:
        if self.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return "expected_int"
            if self.min_value is not None and value < self.min_value:
                return "below_min"
            if self.max_value is not None and value > self.max_value:
                return "above_max"
            return None
        if self.kind == "float":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "expected_number"
            if not math.isfinite(float(value)):
                return "not_finite"
            if self.min_value is not None and value < self.min_value:
                return "below_min"
            if self.max_value is not None and value > self.max_value:
                return "above_max"
            return None
        if self.kind == "str":
            if not isinstance(value, str) or not value.strip():
                return "expected_nonempty_string"
            if self.max_length is not None and len(value) > self.max_length:
                return "too_long"
            return None
        if self.kind == "choice":
            if not isinstance(value, str) or value not in self.choices:
                return "not_allowed_choice"
            return None
        return "unknown_rule"


def default_field_rules() -> dict[str, FieldRule]:
    return {
        "quantity": FieldRule(kind="int", min_value=1, max_value=1_000_000),
        "color": FieldRule(kind="str", max_length=32),
        "size": FieldRule(kind="choice", choices=("S", "M", "L", "XL", "XXL")),
        "unit_price": FieldRule(kind="float", min_value=0.01, max_value=1_000_000.0),
        "quote_status": FieldRule(kind="choice", choices=("quoted", "pending_requote", "draft")),
        "quote_version": FieldRule(kind="int", min_value=0, max_value=10_000),
    }


@dataclass(frozen=True)
class WorkflowPolicy:
    allowed_adapters: frozenset[str] = frozenset({"fake-erp"})
    allowed_intents: frozenset[str] = frozenset({"UpdateOrderRow"})
    allowed_approvers: frozenset[str] = frozenset({"ops_owner"})
    field_rules: Mapping[str, FieldRule] = field(default_factory=default_field_rules)
    require_confirmation: bool = True
    min_confidence: float = 0.6

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_adapters", frozenset(self.allowed_adapters))
        object.__setattr__(self, "allowed_intents", frozenset(self.allowed_intents))
        object.__setattr__(self, "allowed_approvers", frozenset(self.allowed_approvers))
        if not isinstance(self.field_rules, MappingProxyType):
            object.__setattr__(self, "field_rules", MappingProxyType(dict(self.field_rules)))

    def validate_proposal(self, proposal: ActionProposal) -> None:
        violations: list[str] = []
        if proposal.status != "preview":
            raise PolicyError(f"proposal_status_not_executable:{proposal.status}")
        if proposal.adapter not in self.allowed_adapters:
            violations.append(f"adapter_not_allowed:{proposal.adapter}")
        if proposal.intent not in self.allowed_intents:
            violations.append(f"intent_not_allowed:{proposal.intent}")
        if self.require_confirmation and not proposal.requires_confirmation:
            violations.append("confirmation_required")
        if proposal.confidence < self.min_confidence:
            violations.append("confidence_below_threshold")
        if not proposal.evidence:
            violations.append("missing_evidence")
        if proposal.missing_fields:
            violations.append("missing_fields_present")
        if not proposal.diff:
            violations.append("empty_diff")
        for change in proposal.diff:
            rule = self.field_rules.get(change.field)
            if rule is None:
                violations.append(f"field_not_allowed:{change.field}")
                continue
            problem = rule.problem(change.after)
            if problem is not None:
                violations.append(f"field_invalid:{change.field}:{problem}")
        for name in proposal.preconditions.expected_fields:
            if name not in self.field_rules:
                violations.append(f"precondition_field_not_allowed:{name}")
        if violations:
            raise PolicyError(violations)

    def validate_approver(self, approver: str) -> None:
        if not isinstance(approver, str) or not approver.strip() or approver not in self.allowed_approvers:
            raise PolicyError("approver_not_allowed")


def redact_proposal(proposal: ActionProposal) -> dict[str, Any]:
    """Return a JSON-ready, redacted proposal view safe for logs and receipts."""
    return redact_data(proposal.model_dump(mode="json"))
