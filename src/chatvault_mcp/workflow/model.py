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

"""Structured, reviewable action proposals for business workflow execution.

A proposal captures one deterministic intent-to-diff result: the target adapter and
resource, the exact pre/post state and field changes, the preconditions that guard
execution, and the source messages or files that justify it. Proposals never carry
credentials and are safe to serialize after redaction.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

ProposalStatus = Literal["preview", "needs_clarification", "superseded", "cancelled"]

_IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_./:-]{0,127}$"
_FIELD_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_PROPOSAL_ID_PATTERN = r"^prop-[a-f0-9]{24}$"


def _is_scalar(value: Any) -> bool:
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _check_state_fields(values: dict[str, Any], label: str) -> None:
    for name, value in values.items():
        if not isinstance(name, str) or not name or name != name.strip():
            raise ValueError(f"{label} field name must be a clean string")
        if not _is_scalar(value):
            raise ValueError(f"{label}.{name} must be a JSON scalar")


class EvidenceRef(BaseModel):
    """Reference to a source message or file; raw message bodies are never required."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["message", "file"]
    ref_id: str = Field(min_length=1, max_length=128)
    session: str | None = Field(default=None, max_length=128)
    sender: str | None = Field(default=None, max_length=128)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    note: str = Field(default="", max_length=500)


class FieldChange(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(pattern=_FIELD_PATTERN)
    before: Any
    after: Any


class Precondition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    expected_revision: int = Field(ge=1)
    expected_fields: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_expected_fields(self) -> Precondition:
        _check_state_fields(self.expected_fields, "precondition")
        return self


class ActionProposal(BaseModel):
    """One bounded action proposal with an exact, validated field diff."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["workflow-proposal.v1"] = "workflow-proposal.v1"
    proposal_id: str = Field(pattern=_PROPOSAL_ID_PATTERN)
    intent: str = Field(pattern=r"^[A-Z][A-Za-z0-9]{2,63}$")
    adapter: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,63}$")
    target: str = Field(pattern=_IDENTIFIER_PATTERN)
    summary: str = Field(min_length=1, max_length=500)
    status: ProposalStatus = "preview"
    preconditions: Precondition
    pre_state: dict[str, Any]
    post_state: dict[str, Any]
    diff: list[FieldChange]
    evidence: list[EvidenceRef] = Field(min_length=1)
    requires_confirmation: bool = True
    confidence: float = Field(ge=0.0, le=1.0)
    missing_fields: list[str] = Field(default_factory=list)
    supersedes: str | None = Field(default=None, pattern=_PROPOSAL_ID_PATTERN)
    superseded_by: str | None = Field(default=None, pattern=_PROPOSAL_ID_PATTERN)

    @model_validator(mode="after")
    def _validate_proposal(self) -> ActionProposal:
        _check_state_fields(self.pre_state, "pre_state")
        _check_state_fields(self.post_state, "post_state")
        for field, value in self.preconditions.expected_fields.items():
            if field not in self.pre_state:
                raise ValueError(f"precondition field {field!r} is not in pre_state")
            if self.pre_state[field] != value:
                raise ValueError(f"precondition {field!r} does not match pre_state")
        if len(set(self.missing_fields)) != len(self.missing_fields):
            raise ValueError("missing_fields must be distinct")

        if self.status == "preview":
            self._validate_preview()
        elif self.status == "needs_clarification":
            if not self.missing_fields:
                raise ValueError("needs_clarification requires missing_fields")
            if self.diff:
                raise ValueError("needs_clarification cannot carry a diff")
            if self.post_state != self.pre_state:
                raise ValueError("needs_clarification must not modify state")
            if self.requires_confirmation:
                raise ValueError("needs_clarification is not an executable confirmation")
            if self.supersedes is not None or self.superseded_by is not None:
                raise ValueError("needs_clarification cannot supersede a proposal")
        elif self.status == "cancelled":
            if self.supersedes is None:
                raise ValueError("cancelled proposal must reference the superseded proposal")
            if self.missing_fields or self.diff:
                raise ValueError("cancelled proposal cannot carry changes or missing fields")
            if self.post_state != self.pre_state:
                raise ValueError("cancelled proposal must not modify state")
            if self.requires_confirmation:
                raise ValueError("cancelled proposal cannot require confirmation")
            if self.superseded_by is not None:
                raise ValueError("cancelled proposal cannot be superseded")
        elif self.status == "superseded":
            if self.superseded_by is None:
                raise ValueError("superseded proposal requires superseded_by")
            if self.requires_confirmation:
                raise ValueError("superseded proposal cannot require confirmation")
        return self

    def _validate_preview(self) -> None:
        if self.missing_fields:
            raise ValueError("preview proposal cannot have missing fields")
        if not self.requires_confirmation:
            raise ValueError("preview proposal requires human confirmation")
        if self.superseded_by is not None:
            raise ValueError("preview proposal cannot already be superseded")
        if not self.diff:
            raise ValueError("preview proposal requires a non-empty diff")
        if set(self.pre_state) != set(self.post_state):
            raise ValueError("pre_state and post_state must have identical fields")
        changed: set[str] = set()
        for change in self.diff:
            if change.field in changed:
                raise ValueError(f"duplicate diff field {change.field!r}")
            changed.add(change.field)
            if change.field not in self.pre_state:
                raise ValueError(f"diff field {change.field!r} is not in pre_state")
            if self.pre_state[change.field] != change.before:
                raise ValueError(f"diff before for {change.field!r} does not match pre_state")
            if self.post_state[change.field] != change.after:
                raise ValueError(f"diff after for {change.field!r} does not match post_state")
            if change.before == change.after:
                raise ValueError(f"diff field {change.field!r} is unchanged")
        for field, value in self.pre_state.items():
            if field not in changed and self.post_state[field] != value:
                raise ValueError(f"unlisted post_state change for {field!r}")


def seal_proposal(data: dict[str, Any]) -> ActionProposal:
    """Validate a proposal payload and assign a deterministic proposal ID."""
    payload = dict(data)
    payload.pop("proposal_id", None)
    canonical = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    proposal_id = "prop-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return ActionProposal.model_validate({**payload, "proposal_id": proposal_id})


def proposal_digest(proposal: ActionProposal) -> str:
    """Digest the complete immutable proposal for ledger idempotency checks."""
    canonical = json.dumps(
        proposal.model_dump(mode="json"),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def supersede_proposal(proposal: ActionProposal, *, by: str) -> ActionProposal:
    """Return a validated superseded copy; the original state and diff remain auditable."""
    data = proposal.model_dump(mode="json")
    data["status"] = "superseded"
    data["superseded_by"] = by
    data["requires_confirmation"] = False
    return ActionProposal.model_validate(data)
