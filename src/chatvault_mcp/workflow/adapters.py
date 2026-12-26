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

"""Pluggable workflow adapter interface and a synthetic in-memory order store."""

from __future__ import annotations

from abc import ABC, abstractmethod
import copy
from dataclasses import dataclass
import hashlib
import json
import threading
from typing import Any, Literal, Mapping

from chatvault_mcp.privacy import redact_sensitive
from chatvault_mcp.workflow.model import Precondition


class AdapterError(Exception):
    """Adapter failure; ``uncertain`` means the effect may have been applied."""

    def __init__(self, message: str, *, uncertain: bool = False, reason: str = "adapter_error"):
        super().__init__(redact_sensitive(message))
        self.uncertain = bool(uncertain)
        self.reason = reason or "adapter_error"


class ConflictError(AdapterError):
    """Known precondition conflict; no mutation was performed."""

    def __init__(self, message: str):
        super().__init__(message, uncertain=False, reason="precondition_conflict")


@dataclass(frozen=True)
class ResourceState:
    revision: int
    fields: dict[str, Any]

    def clone_fields(self) -> dict[str, Any]:
        return copy.deepcopy(self.fields)


class WorkflowAdapter(ABC):
    """Minimal pluggable boundary for ERP, Excel, Calendar, or other external systems."""

    name: str

    @abstractmethod
    def read(self, resource: str) -> ResourceState | None:
        """Read the current revision and fields for one resource."""

    @abstractmethod
    def apply(
        self,
        resource: str,
        *,
        preconditions: Precondition,
        post_state: dict[str, Any],
        idempotency_key: str,
    ) -> None:
        """Apply a validated post-state or raise AdapterError/ConflictError."""

    @abstractmethod
    def rollback(
        self,
        resource: str,
        *,
        pre_state: dict[str, Any],
        idempotency_key: str,
        expected_post_state: dict[str, Any] | None = None,
    ) -> None:
        """Restore the recorded pre-state for a previously claimed attempt."""


def _fields_digest(fields: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        dict(fields),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class InMemoryOrderAdapter(WorkflowAdapter):
    """Synthetic order store with revision preconditions and fault injection."""

    name = "fake-erp"

    def __init__(self, resources: Mapping[str, Mapping[str, Any]] | None = None):
        self._lock = threading.RLock()
        self._store: dict[str, ResourceState] = {}
        for resource, fields in (resources or {}).items():
            self._store[resource] = ResourceState(revision=1, fields=copy.deepcopy(dict(fields)))
        self._idempotency: dict[str, tuple[str, str]] = {}
        self._fail_next: tuple[Literal["before", "after"], str] | None = None
        self.apply_calls = 0
        self.rollback_calls = 0

    def read(self, resource: str) -> ResourceState | None:
        with self._lock:
            current = self._store.get(resource)
            if current is None:
                return None
            return ResourceState(revision=current.revision, fields=copy.deepcopy(current.fields))

    def put_external(self, resource: str, fields: Mapping[str, Any]) -> int:
        """Simulate a concurrent external edit and return the new revision."""
        with self._lock:
            current = self._store.get(resource)
            revision = 1 if current is None else current.revision + 1
            self._store[resource] = ResourceState(revision=revision, fields=copy.deepcopy(dict(fields)))
            return revision

    def inject_apply_failure(self, mode: Literal["before", "after"], message: str = "synthetic adapter failure") -> None:
        if mode not in ("before", "after"):
            raise ValueError("mode must be 'before' or 'after'")
        with self._lock:
            self._fail_next = (mode, message)

    def apply(
        self,
        resource: str,
        *,
        preconditions: Precondition,
        post_state: dict[str, Any],
        idempotency_key: str,
    ) -> None:
        with self._lock:
            self.apply_calls += 1
            digest = _fields_digest(post_state)
            existing = self._idempotency.get(idempotency_key)
            if existing is not None:
                if existing == (resource, digest):
                    return
                raise AdapterError(
                    "idempotency key reused for a different change",
                    uncertain=False,
                    reason="idempotency_conflict",
                )
            current = self._store.get(resource)
            if current is None:
                raise ConflictError(f"resource missing: {resource}")
            if current.revision != preconditions.expected_revision:
                raise ConflictError("revision mismatch")
            for field, expected in preconditions.expected_fields.items():
                if current.fields.get(field) != expected:
                    raise ConflictError(f"precondition mismatch: {field}")
            failure = self._fail_next
            if failure is not None and failure[0] == "before":
                self._fail_next = None
                raise AdapterError(failure[1], uncertain=False, reason="adapter_failure")
            self._store[resource] = ResourceState(
                revision=current.revision + 1,
                fields=copy.deepcopy(dict(post_state)),
            )
            self._idempotency[idempotency_key] = (resource, digest)
            if failure is not None and failure[0] == "after":
                self._fail_next = None
                raise AdapterError(failure[1], uncertain=True, reason="adapter_ack_lost")

    def rollback(
        self,
        resource: str,
        *,
        pre_state: dict[str, Any],
        idempotency_key: str,
        expected_post_state: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self.rollback_calls += 1
            current = self._store.get(resource)
            if current is None:
                raise AdapterError(f"resource missing: {resource}", uncertain=False, reason="rollback_missing")
            if (
                expected_post_state is not None
                and current.fields != pre_state
                and current.fields != expected_post_state
            ):
                raise ConflictError("concurrent change prevents rollback")
            self._store[resource] = ResourceState(
                revision=current.revision + 1,
                fields=copy.deepcopy(dict(pre_state)),
            )
            self._idempotency.pop(idempotency_key, None)
