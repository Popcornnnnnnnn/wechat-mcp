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

"""Local-first encrypted delta sync engine prototype for issue #64.

Each device writes signed changesets into a local outbox, encrypts them with
the active vault epoch key, and appends opaque envelopes to a relay stream.
Merging is deterministic and idempotent:

- watermarks: grow-only max (int or lexicographic int list)
- key/value state: LWW by (Lamport clock, device id, op id)
- receipts: phase rank first (sent > rejected > failed > unknown > submitted
  > sending > awaiting_approval > pending > unwired > staged), then LWW
- control registry: device add is a union, device revoke wins permanently,
  epoch set is max
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import time
from typing import Any, Iterable, Mapping, Optional

from chatvault_mcp.private_files import open_private_input, private_output
from chatvault_mcp.sync_e2e.crypto import (
    AuthenticationError,
    DEFAULT_PBKDF2_ITERATIONS,
    DecryptionError,
    DeviceIdentity,
    KeyStore,
    PublicIdentity,
    SignatureError,
    StateError,
    SyncCryptoError,
    b64d,
    b64e,
    canonical_json,
    derive_grant_tag,
    new_key,
    verify_signature,
)
from chatvault_mcp.sync_e2e.model import (
    CHANGESET_SCHEMA,
    DOMAIN_CONTROL,
    DOMAIN_KV,
    DOMAIN_RECEIPT,
    DOMAIN_WATERMARK,
    GRANT_SCHEMA,
    OP_DOMAINS,
    STATE_SCHEMA,
    build_grant,
    decrypt_changeset,
    encrypt_changeset,
    envelope_metadata,
    make_join_ticket,
    normalize_watermark_value,
    open_grant,
    open_grant_sealed,
    parse_join_ticket,
    receipt_state_rank,
    signing_bytes,
    validate_changeset,
    verify_grant_payload,
)
from chatvault_mcp.sync_e2e.relay import Relay, RelayRecord


STATE_FILE = "state.json"
KEYSTORE_FILE = "keystore.json"
_QUARANTINE_LIMIT = 64


@dataclass
class SyncReport:
    """Counts from one incremental pull or sync."""

    pushed: int = 0
    grants_installed: int = 0
    grants_rejected: int = 0
    applied: int = 0
    duplicates: int = 0
    deferred: int = 0
    quarantined: int = 0
    ignored_revoked: int = 0


def _normalize_registry(devices: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(devices, Mapping):
        raise StateError("Device registry must be an object")
    normalized: dict[str, dict[str, Any]] = {}
    for device_id, raw in devices.items():
        try:
            identity = PublicIdentity.from_dict(raw)
        except ValueError as exc:
            raise StateError("Corrupted device registry entry") from exc
        if identity.device_id != device_id:
            raise StateError("Device registry key mismatch")
        normalized[device_id] = identity.to_dict()
    return normalized


def _new_state(
    *,
    vault_id: str,
    device_id: str,
    devices: Mapping[str, Any],
    revoked: Iterable[str],
    active_epoch: int,
) -> dict[str, Any]:
    return {
        "schema": STATE_SCHEMA,
        "vault_id": vault_id,
        "device_id": device_id,
        "lamport": 0,
        "counter": 0,
        "relay_cursor": 0,
        "grant_cursor": 0,
        "seen_changesets": [],
        "seen_ops": [],
        "state": {
            "active_epoch": int(active_epoch),
            "watermarks": {},
            "kv": {},
            "receipts": {},
            "devices": _normalize_registry(devices),
            "revoked": sorted({str(item) for item in revoked}),
        },
        "outbox": [],
        "deferred": {},
        "quarantine": [],
    }


def _write_json_private(path: Path, value: Mapping[str, Any]) -> None:
    with private_output(path, "w") as handle:
        handle.write(canonical_json(value).decode("utf-8"))


def _read_json_private(path: Path) -> dict[str, Any]:
    try:
        with open_private_input(path, mode="r") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise StateError(f"Missing sync state file: {path.name}") from exc
    except json.JSONDecodeError as exc:
        raise StateError("Corrupted sync state JSON") from exc
    if not isinstance(data, dict):
        raise StateError("Sync state must be an object")
    return data


def _load_state(path: Path, keystore: KeyStore) -> tuple[dict[str, Any], set[str], set[str]]:
    data = _read_json_private(path)
    if data.get("schema") != STATE_SCHEMA:
        raise StateError("Unsupported sync state schema")
    if data.get("vault_id") != keystore.vault_id:
        raise StateError("Sync state vault mismatch")
    if data.get("device_id") != keystore.identity.device_id:
        raise StateError("Sync state device mismatch")
    for counter_field in ("lamport", "counter", "relay_cursor", "grant_cursor"):
        if type(data.get(counter_field)) is not int or data[counter_field] < 0:
            raise StateError(f"Invalid sync state {counter_field}")
    state_data = data.get("state")
    if not isinstance(state_data, dict):
        raise StateError("Missing sync materialized state")
    if type(state_data.get("active_epoch")) is not int or state_data["active_epoch"] < 0:
        raise StateError("Invalid active epoch")
    if keystore.epoch_key(state_data["active_epoch"]) is None:
        raise StateError("Active epoch key is missing from keystore")
    for mapping_field in ("watermarks", "kv", "receipts", "devices"):
        if not isinstance(state_data.get(mapping_field), dict):
            raise StateError(f"Invalid sync state {mapping_field}")
    revoked = state_data.get("revoked")
    if not isinstance(revoked, list) or not all(isinstance(item, str) for item in revoked):
        raise StateError("Invalid revoked device list")
    normalized_devices = _normalize_registry(state_data["devices"])
    if keystore.identity.device_id not in normalized_devices:
        raise StateError("Local device missing from device registry")
    state_data["devices"] = normalized_devices
    seen_changesets_raw = data.get("seen_changesets")
    seen_ops_raw = data.get("seen_ops")
    if not isinstance(seen_changesets_raw, list) or not all(isinstance(x, str) for x in seen_changesets_raw):
        raise StateError("Invalid seen changeset list")
    if not isinstance(seen_ops_raw, list) or not all(isinstance(x, str) for x in seen_ops_raw):
        raise StateError("Invalid seen operation list")
    outbox = data.get("outbox")
    if not isinstance(outbox, list) or not all(isinstance(item, dict) for item in outbox):
        raise StateError("Invalid outbox")
    deferred = data.get("deferred")
    if not isinstance(deferred, dict) or not all(
        isinstance(key, str) and key.isdigit() and isinstance(value, dict) for key, value in deferred.items()
    ):
        raise StateError("Invalid deferred envelope map")
    quarantine = data.get("quarantine")
    if not isinstance(quarantine, list) or not all(isinstance(item, dict) for item in quarantine):
        raise StateError("Invalid quarantine log")
    return data, set(seen_changesets_raw), set(seen_ops_raw)


class SyncEngine:
    """One device's local-first state, key material and relay session."""

    def __init__(
        self,
        store_dir: Path | str,
        relay: Relay,
        keystore: KeyStore,
        state: dict[str, Any],
        *,
        seen_changesets: Optional[Iterable[str]] = None,
        seen_ops: Optional[Iterable[str]] = None,
    ) -> None:
        self.store_dir = Path(store_dir)
        self.relay = relay
        self._keystore = keystore
        self._state = state
        self._seen_changesets: set[str] = set(seen_changesets or [])
        self._seen_ops: set[str] = set(seen_ops or [])

    @property
    def keystore_path(self) -> Path:
        return self.store_dir / KEYSTORE_FILE

    @property
    def state_path(self) -> Path:
        return self.store_dir / STATE_FILE

    @property
    def vault_id(self) -> str:
        return self._keystore.vault_id

    @property
    def device_id(self) -> str:
        return self._keystore.identity.device_id

    @property
    def public_identity(self) -> PublicIdentity:
        return self._keystore.identity.public_identity

    @property
    def recovery_key(self) -> str:
        return self._keystore.recovery_key()

    @property
    def active_epoch(self) -> int:
        return self._state["state"]["active_epoch"]

    @property
    def cursor(self) -> int:
        return self._state["relay_cursor"]

    @property
    def outbox_count(self) -> int:
        return len(self._state["outbox"])

    @property
    def deferred_count(self) -> int:
        return len(self._state["deferred"])

    def devices(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._state["state"]["devices"])

    def revoked_devices(self) -> set[str]:
        return set(self._state["state"]["revoked"])

    def watermarks(self) -> dict[str, Any]:
        return copy.deepcopy(self._state["state"]["watermarks"])

    def kv(self) -> dict[str, Any]:
        return {
            key: copy.deepcopy(meta["value"])
            for key, meta in self._state["state"]["kv"].items()
        }

    def receipts(self) -> dict[str, Any]:
        return {
            key: copy.deepcopy(meta["value"])
            for key, meta in self._state["state"]["receipts"].items()
        }

    def quarantine_log(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._state["quarantine"])

    def _save_keystore(self) -> None:
        self._keystore.save(self.keystore_path)

    def _save_state(self) -> None:
        self._state["seen_changesets"] = sorted(self._seen_changesets)
        self._state["seen_ops"] = sorted(self._seen_ops)
        _write_json_private(self.state_path, self._state)

    @classmethod
    def create(
        cls,
        store_dir: Path | str,
        relay: Relay,
        passphrase: str,
        *,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> "SyncEngine":
        store = Path(store_dir)
        if (store / KEYSTORE_FILE).exists() or (store / STATE_FILE).exists():
            raise FileExistsError("Sync store already initialized")
        keystore = KeyStore.create(passphrase, iterations=iterations)
        state = _new_state(
            vault_id=keystore.vault_id,
            device_id=keystore.identity.device_id,
            devices={keystore.identity.device_id: keystore.identity.public_dict},
            revoked=[],
            active_epoch=0,
        )
        engine = cls(store, relay, keystore, state)
        engine._save_keystore()
        engine._save_state()
        return engine

    @classmethod
    def open(
        cls,
        store_dir: Path | str,
        relay: Relay,
        *,
        passphrase: Optional[str] = None,
        recovery_key: Optional[str] = None,
    ) -> "SyncEngine":
        store = Path(store_dir)
        keystore = KeyStore.load(
            store / KEYSTORE_FILE,
            passphrase=passphrase,
            recovery_key=recovery_key,
        )
        state, seen_changesets, seen_ops = _load_state(store / STATE_FILE, keystore)
        return cls(
            store,
            relay,
            keystore,
            state,
            seen_changesets=seen_changesets,
            seen_ops=seen_ops,
        )

    @classmethod
    def join(
        cls,
        store_dir: Path | str,
        relay: Relay,
        identity: DeviceIdentity,
        ticket: Mapping[str, Any],
        passphrase: str,
        *,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> "SyncEngine":
        store = Path(store_dir)
        if (store / KEYSTORE_FILE).exists() or (store / STATE_FILE).exists():
            raise FileExistsError("Sync store already initialized")
        try:
            vault_id, inviter = parse_join_ticket(ticket)
        except ValueError as exc:
            raise AuthenticationError("Invalid join ticket") from exc
        tag = derive_grant_tag(vault_id, identity.public_identity.encryption_key)
        candidates: list[dict[str, Any]] = []
        for record in relay.fetch("grants", 0):
            grant = record.payload
            if not isinstance(grant, Mapping):
                continue
            if (
                grant.get("schema") != GRANT_SCHEMA
                or grant.get("vault_id") != vault_id
                or grant.get("recipient_tag") != tag
            ):
                continue
            candidates.append(open_grant(grant, identity, inviter))
        if not candidates:
            raise AuthenticationError("No enrollment grant found for this device")
        candidate = max(candidates, key=lambda item: (item["epoch"], item["issued_at"]))
        if identity.device_id in candidate["revoked"]:
            raise AuthenticationError("Device is revoked")
        if identity.device_id not in candidate["devices"]:
            raise AuthenticationError("Enrollment grant does not register this device")
        if candidate["epoch"] not in candidate["epoch_keys"]:
            raise AuthenticationError("Enrollment grant missing current epoch key")
        keystore = KeyStore.create_for_identity(
            vault_id,
            identity,
            candidate["epoch_keys"],
            passphrase,
            iterations=iterations,
        )
        state = _new_state(
            vault_id=vault_id,
            device_id=identity.device_id,
            devices=candidate["devices"],
            revoked=[],
            active_epoch=candidate["epoch"],
        )
        engine = cls(store, relay, keystore, state)
        engine._save_keystore()
        engine._save_state()
        engine.pull()
        return engine

    def invite_device(self, joiner: PublicIdentity | Mapping[str, Any]) -> dict[str, Any]:
        """Register a new device, publish its sealed epoch-key grant, and return its join ticket."""
        if not isinstance(joiner, PublicIdentity):
            try:
                joiner = PublicIdentity.from_dict(joiner)
            except ValueError as exc:
                raise ValueError("Invalid joiner public identity") from exc
        if joiner.device_id in self.revoked_devices():
            raise ValueError("Cannot invite a revoked device identity")
        self._commit_ops(
            [
                {
                    "domain": DOMAIN_CONTROL,
                    "key": "device.add",
                    "value": joiner.to_dict(),
                }
            ]
        )
        devices = copy.deepcopy(self._state["state"]["devices"])
        grant = build_grant(
            self.vault_id,
            joiner,
            epoch_keys=self._keystore.epoch_keys,
            devices=devices,
            revoked=self._state["state"]["revoked"],
            epoch=self.active_epoch,
            grantor=self._keystore.identity,
        )
        self.relay.append("grants", grant)
        self.push()
        return make_join_ticket(self.vault_id, self._keystore.identity.public_identity)

    def revoke_device(self, target_device_id: str) -> int:
        """Revoke one device, rotate the content epoch key, and grant it only to survivors."""
        if not isinstance(target_device_id, str) or not target_device_id:
            raise ValueError("Target device id must be a non-empty string")
        if target_device_id == self.device_id:
            raise ValueError("Cannot revoke the active device")
        devices = self._state["state"]["devices"]
        revoked = set(self._state["state"]["revoked"])
        if target_device_id not in devices:
            raise ValueError("Unknown device")
        if target_device_id in revoked:
            raise ValueError("Device is already revoked")
        new_epoch = self.active_epoch + 1
        self._keystore.add_epoch_key(new_epoch, new_key())
        self._save_keystore()
        self._commit_ops(
            [
                {
                    "domain": DOMAIN_CONTROL,
                    "key": "device.revoke",
                    "value": {"device_id": target_device_id},
                },
                {
                    "domain": DOMAIN_CONTROL,
                    "key": "epoch.set",
                    "value": {"epoch": new_epoch},
                },
            ],
            epoch=new_epoch,
        )
        devices_after = copy.deepcopy(self._state["state"]["devices"])
        revoked_after = list(self._state["state"]["revoked"])
        remaining = sorted(
            device_id
            for device_id in devices_after
            if device_id != self.device_id and device_id not in set(revoked_after)
        )
        for device_id in remaining:
            recipient = PublicIdentity.from_dict(devices_after[device_id])
            grant = build_grant(
                self.vault_id,
                recipient,
                epoch_keys=self._keystore.epoch_keys,
                devices=devices_after,
                revoked=revoked_after,
                epoch=new_epoch,
                grantor=self._keystore.identity,
            )
            self.relay.append("grants", grant)
        self.push()
        return new_epoch

    def set_watermark(self, session_id: str, value: Any) -> str:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Watermark session id must be a non-empty string")
        normalize_watermark_value(value)
        return self._commit_ops(
            [
                {
                    "domain": DOMAIN_WATERMARK,
                    "key": session_id,
                    "value": copy.deepcopy(value),
                }
            ]
        )

    def set_kv(self, key: str, value: Any) -> str:
        if not isinstance(key, str) or not key:
            raise ValueError("State key must be a non-empty string")
        try:
            canonical_json(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("State value must be JSON serializable") from exc
        return self._commit_ops(
            [
                {
                    "domain": DOMAIN_KV,
                    "key": key,
                    "value": copy.deepcopy(value),
                }
            ]
        )

    def set_receipt(self, receipt_id: str, value: Mapping[str, Any]) -> str:
        if not isinstance(receipt_id, str) or not receipt_id:
            raise ValueError("Receipt id must be a non-empty string")
        if not isinstance(value, Mapping):
            raise ValueError("Receipt value must be an object")
        copied = copy.deepcopy(dict(value))
        receipt_state_rank(copied.get("state"))
        return self._commit_ops(
            [
                {
                    "domain": DOMAIN_RECEIPT,
                    "key": receipt_id,
                    "value": copied,
                }
            ]
        )

    def commit_ops(self, ops: list[Mapping[str, Any]]) -> str:
        """Apply a batch of operations as one encrypted changeset."""
        return self._commit_ops(ops)

    def push(self) -> int:
        pending = list(self._state["outbox"])
        if not pending:
            return 0
        for envelope in pending:
            self.relay.append("envelopes", envelope)
        self._state["outbox"] = []
        self._save_state()
        return len(pending)

    def pull(self, *, strict: bool = False) -> SyncReport:
        report = SyncReport()
        self._refresh_grants(report)
        for seq_text in sorted(list(self._state["deferred"].keys()), key=lambda item: int(item)):
            seq = int(seq_text)
            envelope = self._state["deferred"].get(seq_text)
            if envelope is None:
                continue
            try:
                self._process_envelope(seq, envelope, report, strict=strict, from_deferred=True)
            except SyncCryptoError:
                self._save_state()
                raise
        for record in self.relay.fetch("envelopes", self._state["relay_cursor"]):
            try:
                self._process_envelope(record.seq, record.payload, report, strict=strict, from_deferred=False)
            except SyncCryptoError:
                self._save_state()
                raise
            if record.seq > self._state["relay_cursor"]:
                self._state["relay_cursor"] = record.seq
        self._save_state()
        return report

    def sync(self, *, strict: bool = False) -> SyncReport:
        pushed = self.push()
        report = self.pull(strict=strict)
        report.pushed = pushed
        return report

    def _commit_ops(self, ops: list[Mapping[str, Any]], *, epoch: Optional[int] = None) -> str:
        if not isinstance(ops, list) or not ops:
            raise ValueError("At least one operation is required")
        epoch_use = self.active_epoch if epoch is None else epoch
        if type(epoch_use) is not int or epoch_use < 0:
            raise ValueError("Epoch must be a non-negative integer")
        epoch_key = self._keystore.epoch_key(epoch_use)
        if epoch_key is None:
            raise StateError(f"Missing key for epoch {epoch_use}")
        clean_ops: list[dict[str, Any]] = []
        for op in ops:
            if not isinstance(op, Mapping):
                raise ValueError("Operation must be an object")
            domain = op.get("domain")
            if domain not in OP_DOMAINS:
                raise ValueError("Unsupported operation domain")
            key = op.get("key")
            if not isinstance(key, str) or not key:
                raise ValueError("Operation key must be a non-empty string")
            if "value" not in op:
                raise ValueError("Operation missing value")
            clean_ops.append(
                {
                    "domain": domain,
                    "key": key,
                    "value": copy.deepcopy(op["value"]),
                }
            )
        old_lamport = self._state["lamport"]
        old_counter = self._state["counter"]
        old_state = copy.deepcopy(self._state["state"])
        old_outbox = list(self._state["outbox"])
        old_seen_changesets = set(self._seen_changesets)
        old_seen_ops = set(self._seen_ops)
        try:
            changeset_id = "cs_" + os.urandom(16).hex()
            lamport = old_lamport + 1
            counter = old_counter + 1
            finalized_ops = [
                {
                    "op_id": f"{changeset_id}:{index}",
                    "domain": op["domain"],
                    "key": op["key"],
                    "value": op["value"],
                }
                for index, op in enumerate(clean_ops)
            ]
            body = {
                "schema": CHANGESET_SCHEMA,
                "v": 1,
                "vault_id": self.vault_id,
                "changeset_id": changeset_id,
                "device_id": self.device_id,
                "counter": counter,
                "lamport": lamport,
                "created_at": int(time.time()),
                "ops": finalized_ops,
            }
            body_bytes = canonical_json(body)
            signature = b64e(self._keystore.identity.sign(body_bytes))
            changeset = {**body, "signature": signature}
            canonical_json(changeset)
            working = copy.deepcopy(self._state["state"])
            for op in finalized_ops:
                self._apply_op(working, op, lamport, self.device_id)
            envelope = encrypt_changeset(self.vault_id, epoch_use, epoch_key, changeset)
            self._state["lamport"] = lamport
            self._state["counter"] = counter
            self._state["state"] = working
            self._state["outbox"] = old_outbox + [envelope]
            self._seen_changesets = old_seen_changesets | {changeset_id}
            self._seen_ops = old_seen_ops | {op["op_id"] for op in finalized_ops}
            self._save_state()
            return changeset_id
        except Exception:
            self._state["lamport"] = old_lamport
            self._state["counter"] = old_counter
            self._state["state"] = old_state
            self._state["outbox"] = old_outbox
            self._seen_changesets = old_seen_changesets
            self._seen_ops = old_seen_ops
            raise

    def _record_quarantine(self, stream: str, seq: int, reason: str) -> None:
        log = self._state["quarantine"]
        log.append({"stream": stream, "seq": int(seq), "reason": reason})
        if len(log) > _QUARANTINE_LIMIT:
            del log[: len(log) - _QUARANTINE_LIMIT]

    def _refresh_grants(self, report: SyncReport) -> None:
        records = self.relay.fetch("grants", self._state["grant_cursor"])
        if not records:
            return
        my_tag = derive_grant_tag(self.vault_id, self._keystore.identity.public_identity.encryption_key)
        key_added = False
        for record in records:
            if record.seq <= self._state["grant_cursor"]:
                continue
            self._state["grant_cursor"] = record.seq
            grant = record.payload
            if not isinstance(grant, Mapping):
                self._record_quarantine("grants", record.seq, "malformed_grant")
                report.grants_rejected += 1
                continue
            if (
                grant.get("schema") != GRANT_SCHEMA
                or grant.get("vault_id") != self.vault_id
                or grant.get("recipient_tag") != my_tag
            ):
                continue
            try:
                raw_payload = open_grant_sealed(grant, self._keystore.identity)
            except SyncCryptoError:
                self._record_quarantine("grants", record.seq, "unreadable_grant")
                report.grants_rejected += 1
                continue
            issuer_id = raw_payload.get("issued_by")
            device_raw = (
                self._state["state"]["devices"].get(issuer_id)
                if isinstance(issuer_id, str)
                else None
            )
            if device_raw is None:
                self._record_quarantine("grants", record.seq, "unknown_grant_issuer")
                report.grants_rejected += 1
                continue
            try:
                issuer_public = PublicIdentity.from_dict(device_raw)
                payload = verify_grant_payload(raw_payload, issuer_public)
            except (ValueError, SyncCryptoError):
                self._record_quarantine("grants", record.seq, "invalid_grant_signature")
                report.grants_rejected += 1
                continue
            if issuer_id in set(self._state["state"]["revoked"]):
                self._record_quarantine("grants", record.seq, "revoked_grant_issuer")
                report.grants_rejected += 1
                continue
            if payload["vault_id"] != self.vault_id or payload["recipient_device_id"] != self.device_id:
                self._record_quarantine("grants", record.seq, "grant_scope_mismatch")
                report.grants_rejected += 1
                continue
            conflicts = [
                epoch
                for epoch, key in payload["epoch_keys"].items()
                if self._keystore.epoch_key(epoch) not in (None, key)
            ]
            if conflicts:
                self._record_quarantine("grants", record.seq, "epoch_key_conflict")
                report.grants_rejected += 1
                continue
            for epoch, key in payload["epoch_keys"].items():
                if self._keystore.epoch_key(epoch) is None:
                    self._keystore.add_epoch_key(epoch, key)
                    report.grants_installed += 1
                    key_added = True
        if key_added:
            self._save_keystore()

    def _reject_envelope(
        self,
        seq: int,
        report: SyncReport,
        reason: str,
        *,
        strict: bool,
        from_deferred: bool,
        error: Optional[SyncCryptoError] = None,
    ) -> None:
        if from_deferred:
            self._state["deferred"].pop(str(seq), None)
        self._record_quarantine("envelopes", seq, reason)
        report.quarantined += 1
        if strict:
            if error is not None:
                raise error
            raise DecryptionError(f"Envelope rejected: {reason}")

    def _process_envelope(
        self,
        seq: int,
        envelope: Any,
        report: SyncReport,
        *,
        strict: bool,
        from_deferred: bool,
    ) -> None:
        deferred_key = str(seq)
        try:
            vault_id, epoch = envelope_metadata(envelope)
        except DecryptionError as exc:
            self._reject_envelope(
                seq, report, "malformed_envelope", strict=strict, from_deferred=from_deferred, error=exc
            )
            return
        if vault_id != self.vault_id:
            self._reject_envelope(
                seq, report, "vault_mismatch", strict=strict, from_deferred=from_deferred
            )
            return
        epoch_key = self._keystore.epoch_key(epoch)
        if epoch_key is None:
            self._state["deferred"][deferred_key] = copy.deepcopy(dict(envelope))
            report.deferred += 1
            return
        try:
            changeset = decrypt_changeset(envelope, epoch_key)
            validate_changeset(changeset, self.vault_id)
        except (DecryptionError, ValueError) as exc:
            error = exc if isinstance(exc, SyncCryptoError) else DecryptionError("Malformed changeset")
            self._reject_envelope(
                seq, report, "corrupted_ciphertext", strict=strict, from_deferred=from_deferred, error=error
            )
            return
        changeset_id = changeset["changeset_id"]
        if changeset_id in self._seen_changesets:
            self._state["deferred"].pop(deferred_key, None)
            report.duplicates += 1
            return
        sender_id = changeset["device_id"]
        if sender_id in set(self._state["state"]["revoked"]):
            self._state["deferred"].pop(deferred_key, None)
            self._record_quarantine("envelopes", seq, "revoked_sender")
            report.ignored_revoked += 1
            return
        sender_raw = self._state["state"]["devices"].get(sender_id)
        if sender_raw is None:
            self._reject_envelope(
                seq, report, "unknown_device", strict=strict, from_deferred=from_deferred
            )
            return
        try:
            sender_public = PublicIdentity.from_dict(sender_raw)
            signature = b64d(changeset.get("signature"))
            verify_signature(sender_public, signing_bytes(changeset), signature)
        except (ValueError, SyncCryptoError) as exc:
            error = exc if isinstance(exc, SyncCryptoError) else SignatureError("Invalid signature")
            self._reject_envelope(
                seq, report, "invalid_signature", strict=strict, from_deferred=from_deferred, error=error
            )
            return
        working = copy.deepcopy(self._state["state"])
        new_op_ids: list[str] = []
        try:
            for op in changeset["ops"]:
                op_id = op["op_id"]
                if op_id in self._seen_ops:
                    continue
                self._apply_op(working, op, changeset["lamport"], sender_id)
                new_op_ids.append(op_id)
        except (ValueError, TypeError, KeyError):
            self._reject_envelope(
                seq, report, "invalid_operation", strict=strict, from_deferred=from_deferred
            )
            return
        self._state["state"] = working
        self._state["lamport"] = max(self._state["lamport"], changeset["lamport"])
        self._seen_ops.update(new_op_ids)
        self._seen_changesets.add(changeset_id)
        self._state["deferred"].pop(deferred_key, None)
        report.applied += 1

    def _apply_op(
        self,
        state_data: dict[str, Any],
        op: Mapping[str, Any],
        lamport: int,
        device_id: str,
    ) -> None:
        domain = op["domain"]
        key = op["key"]
        value = op["value"]
        op_id = op["op_id"]
        if domain == DOMAIN_WATERMARK:
            candidate = normalize_watermark_value(value)
            current = state_data["watermarks"].get(key)
            if current is None or candidate > normalize_watermark_value(current):
                state_data["watermarks"][key] = copy.deepcopy(value)
        elif domain == DOMAIN_KV:
            candidate_order = (int(lamport), str(device_id), str(op_id))
            current = state_data["kv"].get(key)
            if current is None or candidate_order > (
                current["clock"],
                current["device_id"],
                current["op_id"],
            ):
                state_data["kv"][key] = {
                    "value": copy.deepcopy(value),
                    "clock": int(lamport),
                    "device_id": str(device_id),
                    "op_id": str(op_id),
                }
        elif domain == DOMAIN_RECEIPT:
            if not isinstance(value, dict):
                raise ValueError("Receipt value must be an object")
            rank = receipt_state_rank(value.get("state"))
            candidate_order = (rank, int(lamport), str(device_id), str(op_id))
            current = state_data["receipts"].get(key)
            if current is None or candidate_order > (
                current["rank"],
                current["clock"],
                current["device_id"],
                current["op_id"],
            ):
                state_data["receipts"][key] = {
                    "value": copy.deepcopy(value),
                    "rank": rank,
                    "clock": int(lamport),
                    "device_id": str(device_id),
                    "op_id": str(op_id),
                }
        elif domain == DOMAIN_CONTROL:
            if key == "device.add":
                identity = PublicIdentity.from_dict(value)
                state_data["devices"][identity.device_id] = identity.to_dict()
            elif key == "device.revoke":
                if not isinstance(value, dict):
                    raise ValueError("Invalid revoke value")
                target = value.get("device_id")
                if not isinstance(target, str) or not target:
                    raise ValueError("Invalid revoke device id")
                revoked = set(state_data["revoked"])
                revoked.add(target)
                state_data["revoked"] = sorted(revoked)
            elif key == "epoch.set":
                if not isinstance(value, dict):
                    raise ValueError("Invalid epoch.set value")
                epoch = value.get("epoch")
                if type(epoch) is not int or epoch < 0:
                    raise ValueError("Invalid epoch.set value")
                if epoch > state_data["active_epoch"]:
                    state_data["active_epoch"] = epoch
            else:
                raise ValueError(f"Unsupported control operation: {key}")
        else:
            raise ValueError(f"Unsupported operation domain: {domain}")


__all__ = [
    "KEYSTORE_FILE",
    "STATE_FILE",
    "SyncEngine",
    "SyncReport",
]
