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

"""Synthetic end-to-end sync spike tests for issue #64."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from chatvault_mcp.sync_e2e import (
    AuthenticationError,
    DecryptionError,
    DeviceIdentity,
    FileRelay,
    KeyStore,
    MemoryRelay,
    SyncEngine,
    b64d,
    b64e,
    canonical_json,
    decode_recovery_key,
    derive_grant_tag,
    encode_recovery_key,
    encrypt_changeset,
    new_key,
)
from chatvault_mcp.sync_e2e.model import CHANGESET_SCHEMA, decrypt_changeset


TEST_ITERATIONS = 1000
PASS_A = "synthetic-passphrase-a"
PASS_B = "synthetic-passphrase-b"
PASS_C = "synthetic-passphrase-c"
PASS_D = "synthetic-passphrase-d"


def _create(root: Path, relay, name: str, passphrase: str = PASS_A) -> SyncEngine:
    return SyncEngine.create(root / name, relay, passphrase, iterations=TEST_ITERATIONS)


def _enroll(
    inviter: SyncEngine,
    root: Path,
    relay,
    name: str,
    passphrase: str = PASS_A,
    *,
    identity: DeviceIdentity | None = None,
) -> SyncEngine:
    identity = identity or DeviceIdentity.generate()
    ticket = inviter.invite_device(identity.public_identity)
    return SyncEngine.join(
        root / name,
        relay,
        identity,
        ticket,
        passphrase,
        iterations=TEST_ITERATIONS,
    )


def _flip_b64_byte(text: str) -> str:
    raw = bytearray(b64d(text))
    raw[0] ^= 0x01
    return b64e(bytes(raw))


def _envelope_payloads(relay, stream: str = "envelopes") -> list[dict]:
    return [record.payload for record in relay.fetch(stream)]


def _sync_all(*engines: SyncEngine) -> None:
    for engine in engines:
        engine.sync()


def test_passphrase_recovery_key_and_wrong_secret(tmp_path: Path) -> None:
    relay = MemoryRelay()
    engine = _create(tmp_path, relay, "a")
    engine.set_kv("marker-key", {"secret": "local-value"})
    engine.push()

    keystore_text = engine.keystore_path.read_text(encoding="utf-8")
    assert PASS_A not in keystore_text
    assert engine.recovery_key not in keystore_text
    assert "wrapped_master" in keystore_text
    assert b64e(engine.public_identity.encryption_key) not in keystore_text

    with pytest.raises(AuthenticationError):
        SyncEngine.open(tmp_path / "a", relay, passphrase="wrong-passphrase")

    reopened = SyncEngine.open(tmp_path / "a", relay, passphrase=PASS_A)
    assert reopened.device_id == engine.device_id
    assert reopened.vault_id == engine.vault_id
    assert reopened.kv() == {"marker-key": {"secret": "local-value"}}

    recovery = engine.recovery_key
    assert recovery.startswith("CV-RECOVERY-1-")
    assert decode_recovery_key(recovery) == decode_recovery_key(recovery.upper())
    recovered = SyncEngine.open(tmp_path / "a", relay, recovery_key=recovery)
    assert recovered.device_id == engine.device_id
    assert recovered.kv() == engine.kv()
    recovered.set_kv("after-recovery", "ok")
    assert recovered.outbox_count == 1

    wrong_recovery = encode_recovery_key(new_key())
    with pytest.raises(AuthenticationError):
        SyncEngine.open(tmp_path / "a", relay, recovery_key=wrong_recovery)
    tamper_index = len("CV-RECOVERY-1-") + 10
    replacement = "A" if recovery[tamper_index] != "A" else "B"
    broken_recovery = recovery[:tamper_index] + replacement + recovery[tamper_index + 1 :]
    with pytest.raises(AuthenticationError):
        SyncEngine.open(tmp_path / "a", relay, recovery_key=broken_recovery)


def test_two_device_incremental_delta_and_convergence(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)
    baseline_envelopes = len(relay.fetch("envelopes"))

    device_a.set_watermark("session-alpha", 120)
    device_a.set_kv("topic", {"label": "alpha"})
    device_a.set_receipt("idem-1", {"state": "staged", "target": "alpha"})
    assert device_a.outbox_count == 3
    assert len(relay.fetch("envelopes")) == baseline_envelopes

    assert device_a.push() == 3
    assert len(relay.fetch("envelopes")) == baseline_envelopes + 3
    report_b = device_b.sync()
    assert report_b.applied == 3
    assert report_b.pushed == 0
    assert device_b.watermarks() == device_a.watermarks()
    assert device_b.kv() == device_a.kv()
    assert device_b.receipts() == device_a.receipts()

    idle = device_b.sync()
    assert idle.applied == 0
    assert idle.duplicates == 0

    device_b.set_watermark("session-alpha", 130)
    device_b.set_kv("topic", {"label": "beta"})
    device_b.set_receipt("idem-1", {"state": "submitted", "target": "alpha"})
    assert device_b.push() == 3
    report_a = device_a.sync()
    assert report_a.applied == 3
    assert device_a.watermarks() == {"session-alpha": 130}
    assert device_a.kv() == {"topic": {"label": "beta"}}
    assert device_a.receipts() == {"idem-1": {"state": "submitted", "target": "alpha"}}
    assert device_a.watermarks() == device_b.watermarks()
    assert device_a.kv() == device_b.kv()
    assert device_a.receipts() == device_b.receipts()


def test_concurrent_merge_rules_deterministic(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)
    assert device_a.active_epoch == device_b.active_epoch == 0

    device_a.set_watermark("shared", 100)
    device_a.set_watermark("composite", [500, 9])
    device_a.set_kv("shared-key", {"from": "a"})
    device_a.set_kv("only-a", "a-value")
    device_a.set_receipt("idem-shared", {"state": "staged", "target": "a"})

    device_b.set_watermark("shared", 80)
    device_b.set_watermark("composite", [500, 10])
    device_b.set_kv("shared-key", {"from": "b"})
    device_b.set_kv("only-b", "b-value")
    device_b.set_receipt("idem-shared", {"state": "sent", "target": "b"})

    assert device_a.push() == 5
    assert device_b.push() == 5
    device_b.sync()
    device_a.sync()

    expected_winner = "a" if device_a.device_id > device_b.device_id else "b"
    for engine in (device_a, device_b):
        assert engine.watermarks() == {"shared": 100, "composite": [500, 10]}
        assert engine.receipts() == {"idem-shared": {"state": "sent", "target": "b"}}
        assert engine.kv() == {
            "shared-key": {"from": expected_winner},
            "only-a": "a-value",
            "only-b": "b-value",
        }
    assert device_a.kv() == device_b.kv()

    device_a.set_kv("shared-key", {"from": "post-sync-a"})
    device_a.set_watermark("shared", 100)
    device_a.push()
    device_b.sync()
    assert device_b.kv()["shared-key"] == {"from": "post-sync-a"}
    assert device_a.watermarks() == device_b.watermarks() == {"shared": 100, "composite": [500, 10]}


def test_three_device_out_of_order_and_duplicates(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)

    device_a.set_watermark("replayed", 7)
    device_a.set_kv("replayed-key", {"value": "out-of-order"})
    device_a.set_receipt("replayed-receipt", {"state": "sent", "target": "c"})
    assert device_a.push() == 3

    report = device_b.sync()
    assert report.applied == 3
    state_before_duplicates = device_b.kv()
    envelopes = _envelope_payloads(relay)
    for payload in envelopes:
        relay.append("envelopes", copy.deepcopy(payload))
    duplicate_report = device_b.sync()
    assert duplicate_report.applied == 0
    assert duplicate_report.duplicates == len(envelopes)
    assert device_b.kv() == state_before_duplicates

    identity_c = DeviceIdentity.generate()
    ticket_c = device_a.invite_device(identity_c.public_identity)
    original_envelopes = _envelope_payloads(relay)
    original_grants = _envelope_payloads(relay, "grants")

    reordered = MemoryRelay()
    for grant in original_grants:
        reordered.append("grants", copy.deepcopy(grant))
    for payload in reversed(original_envelopes):
        reordered.append("envelopes", copy.deepcopy(payload))
        reordered.append("envelopes", copy.deepcopy(payload))
    device_c = SyncEngine.join(
        tmp_path / "c",
        reordered,
        identity_c,
        ticket_c,
        PASS_C,
        iterations=TEST_ITERATIONS,
    )
    assert device_c.watermarks() == device_a.watermarks()
    assert device_c.kv() == device_a.kv()
    assert device_c.receipts() == device_a.receipts()
    assert set(device_c.devices()) == set(device_a.devices())
    assert device_c.active_epoch == device_a.active_epoch


def test_corrupted_tampered_ciphertext_strict_and_wrong_key(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)

    device_a.set_kv("safe-key", "safe-value")
    device_a.push()
    safe_envelope = _envelope_payloads(relay)[-1]
    device_b.sync()
    assert device_b.kv() == {"safe-key": "safe-value"}

    keystore = KeyStore.load(device_a.keystore_path, passphrase=PASS_A)
    epoch_key = keystore.epoch_key(0)
    assert epoch_key is not None
    assert decrypt_changeset(safe_envelope, epoch_key)["ops"][0]["key"] == "safe-key"
    with pytest.raises(DecryptionError):
        decrypt_changeset(safe_envelope, new_key())

    body = {
        "schema": CHANGESET_SCHEMA,
        "v": 1,
        "vault_id": device_a.vault_id,
        "changeset_id": "cs_tamper_target",
        "device_id": device_a.device_id,
        "counter": 99,
        "lamport": 5,
        "created_at": 1,
        "ops": [
            {
                "op_id": "op_tamper_target",
                "domain": "kv",
                "key": "tamper-target",
                "value": "must-not-apply",
            }
        ],
    }
    signature = b64e(keystore.identity.sign(canonical_json(body)))
    valid_envelope = encrypt_changeset(
        device_a.vault_id,
        0,
        epoch_key,
        {**body, "signature": signature},
    )
    tampered = copy.deepcopy(valid_envelope)
    tampered["ciphertext"] = _flip_b64_byte(tampered["ciphertext"])
    with pytest.raises(DecryptionError):
        decrypt_changeset(tampered, epoch_key)
    relay.append("envelopes", tampered)

    with pytest.raises(DecryptionError):
        device_b.pull(strict=True)
    assert "tamper-target" not in device_b.kv()
    strict_report = device_b.pull(strict=False)
    assert strict_report.quarantined >= 1
    assert "tamper-target" not in device_b.kv()
    assert any(entry["reason"] == "corrupted_ciphertext" for entry in device_b.quarantine_log())

    malformed = {"schema": "bad-envelope", "ciphertext": "AAAA"}
    relay.append("envelopes", malformed)
    wrong_vault = copy.deepcopy(valid_envelope)
    wrong_vault["vault_id"] = "other-opaque-vault"
    relay.append("envelopes", wrong_vault)
    wrong_schema = copy.deepcopy(valid_envelope)
    wrong_schema["schema"] = "chatvault.e2e.envelope.v0"
    relay.append("envelopes", wrong_schema)
    report = device_b.sync()
    assert report.quarantined >= 3
    assert "tamper-target" not in device_b.kv()
    reasons = {entry["reason"] for entry in device_b.quarantine_log()}
    assert {"malformed_envelope", "vault_mismatch"}.issubset(reasons)


def test_tampered_or_mismatched_grant_rejected(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    joiner = DeviceIdentity.generate()
    ticket = device_a.invite_device(joiner.public_identity)
    grants = _envelope_payloads(relay, "grants")
    assert len(grants) == 1
    valid_grant = grants[0]

    tampered = copy.deepcopy(valid_grant)
    tampered["sealed"]["ciphertext"] = _flip_b64_byte(tampered["sealed"]["ciphertext"])
    tampered_relay = MemoryRelay()
    tampered_relay.append("grants", tampered)
    with pytest.raises(DecryptionError):
        SyncEngine.join(
            tmp_path / "joiner-tampered",
            tampered_relay,
            joiner,
            ticket,
            PASS_B,
            iterations=TEST_ITERATIONS,
        )

    wrong_ticket = copy.deepcopy(ticket)
    wrong_ticket["inviter"] = DeviceIdentity.generate().public_dict
    with pytest.raises(AuthenticationError):
        SyncEngine.join(
            tmp_path / "joiner-wrong-inviter",
            relay,
            joiner,
            wrong_ticket,
            PASS_B,
            iterations=TEST_ITERATIONS,
        )

    other_joiner = DeviceIdentity.generate()
    with pytest.raises(AuthenticationError):
        SyncEngine.join(
            tmp_path / "other-joiner",
            relay,
            other_joiner,
            ticket,
            PASS_B,
            iterations=TEST_ITERATIONS,
        )

    with pytest.raises(AuthenticationError):
        SyncEngine.join(
            tmp_path / "joiner-bad-ticket",
            relay,
            joiner,
            {"schema": "bad-ticket"},
            PASS_B,
            iterations=TEST_ITERATIONS,
        )


def test_unknown_device_and_forged_signature_change_set_quarantined(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)

    device_a.set_kv("safe-key", "safe-value")
    device_a.push()
    safe_envelope = _envelope_payloads(relay)[-1]
    device_b.sync()
    assert device_b.kv() == {"safe-key": "safe-value"}

    keystore = KeyStore.load(device_a.keystore_path, passphrase=PASS_A)
    epoch_key = keystore.epoch_key(0)
    rogue = DeviceIdentity.generate()
    body = {
        "schema": CHANGESET_SCHEMA,
        "v": 1,
        "vault_id": device_a.vault_id,
        "changeset_id": "cs_rogue",
        "device_id": rogue.device_id,
        "counter": 1,
        "lamport": 99,
        "created_at": 1,
        "ops": [
            {
                "op_id": "op_rogue",
                "domain": "kv",
                "key": "forged-key",
                "value": "forged-value",
            }
        ],
    }
    forged_signature = b64e(rogue.sign(canonical_json(body)))
    forged_envelope = encrypt_changeset(
        device_a.vault_id,
        0,
        epoch_key,
        {**body, "signature": forged_signature},
    )
    relay.append("envelopes", forged_envelope)
    report = device_b.sync()
    assert report.quarantined == 1
    assert "forged-key" not in device_b.kv()

    changeset = decrypt_changeset(safe_envelope, epoch_key)
    changeset["changeset_id"] = "cs_bad_signature"
    changeset["ops"] = [
        {
            "op_id": "op_bad_signature",
            "domain": "kv",
            "key": "sig-target",
            "value": "must-not-apply",
        }
    ]
    changeset["signature"] = b64e(b"\x00" * 64)
    bad_signature_envelope = encrypt_changeset(device_a.vault_id, 0, epoch_key, changeset)
    relay.append("envelopes", bad_signature_envelope)
    report = device_b.sync()
    assert report.quarantined == 1
    assert "sig-target" not in device_b.kv()
    assert any(entry["reason"] == "invalid_signature" for entry in device_b.quarantine_log())


def test_restart_persistence_file_relay_and_offline_outbox(tmp_path: Path) -> None:
    relay_dir = tmp_path / "relay"
    relay = FileRelay(relay_dir)
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    _sync_all(device_a, device_b)
    baseline_envelopes = len(FileRelay(relay_dir).fetch("envelopes"))

    device_a.set_watermark("offline-session", 44)
    device_a.set_kv("offline-key", {"value": "queued"})
    device_a.set_receipt("offline-idem", {"state": "staged"})
    assert device_a.outbox_count == 3
    del device_a

    reopened_a = SyncEngine.open(tmp_path / "a", FileRelay(relay_dir), passphrase=PASS_A)
    assert reopened_a.watermarks() == {"offline-session": 44}
    assert reopened_a.kv() == {"offline-key": {"value": "queued"}}
    assert reopened_a.receipts() == {"offline-idem": {"state": "staged"}}
    assert reopened_a.outbox_count == 3
    assert reopened_a.push() == 3
    assert len(FileRelay(relay_dir).fetch("envelopes")) == baseline_envelopes + 3
    assert reopened_a.outbox_count == 0

    reopened_a_again = SyncEngine.open(tmp_path / "a", FileRelay(relay_dir), passphrase=PASS_A)
    assert reopened_a_again.push() == 0

    reopened_b = SyncEngine.open(tmp_path / "b", FileRelay(relay_dir), passphrase=PASS_B)
    report_b = reopened_b.sync()
    assert report_b.applied == 3
    assert reopened_b.watermarks() == {"offline-session": 44}
    assert reopened_b.kv() == {"offline-key": {"value": "queued"}}
    assert reopened_b.receipts() == {"offline-idem": {"state": "staged"}}
    assert reopened_b.cursor == len(FileRelay(relay_dir).fetch("envelopes"))
    idle = reopened_b.sync()
    assert idle.applied == 0
    assert idle.duplicates == 0

    reopened_b.set_kv("response-key", "from-b")
    assert reopened_b.push() == 1
    del reopened_b
    reopened_b_later = SyncEngine.open(tmp_path / "b", FileRelay(relay_dir), passphrase=PASS_B)
    reopened_a_later = SyncEngine.open(tmp_path / "a", FileRelay(relay_dir), passphrase=PASS_A)
    _sync_all(reopened_a_later, reopened_b_later)
    assert reopened_a_later.kv() == reopened_b_later.kv()
    assert reopened_a_later.kv()["response-key"] == "from-b"


def test_relay_and_grants_are_opaque_no_plaintext(tmp_path: Path) -> None:
    relay_dir = tmp_path / "relay"
    relay = FileRelay(relay_dir)
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)

    markers = [
        "watermark-session-secret-77a1",
        "private-topic-key-81c2",
        "PRIVATE_DRAFT_MARKER_e7a1c9",
        "RECIPIENT_MARKER_f3b2d4",
        "idem-receipt-key-55aa",
        "RECEIPT_TARGET_MARKER_9c1d",
        "SERVER_MARKER_77be",
    ]
    device_a.set_watermark("watermark-session-secret-77a1", 98765)
    device_a.set_kv(
        "private-topic-key-81c2",
        {"draft": "PRIVATE_DRAFT_MARKER_e7a1c9", "target": "RECIPIENT_MARKER_f3b2d4"},
    )
    device_a.set_receipt(
        "idem-receipt-key-55aa",
        {
            "state": "sent",
            "target": "RECEIPT_TARGET_MARKER_9c1d",
            "server_id": "SERVER_MARKER_77be",
        },
    )
    device_b.set_kv("b-key", "BETA_SECRET_MARKER_1122")
    markers.append("BETA_SECRET_MARKER_1122")
    _sync_all(device_a, device_b)
    _sync_all(device_b, device_a)

    stored = FileRelay(relay_dir).storage_bytes()
    for marker in markers:
        assert marker.encode("utf-8") not in stored
    for device_id in (device_a.device_id, device_b.device_id):
        assert device_id.encode("ascii") not in stored

    envelopes = FileRelay(relay_dir).fetch("envelopes")
    grants = FileRelay(relay_dir).fetch("grants")
    assert envelopes and grants
    expected_envelope_keys = {"schema", "vault_id", "key_epoch", "nonce", "ciphertext"}
    expected_grant_keys = {"schema", "vault_id", "recipient_tag", "sealed"}
    for record in envelopes:
        assert set(record.payload) == expected_envelope_keys
        plaintext_seen = b64d(record.payload["ciphertext"])
        for marker in markers:
            assert marker.encode("utf-8") not in plaintext_seen
        assert device_a.device_id.encode("ascii") not in plaintext_seen
        assert device_b.device_id.encode("ascii") not in plaintext_seen
    for record in grants:
        assert set(record.payload) == expected_grant_keys
        assert set(record.payload["sealed"]) == {"ephemeral_key", "nonce", "ciphertext"}
        sealed_bytes = b64d(record.payload["sealed"]["ciphertext"])
        for marker in markers:
            assert marker.encode("utf-8") not in sealed_bytes
        assert device_a.device_id.encode("ascii") not in sealed_bytes
        assert device_b.device_id.encode("ascii") not in sealed_bytes
        assert not record.payload["recipient_tag"].startswith("dev_")

    for line in stored.decode("utf-8").splitlines():
        parsed = json.loads(line)
        assert parsed["payload"]["schema"].startswith("chatvault.e2e.")

    memory_relay = MemoryRelay()
    memory_engine = _create(tmp_path, memory_relay, "m")
    memory_engine.set_kv("memory-key", "MEMORY_SECRET_MARKER_33cc")
    memory_engine.push()
    assert b"MEMORY_SECRET_MARKER_33cc" not in memory_relay.storage_bytes()


def test_device_revocation_rotates_epoch_and_blocks_revoked_writer(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B)
    identity_c = DeviceIdentity.generate()
    device_c = _enroll(
        device_a,
        tmp_path,
        relay,
        "c",
        PASS_C,
        identity=identity_c,
    )
    _sync_all(device_a, device_b, device_c)
    all_devices = {device_a.device_id, device_b.device_id, device_c.device_id}
    assert set(device_a.devices()) == all_devices
    assert set(device_b.devices()) == all_devices
    assert set(device_c.devices()) == all_devices

    tag_b = derive_grant_tag(device_a.vault_id, device_b.public_identity.encryption_key)
    tag_c = derive_grant_tag(device_a.vault_id, device_c.public_identity.encryption_key)
    tags_before = [record.payload["recipient_tag"] for record in relay.fetch("grants")]
    assert tags_before.count(tag_c) == 1
    assert tags_before.count(tag_b) == 1

    new_epoch = device_a.revoke_device(device_c.device_id)
    assert new_epoch == 1
    assert device_a.active_epoch == 1
    assert device_c.device_id in device_a.revoked_devices()
    assert device_c.device_id not in device_b.revoked_devices()
    tags_after = [record.payload["recipient_tag"] for record in relay.fetch("grants")]
    assert tags_after.count(tag_c) == 1
    assert tags_after.count(tag_b) == 2

    report_b = device_b.sync()
    assert report_b.grants_installed >= 1
    assert device_b.active_epoch == 1
    assert device_c.device_id in device_b.revoked_devices()

    device_b.set_kv("after-revoke", "epoch-one-value")
    device_b.push()
    report_c = device_c.sync()
    assert report_c.applied == 0
    assert report_c.deferred >= 1
    assert device_c.deferred_count >= 1
    assert device_c.active_epoch == 0
    assert "after-revoke" not in device_c.kv()

    device_c.set_kv("revoked-writer", "must-be-ignored")
    device_c.push()
    report_a = device_a.sync()
    assert report_a.ignored_revoked >= 1
    assert "revoked-writer" not in device_a.kv()
    assert device_a.kv()["after-revoke"] == "epoch-one-value"
    report_b2 = device_b.sync()
    assert report_b2.ignored_revoked >= 1
    assert device_b.kv() == device_a.kv()
    assert device_b.watermarks() == device_a.watermarks()
    assert device_b.receipts() == device_a.receipts()

    with pytest.raises(ValueError):
        device_a.revoke_device(device_a.device_id)
    with pytest.raises(ValueError):
        device_a.revoke_device(device_c.device_id)
    with pytest.raises(ValueError):
        device_a.revoke_device("dev_unknown")
    with pytest.raises(ValueError):
        device_a.invite_device(device_c.public_identity)

    identity_d = DeviceIdentity.generate()
    device_d = _enroll(
        device_a,
        tmp_path,
        relay,
        "d",
        PASS_D,
        identity=identity_d,
    )
    assert device_d.active_epoch == 1
    assert device_c.device_id in device_d.revoked_devices()
    assert device_d.kv() == device_a.kv()
    device_d.set_kv("post-join", "from-d")
    device_d.push()
    device_a.sync()
    device_b.sync()
    assert device_a.kv()["post-join"] == "from-d"
    assert device_b.kv()["post-join"] == "from-d"


def test_join_after_revocation_uses_latest_snapshot_and_revocation(tmp_path: Path) -> None:
    relay = MemoryRelay()
    device_a = _create(tmp_path, relay, "a")
    identity_b = DeviceIdentity.generate()
    device_b = _enroll(device_a, tmp_path, relay, "b", PASS_B, identity=identity_b)
    device_c = _enroll(device_a, tmp_path, relay, "c", PASS_C)
    _sync_all(device_a, device_b, device_c)
    device_a.revoke_device(device_c.device_id)
    device_a.set_kv("epoch-one", "yes")
    device_a.push()
    _sync_all(device_b, device_c)

    identity_d = DeviceIdentity.generate()
    device_d = _enroll(device_a, tmp_path, relay, "d", PASS_D, identity=identity_d)
    assert device_d.active_epoch == 1
    assert device_c.device_id in device_d.revoked_devices()
    assert "epoch-one" in device_d.kv()
    assert device_d.kv() == device_a.kv()
    assert set(device_d.devices()) == set(device_a.devices())
