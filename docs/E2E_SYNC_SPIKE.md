# Issue #64 E2E encrypted multi-device sync spike

Status: design spike and minimal runnable vertical slice. Local branch only; no network, cloud, iOS, VPS, UI or production audit. Implementation commit: `83e561b` (this document is committed separately).

## Vertical slice

The new module is [sync_e2e](../src/chatvault_mcp/sync_e2e/__init__.py):

- [crypto.py](../src/chatvault_mcp/sync_e2e/crypto.py) — key hierarchy, device identity, AEAD, sealed grants, keystore.
- [model.py](../src/chatvault_mcp/sync_e2e/model.py) — envelope and changeset validation, grant signing/sealing, merge constants.
- [engine.py](../src/chatvault_mcp/sync_e2e/engine.py) — local-first state, outbox, incremental pull, quarantine, enrollment and revocation.
- [relay.py](../src/chatvault_mcp/sync_e2e/relay.py) — opaque relay protocol with in-memory and durable JSONL implementations.
- [test_e2e_sync.py](../tests/test_e2e_sync.py) — synthetic two/three-device scenarios.

It uses dependencies already in `pyproject.toml`: `cryptography` for AES-256-GCM, Ed25519, X25519, PBKDF2-HMAC-SHA256 and HKDF-SHA256. No real chat, keys or network endpoints are involved.

## Key and data model

```text
passphrase --PBKDF2-HMAC-SHA256(600k)--> KEK --AES-GCM--> master key
recovery key = printable encoding of the master key
master key --AES-GCM--> local device secret bundle
  Ed25519 signing key, X25519 encryption key, per-epoch random content keys

changeset --Ed25519 signature + JSON--> AES-256-GCM(epoch content key) --> relay envelope
epoch content key --X25519 ECDH + HKDF + AES-GCM--> per-device grant
```

A changeset carries `schema/v`, opaque `vault_id`, `changeset_id`, `device_id`, per-device `counter`, Lamport `lamport`, `created_at`, an operation list, and a device signature. Each operation has an `op_id` and one of four domains: `watermark`, `kv`, `receipt`, or `control`.

The relay envelope exposes only `schema`, opaque `vault_id`, `key_epoch`, nonce and ciphertext. Grants expose `schema`, `vault_id`, an opaque keyed `recipient_tag`, and a sealed box. The payload—including device IDs, clock, keys, changes and receipt fields—is inside the ciphertext.

## Merge and reliability rules

- **Watermarks:** grow-only maximum. Values are non-negative integers or lexicographic integer lists, so a stale device cannot regress a watermark.
- **Small key/value state:** last-writer-wins by `(lamport, device_id, op_id)`.
- **Receipts:** a deterministic state rank first (`sent` > `rejected` > `failed` > `unknown` > `submitted` > `sending` > `awaiting_approval` > `pending` > `unwired` > `staged`), then LWW. This prevents a concurrent `staged` write from overwriting `sent`.
- **Control:** device additions are a union; revocation is permanent (revoke wins over add); active epoch is the maximum. Only authorized, non-revoked authors pass signature checks.
- **Messages:** every changeset is signed and encrypted; applying is idempotent through changeset and operation IDs. Duplicates, reversed order and replayed envelopes converge. Unknown epoch keys defer an envelope for retry; malformed, tampered, wrong-vault, unknown-device or bad-signature entries are quarantined (or raise in strict mode) without mutating state.
- **Persistence:** state, cursors, seen IDs and the encrypted outbox are atomically written under owner-only files. Restart preserves offline changes and triggers push retry; retrying after an ambiguous append can duplicate an envelope, which peers deduplicate by changeset ID.

## Zero knowledge, enrollment and revocation

Tests assert that stored relay bytes—and decoded ciphertexts—contain none of the synthetic session, KV, receipt or draft markers and no device IDs. Grants are routed by a Blake2s tag rather than a clear recipient ID. Metadata still leaks vault identity (opaque random), epoch number, record counts, ciphertext sizes and timing.

Enrollment: an existing device adds the joiner's public identity, publishes a signed grant sealed to the joiner's X25519 key (current and historical epoch keys plus a device/revoked snapshot), and returns an out-of-band join ticket containing the vault ID and inviter identity. The joiner verifies the grant signature, creates its keystore from a passphrase, and replays the relay log. A tampered ciphertext, wrong inviter or wrong joiner is rejected in tests.

Revocation: the owner device revokes a target, generates a fresh random epoch key (not derivable from the master key), seals it only to surviving devices, and publishes a signed control changeset under the new epoch. Survivors install the grant and switch epochs; the revoked device cannot decrypt the new epoch. Its old-epoch writes are ignored after the revocation control is observed. Tests cover the flow and joining a new device afterwards.

The clear limit is that revocation cannot erase data already synced or old epoch keys cached by the revoked device. A malicious relay can drop, delay or truncate records, withhold grants or serve stale logs; clients currently have no anti-rollback checkpoint. The join ticket carries no one-time secret or SAS, local state is plaintext 0600, nonces are random 96-bit per message, and there is no formal audit, log compaction, or snapshot. This is a prototype, not production cryptography.

## Gap to the #64 vision

The spike models synthetic watermarks, receipts and KV state only. It is not wired to the real SQLite watermarks, recall archive, search index, staged outbound ledger, media blobs or transaction boundaries. There is no snapshot/log compaction (new devices replay history and receive historical epoch keys), no network transport, no Keychain integration, no mobile or remote MCP access, no CLI/MCP surface and no pairing UX. Receipt priority is a placeholder for the existing ledger state machine.

## Decisions needed

1. **Relay topology:** iCloud Drive file (simple, Apple-centric), S3-compatible bucket (cross-platform and headless, operator credentials), self-hosted Tailscale/VPS dumb blob service (full control), or a hybrid. Decide whether the relay is strictly dumb or may index authenticated metadata.
2. **Mobile protocol:** native Swift/CryptoKit implementation of the same envelope spec, or remote MCP access via a Tailscale/VPS endpoint that keeps keys off the phone. Decide background cadence, offline duration, and per-account vault scope.
3. **Key custody and revocation authority:** passphrase plus recovery kit versus Keychain/device-bound keys; whether any authorized device can revoke or only an owner device; what recovery means on a lost device.
4. **History and retention:** how much history a new device gets by replay versus a sealed snapshot; log retention, compaction and garbage collection; receipt transition rules and watermark granularity.

## Next steps

Wire one real producer/consumer (for example staged outbound receipts and synced watermarks) into the existing SQLite transactions; add snapshot/compaction and join without historical epoch keys; define a network-agnostic opaque blob transport and choose a relay from the decisions above; add one-time pairing secrets and SAS, signed device roster/revocation chain, and relay checkpoints; then Keychain-backed keys, local state encryption, fuzzing and an independent security review.

## Verification

- `tests/test_e2e_sync.py`: 11 synthetic tests (incremental convergence, concurrent merges, three-device out-of-order/duplicates, corrupted ciphertext, wrong keys/passphrases, tampered grants, forged signatures, restart/outbox, relay opacity, revocation and post-revocation join).
- `tests/test_sanitization.py` passes; `ruff check src tests` passes; full `pytest -q -n auto` passes with no regressions.
- Local commits: `83e561b` (module + tests), followed by this spike document. Nothing pushed; no PR opened.
