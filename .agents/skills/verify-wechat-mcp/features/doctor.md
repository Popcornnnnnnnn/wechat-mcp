# Doctor diagnostics

Doctor gives the user a single read-only command to verify macOS WeChat permissions, SQLCipher 4 Page 1 HMAC key health, decrypted snapshots, media decoders, and outbound guardrails without mutating any state.

## Sub-features

- `doctor-json` outputs a `wechat.core.doctor.v1` JSON report whose `checks[]` array is keyed by `"id"` across all diagnostic checks, including `external_byok_sources` and `keys_file.details.passphrase_saved`.
- `doctor-strict` returns exit code `0` when `overall` is `ok` or `warn`, and exits `1` only when `overall == "fail"`.
- `doctor-hmac` verifies Page 1 HMACs across encrypted `db_storage` shards against `0600` `keys.json` without writing DB files, reporting `keys_file.details.passphrase_saved` and `keys_file.details.image_key_source`.
- `doctor-decoders` reports macOS `pilk`, `libopus`, Apple Vision OCR, and optional Whisper STT readiness.
- `doctor-live-host` audits the real macOS WeChat 4.x container, Full Disk Access, SIP/LLDB, and live `keys.json` read-only.

## How to get to it (user POV)

- Run `wechat-mcp doctor --json` in a terminal for machine-readable diagnostics.
- Run `wechat-mcp doctor --strict` in scripts or CI gates.
- Run `wechat-mcp doctor --config <path> --json` to target an isolated sandbox or custom profile.
- Read the MCP resource `wechat-core://health` or invoke `wechat_core_health` for runtime health inside an MCP client.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"`.
- `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` returns exit code `0`.

- **Sandbox doctor run.** Execute the full sandbox diagnostic verification with `HOME` isolated to `/tmp/verify-wechat-mcp-run-$RUN_ID/home` so host BYOK files and user skills never leak into sandbox results. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature doctor`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/doctor.json` report `"passed": true`, `"strict_exit": 0`, `"external_byok_sources": {"present": true, ...}`, `"keys_hmac": {"checked": 3, "verified": 3, "mismatched": [], "passphrase_saved": false, "image_key_source": "derivable_offline"}`, and `"media_decoders": {"pilk": true, "libopus": true, "ocr_backend": "apple_vision"}`.
- **Direct CLI check (sandbox).** Inspect the raw CLI JSON schema directly. Run `WECHAT_MCP_NO_UPDATE_CHECK=1 .venv/bin/wechat-mcp doctor --config "/tmp/verify-wechat-mcp-run-$RUN_ID/sandbox/config.json" --json`. Exit code `0` and stdout JSON contain `"schema": "wechat.core.doctor.v1"` plus `checks[]` entries keyed by `"id"` (including `"keys_file"` with `details.permissions_ok == true`, `details.passphrase_saved == false`, and `details.image_key_source`, `"external_byok_sources"`, and `"media_decoders"` with `details.ocr_backend == "apple_vision"`).
- **Read-only live host check.** Audit the real macOS WeChat environment without writing repo or user files. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` records `checks.doctor.passed == true`, real WeChat 4.x version, `fda_readable == true`, and `keys_mismatched_count == 0` with all sensitive tokens scrubbed.

## Gotchas

- `wechat-mcp doctor --strict` exits `0` on `"warn"` and exits `1` only on `"fail"`. Check `overall` and `counts` explicitly when warnings matter.
- Interactive CLI runs check GitHub Releases at most once per 24 hours unless `WECHAT_MCP_NO_UPDATE_CHECK=1` is set. Always export `WECHAT_MCP_NO_UPDATE_CHECK=1` in verification runs.
- Sandbox doctor invocations isolate `HOME` to `<run_dir>/home` (`0700`) so `_check_external_key_sources(home)` and `_check_agent_skill(home)` stay deterministic regardless of files in the host user's home directory.
- On stock SIP-enabled Macs, `sip_and_lldb` reports `info` rather than `ok`; normal reading, syncing, and V2 image key derivation still succeed.
- Never paste raw `keys.json` paths containing a real `wxid` or key hex strings into repository files or issue comments.
