---
name: verify-wechat-mcp
description: Live end-to-end macOS verification skill for wechat-mcp covering doctor, kqueue real-time sync, REST :8300, FastMCP stdio tools/resources/prompts, hybrid semantic search, open-loops, read-only watch triggers, and media extraction (V2 DAT image + OCR/ImageContent, SILK WAV, document text). Use when proving wechat-mcp behavior on macOS before shipping or after changes to sync, REST, MCP, search, open-loops, triggers, or media pipelines.
---

# Verify wechat-mcp (macOS)

Project-local live verification playbook and executable harness for `wechat-mcp` on macOS. It drives the real CLI, `kqueue` watcher, FastAPI REST server, and FastMCP stdio server across two isolated modes:

1. **Isolated sandbox mode (default, side-by-side safe):** Launches a disposable synthetic WeChat 4.x workspace under `/tmp/verify-wechat-mcp-run-<run-id>/` with real SQLCipher 4 encrypted DBs, V2 `.dat` image, SILK v3 voice, `.txt`/`.docx` attachments, open-loop threads, a loopback deterministic embedding server, a loopback webhook receiver, and a dedicated `wechat-mcp api` server on an ephemeral port (plus an ephemeral privacy/fail-closed `503` probe and isolated `HOME` for sandbox `doctor`). Never collides with a running host `:8300` instance or `~/.local/share/wechat-mcp/`.
2. **Read-only live host audit (`live-audit`):** Inspects the real macOS WeChat 4.x installation read-only (`doctor` including `media_decoders` flags, `daemon status`, existing `:8300` GET endpoints, MCP stdio with `WECHAT_MCP_AUTO_SYNC=0` covering `38` core tools, `open-loops`, `triggers check --dry-run`, `find --index-only --mode hybrid`) and scrubs all `wxid_*`, `@chatroom`, hex keys, Bearer tokens, and home paths from proof artifacts.

Never write real chat content, keys, Bearer tokens, or `wxid` values into repository files.

## Launch

Run the harness from the repository root. Use `.venv/bin/python` (which provides `wechat-mcp`, `mcp`, `fastapi`, `uvicorn`, `pilk`, and `pycryptodome`):

```bash
RUN_ID="v$(date +%Y%m%d-%H%M%S)"
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py launch --run-id "$RUN_ID"
```

What `launch` does from an empty directory:

1. Runs `wechat-mcp demo --dir /tmp/verify-wechat-mcp-run-$RUN_ID/sandbox --reset --json`.
2. Layers verification scaffolding (synthetic `.txt`/`.docx` attachments in `msg/file/2026-12/` + `hardlink.db`, unanswered DM question, group `@Demo User` mention with `<atuserlist>`, open & closed commitments, and genuine SQLCipher 4 encrypted source DBs in `db_storage/` with `0600` `keys.json` and `config.json`).
3. Starts three owned loopback processes on ephemeral free ports (refusing to bind any port already in use, such as the user's live `:8300`):
   - Deterministic loopback embedding HTTP server (`/api/tags`, `/api/embed`, `/v1/embeddings`).
   - Loopback trigger webhook receiver (`/trigger`).
   - Real `wechat-mcp api --host 127.0.0.1 --port <api_port> --config <sandbox>/config.json`.
4. Polls until `<sandbox>/runtime/api-token` exists, `GET /api/stats` returns HTTP `200` with `chats >= 3`, and both loopback helpers return `200`. Prints JSON with `"status": "ready"`, `run_id`, `api_url`, `evidence_dir`, and owned `pids` (never printing tokens or keys).

**Isolation rule:** Two verification runs can execute concurrently by using distinct `--run-id` values. Never bind `:8300` in sandbox mode when the host already runs `wechat-mcp api` on `:8300`; never share `WECHAT_RUNTIME_DIR` or `WECHAT_DECRYPTED_DIR` with `~/.local/share/wechat-mcp`.

## Doctor

Before driving any feature, run the read-only readiness gate against your launched instance:

```bash
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py doctor --run-id "$RUN_ID"
```

`doctor` verifies:

- `.venv/bin/wechat-mcp --version` succeeds.
- Every PID recorded in `state.json` is alive and owns its assigned TCP port (`lsof -nP -iTCP:<port> -sTCP:LISTEN -t`).
- `GET /api/stats` rejects unauthenticated requests with HTTP `401` and accepts the run's Bearer token with HTTP `200` (`chats >= 3`).
- `wechat-mcp doctor --config <sandbox>/config.json --json` passes with `3/3` SQLCipher 4 Page 1 HMAC verifications (`mismatched_dbs == []`).
- The loopback embedding server answers `GET /api/tags` with HTTP `200`.

Saves proof to `/tmp/verify-wechat-mcp-evidence/$RUN_ID/doctor-gate.json` and exits `0` only when all checks pass.

## Drive

Consult [`features/README.md`](./features/README.md) first, then drive a single mapped feature or the full suite:

```bash
# Drive one mapped feature
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature rest-api

# Drive all 8 mapped features end to end
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature all
```

Supported `--feature` targets: `doctor`, `realtime-sync`, `rest-api`, `mcp-tools`, `hybrid-search`, `open-loops`, `triggers`, `media-extraction`, `all`.

For read-only verification against the real macOS host environment (real WeChat 4.x container, real `keys.json` Page 1 HMACs, real `daemon status`, live `:8300` GET endpoints if listening, real MCP stdio with `WECHAT_MCP_AUTO_SYNC=0`):

```bash
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$(date +%Y%m%d-%H%M%S)"
```

`live-audit` never calls `POST /api/sync`, never installs/uninstalls `LaunchAgents`, never invokes outbound send tools, and never writes into `~/.config/wechat-mcp` or `~/.local/share/wechat-mcp`.

## Evidence

All proof artifacts live outside the scratch run directory at:

```text
/tmp/verify-wechat-mcp-evidence/<run-id>/
├── doctor-gate.json
├── doctor.json
├── realtime-sync.json
├── rest-api.json
├── mcp-tools.json
├── hybrid-search.json
├── open-loops.json
├── triggers.json
├── media-extraction.json
├── summary.json
└── live-audit.json        # written by live-audit
```

Proof standards enforced by this skill:

- **Real user paths only:** Drive `wechat-mcp` CLI subcommands, Bearer-authenticated HTTP endpoints (including canonical `privacy_scope` hide-lists and fail-closed HTTP `503`), and `mcp.client.stdio` JSON-RPC sessions against the real `wechat-mcp mcp --transport stdio` subprocess (`48`/`38` tools, `5` static resources + `3` resource templates, `4` prompts). Never call internal Python setters to fabricate state.
- **Action + second-view state:** Mutations such as `realtime-sync` and `triggers` append real encrypted SQLCipher 4 rows to `db_storage/message/message_0.db`, wait for `kqueue` `"incremental:"` decryption, and confirm visibility via a second user-facing view (`wechat-mcp find`, `GET /api/chats/.../messages`, `0600` `O_APPEND` archive JSONL, `0600` `.trigger-state.json.lock`, webhook capture).
- **Verify dry-run skips directly:** `triggers check --dry-run` asserts that neither `--state-file` nor its `.lock` sidecar exists afterward and the loopback webhook log line count did not increase.
- **Zero real secrets/PII in repo or evidence:** Never copy `/tmp/verify-wechat-mcp-evidence/` into the repo. `live-audit` records structural counts, HTTP status codes, and scrubbed summaries only (`wxid_<REDACTED>`, `<REDACTED_GROUP>`, `<HEX_REDACTED>`).

## Cleanup

Always tear down after every run (including failed runs):

```bash
.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py cleanup --run-id "$RUN_ID"
```

Cleanup rules:

- Terminates **only** the PIDs recorded in `/tmp/verify-wechat-mcp-run-$RUN_ID/state.json`, after verifying each PID's command line still matches `wechat-mcp` or `verify_wechat_mcp.py`. Never runs `pkill wechat-mcp` or touches a user's `:8300` server.
- Deletes `/tmp/verify-wechat-mcp-run-$RUN_ID/` completely (including verification scaffolding, synthetic `keys.json`, and `api-token`).
- Preserves `/tmp/verify-wechat-mcp-evidence/$RUN_ID/` intact and prints `"evidence_dir_preserved": true`. Safe to run multiple times (idempotent).

## Helpers

The skill ships one executable helper:

- [`.agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py`](./scripts/verify_wechat_mcp.py)

Subcommands:

| Subcommand | Invocation | Purpose |
| --- | --- | --- |
| `launch` | `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py launch --run-id "$RUN_ID"` | Seed disposable sandbox + start isolated REST, mock embed, and mock webhook servers |
| `doctor` | `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py doctor --run-id "$RUN_ID"` | Read-only health, port-ownership, auth, and SQLCipher HMAC gate |
| `drive` | `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature <name\|all>` | Execute mapped user-facing verification flows and persist evidence JSON |
| `live-audit` | `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "$LIVE_ID" [--api-port 8300]` | Strictly read-only, scrubbed verification against the real macOS host |
| `cleanup` | `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py cleanup --run-id "$RUN_ID"` | Stop only owned PIDs and remove run scratch dir while preserving evidence |
