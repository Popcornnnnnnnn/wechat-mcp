# MCP tools, resources & prompts

The FastMCP server exposes 48 tools by default (or 38 `wechat_core_*` tools under `--core-only` / `WECHAT_MCP_CORE_ONLY=1`), 8 native read-only MCP Resources (5 static resources + 3 resource templates), and 4 workflow Prompts over stdio or SSE while enforcing `privacy_scope` hide-lists and blocking unconfigured or demo-mode outbound sends.

## Sub-features

- `mcp-tool-profiles` advertises exactly `48` tools by default and exactly `38` `wechat_core_*` tools with `--core-only` (including `wechat_core_moments_cache_export` for offline Moments cache export).
- `mcp-core-reads` exercises real JSON-RPC calls to `wechat_core_health` (verifying `blocked_targets`, `blocked_targets_count`, `privacy`, and `send_policy`), `wechat_core_stats`, `wechat_core_sessions`, `wechat_core_resolve_session`, `wechat_core_messages`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_recalls`, `wechat_core_search`, and `wechat_core_search_all`.
- `mcp-resources-prompts` verifies `5` static resources (`wechat-core://health`, `wechat-core://open-loops`, `wechat-core://favorites`, `wechat-core://index/stats`, `wechat-core://events/robot_test%40chatroom`) + `3` resource templates (`wechat-core://open-loops/{days}`, `wechat-core://dossier/{contact}`, `wechat-core://favorites/search/{query}`) — 8 total — and expands `open_loops_triage`, `pre_meeting_brief`, `search_multimodal_recall`, and `group_digest`.
- `mcp-send-safety` confirms `wechat_core_send_text` returns `wechat.core.error.v1` with `error_type == "SendAdapterNotConfiguredError"` when unconfigured and `DemoModeSendDisabled` under `--demo`, while privacy-excluded media/send targets return `PrivacyPolicyExcluded`.
- `mcp-live-readonly` runs `wechat-mcp mcp --transport stdio --core-only` with `WECHAT_MCP_AUTO_SYNC=0` against the real host and reads structural health/stats only.

## How to get to it (user POV)

- Configure an MCP client (Claude Desktop, Cursor, Codex, Antigravity) to run `wechat-mcp mcp --transport stdio` (optionally with `--core-only` or `--demo`).
- Or start FastMCP SSE via `wechat-mcp serve --mode all --port 8300 --mcp-port 8301` and connect to `http://127.0.0.1:8301/sse`.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"`.
- `.venv/bin/python` has the `mcp` client SDK installed (`mcp.client.stdio`).

- **Full sandbox MCP stdio suite.** Open real `stdio_client` + `ClientSession` sessions against default (`48`), `--core-only` (`38`), and `--demo` servers (scrubbing ambient `WECHAT_MCP_CORE_ONLY`, `WECHAT_SEND_*`, and `WECHAT_EXCLUDED_*` env vars), call core read tools, read all 5 static resources and 3 resource templates (8 total, including `wechat-core://favorites/search/deploy` and `wechat-core://events/robot_test%40chatroom`), fetch all 4 prompts, and verify outbound send guards. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature mcp-tools`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/mcp-tools.json` report `"passed": true`, `"full_tool_count": 48`, `"core_only_tool_count": 38`, `"static_resource_count": 5`, `"resource_template_count": 3`, `"health_policy_fields_ok": true`, `"send_unconfigured_error_type": "SendAdapterNotConfiguredError"`, and `"demo_send_error_type": "DemoModeSendDisabled"`.
- **Read-only live host MCP probe.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` reports `checks.live_mcp.passed == true`, `core_only_tool_count == 38`, and `health_schema == "wechat.core.v1"` with `WECHAT_MCP_AUTO_SYNC=0`.

## Gotchas

- `WECHAT_MCP_AUTO_SYNC` defaults to `1` (`true`). Set `WECHAT_MCP_AUTO_SYNC=0` during read-only live audits so pre-query hooks never trigger a background `sync_core_if_stale` write against `~/.local/share/wechat-mcp/decrypted`.
- Ambient shell overrides (`WECHAT_MCP_CORE_ONLY`, `WECHAT_SEND_API`, `WECHAT_SEND_BLOCKED_TARGETS`, `WECHAT_EXCLUDED_*`) can alter tool counts, health `blocked_targets`/`privacy`/`send_policy` payloads, or `SendAdapterNotConfiguredError`; `verify_wechat_mcp.py` scrubs them automatically in sandbox runs.
- Passing both `cursor` and `offset > 0` to `wechat_core_messages`, `wechat_core_search`, or `wechat_core_search_all` returns a validation error; use one or the other.
- Legacy `wechat_messages` rejects any non-zero `since_id` with `UnsafeLegacyCursor`.
- FastMCP stdio servers must not print update banners to stdout; `wechat-mcp mcp` suppresses update checks automatically, and setting `WECHAT_MCP_NO_UPDATE_CHECK=1` keeps helper CLI invocations equally clean.
