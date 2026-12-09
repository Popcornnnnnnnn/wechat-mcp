# MCP tools, resources & prompts

The FastMCP server exposes 48 tools by default (or 38 `wechat_core_*` tools under `--core-only` / `WECHAT_MCP_CORE_ONLY=1`), native read-only MCP Resources, and workflow Prompts over stdio or SSE while blocking unconfigured or demo-mode outbound sends.

## Sub-features

- `mcp-tool-profiles` advertises exactly `48` tools by default and exactly `38` `wechat_core_*` tools with `--core-only`.
- `mcp-core-reads` exercises real JSON-RPC calls to `wechat_core_health`, `wechat_core_stats`, `wechat_core_sessions`, `wechat_core_resolve_session`, `wechat_core_messages`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_recalls`, `wechat_core_search`, and `wechat_core_search_all`.
- `mcp-resources-prompts` reads `wechat-core://health`, `wechat-core://open-loops`, `wechat-core://open-loops/7`, `wechat-core://favorites`, `wechat-core://dossier/Alice`, and `wechat-core://index/stats`, and expands `open_loops_triage`, `pre_meeting_brief`, `search_multimodal_recall`, and `group_digest`.
- `mcp-send-safety` confirms `wechat_core_send_text` returns a `wechat.core.error.v1` error when unconfigured and `DemoModeSendDisabled` under `--demo`.
- `mcp-live-readonly` runs `wechat-mcp mcp --transport stdio --core-only` with `WECHAT_MCP_AUTO_SYNC=0` against the real host and reads structural health/stats only.

## How to get to it (user POV)

- Configure an MCP client (Claude Desktop, Cursor, Codex, Antigravity) to run `wechat-mcp mcp --transport stdio` (optionally with `--core-only` or `--demo`).
- Or start FastMCP SSE via `wechat-mcp serve --mode all --port 8300 --mcp-port 8301` and connect to `http://127.0.0.1:8301/sse`.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"`.
- `.venv/bin/python` has the `mcp` client SDK installed (`mcp.client.stdio`).

- **Full sandbox MCP stdio suite.** Open real `stdio_client` + `ClientSession` sessions against default (`48`), `--core-only` (`38`), and `--demo` servers, call core read tools, read all 6 resources, fetch all 4 prompts, and verify outbound send guards. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature mcp-tools`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/mcp-tools.json` report `"passed": true`, `"full_tool_count": 48`, `"core_only_tool_count": 38`, and `"demo_send_error_type": "DemoModeSendDisabled"`.
- **Read-only live host MCP probe.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` reports `checks.live_mcp.passed == true`, `core_only_tool_count == 38`, and `health_schema == "wechat.core.v1"` with `WECHAT_MCP_AUTO_SYNC=0`.

## Gotchas

- `WECHAT_MCP_AUTO_SYNC` defaults to `1` (`true`). Set `WECHAT_MCP_AUTO_SYNC=0` during read-only live audits so pre-query hooks never trigger a background `sync_core_if_stale` write against `~/.local/share/wechat-mcp/decrypted`.
- Passing both `cursor` and `offset > 0` to `wechat_core_messages`, `wechat_core_search`, or `wechat_core_search_all` returns a validation error; use one or the other.
- Legacy `wechat_messages` rejects any non-zero `since_id` with `UnsafeLegacyCursor`.
- FastMCP stdio servers must not print update banners to stdout; `wechat-mcp mcp` suppresses update checks automatically, and setting `WECHAT_MCP_NO_UPDATE_CHECK=1` keeps helper CLI invocations equally clean.
