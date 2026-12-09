# Open loops

Open loops scans recent authorized chats to surface unanswered DM questions, unaddressed group `@mentions`, and open commitments while filtering out commitments followed by closure cues across CLI, REST, MCP Resources, and MCP Prompts.

## Sub-features

- `open-loops-cli` outputs `wechat.core.open-loops.v1` JSON via `wechat-mcp open-loops --json` containing `unanswered_question`, `group_mention`, and `my_commitment` items while excluding closed commitments.
- `open-loops-rest` returns identical summary counts via `GET /api/open-loops?days=14&limit=30` with `PrivacyPolicy` applied.
- `open-loops-mcp-resource` serves Markdown digests from `wechat-core://open-loops` and `wechat-core://open-loops/{days}`.
- `open-loops-mcp-prompt` expands `open_loops_triage(days=14)` with an explicit no-auto-send instruction.

## How to get to it (user POV)

- Run `wechat-mcp open-loops --days 14 [--json] [--session <name>] [--no-groups]` in a terminal.
- Call `GET /api/open-loops?days=14&limit=20` with a Bearer token on `:8300`.
- Read MCP resource `wechat-core://open-loops` or `wechat-core://open-loops/7`.
- Invoke MCP prompt `open_loops_triage(days=14)` in an MCP client.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"` (seeds an unanswered DM question from `wxid_bob`, a group `<atuserlist>` + `@Demo User` mention in `demo_team@chatroom`, an open self commitment, and a closed commitment with `已发`).
- `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` returns exit code `0`.

- **Cross-surface open-loops verification.** Exercise CLI, REST, MCP resources (`14d` and `7d`), and MCP prompt `open_loops_triage`, confirming closed commitments are filtered out. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature open-loops`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/open-loops.json` report `"passed": true`, `kinds_found` containing `["group_mention", "my_commitment", "unanswered_question"]`, `"closed_commitment_filtered": true`, `"rest_matches_cli": true`, and `"mcp_prompt_has_no_autosend_guard": true`.
- **Read-only live host check.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` records `checks.live_open_loops.passed == true` with aggregate counts only (zero message text or contact names).

## Gotchas

- WeChat 4.x account directories often append a `_4hex` suffix to `wxid` (for example `wxid_test_self_de30`). `OpenLoopsTracker` normalizes both the suffixed and base `wxid`, so pass the real account `wxid` via config rather than leaving `wxid` empty if testing `@mention` matching.
- `demo.py` alone does not seed an unanswered DM question or group `@mention`; `verify_wechat_mcp.py launch` adds those synthetic messages to the disposable sandbox so every loop category is exercised.
- If a contact's message is followed later by any message from the owner (`self_wxid`), older DM questions in that thread are treated as answered and excluded by design.
