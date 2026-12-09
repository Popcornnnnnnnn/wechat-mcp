# Read-only watch triggers

Watch triggers evaluate config-driven rules (`keywords`, `regex`, `senders`, `sessions`, `mentions_me`) during `sync --watch --triggers` or one-shot `triggers check`, dispatching strictly read-only actions (`log`, `archive_file`, `notify`, or loopback-only `webhook`) with cold-start safety and cooldown/dedupe guards.

## Sub-features

- `triggers-dry-run` evaluates matching messages via `triggers check --dry-run --backfill-seconds 7200` and leaves `--state-file` uncreated and webhooks uncalled.
- `triggers-ssrf-guard` rejects any `webhook_url` pointing outside loopback (`127.0.0.1`, `localhost`, `[::1]`).
- `triggers-live-watch` cold-start seeds `trigger-state.json` without firing alert storms, then fires `archive_file` (`0600` JSONL) and loopback `webhook` when a newly encrypted matching message arrives through `kqueue` `sync --watch --triggers`.
- `triggers-dedupe` suppresses duplicate firing (`fired == 0`) when re-evaluated against the persisted `trigger-state.json`.

## How to get to it (user POV)

- Preview rules without side effects: `wechat-mcp triggers check --rules <rules.json> --dry-run --backfill-seconds 3600 --json`.
- Run continuous read-only triggers alongside incremental sync: `wechat-mcp sync --watch --core-only --triggers --triggers-file <rules.json>`.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"` (starts the loopback webhook capture server).
- `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` returns exit code `0`.

- **Dry-run, SSRF guard, live kqueue dispatch, and dedupe proof.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature triggers`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/triggers.json` report `"passed": true`, `dry_run.side_effects_clean == true`, `ssrf_rejected == true`, `live_watch.cold_start_clean == true`, `live_watch.archive_fired == true`, `live_watch.archive_mode == "0o600"`, `live_watch.webhook_fired == true`, and `live_watch.dedupe_refire_count == 0`.
- **Read-only live host dry-run.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` confirms `checks.live_triggers_dry_run.passed == true` and `state_file_untouched == true`.

## Gotchas

- On cold start with `--backfill-seconds 0` (the default), `WatchTriggerEngine` intentionally seeds high-water cursors and returns `seeded: true, matched: 0, fired: 0` to prevent alert storms over historical messages. Pass `--backfill-seconds <N>` when previewing recent history with `--dry-run`.
- Never test `action: "notify"` in unattended automated runs if you want to avoid macOS Notification Center popups; `verify_wechat_mcp.py` proves `archive_file` + loopback `webhook` + `log` deterministically without GUI popups.
- `archive_path` and `state_path` reject symlinks and `..` path traversal segments (`_reject_path_symlinks`).
- Trigger rules can never send WeChat messages; valid actions are strictly `("notify", "webhook", "archive_file", "log")`.
