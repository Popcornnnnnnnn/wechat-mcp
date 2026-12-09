# wechat-mcp verification map

This directory is the maintained source for verifying the user-facing macOS behavior of `wechat-mcp`. Read this index before driving the app, then open the matching feature file as the recipe.

## Baseline preconditions

- Run on macOS from the repository root with `.venv/bin/python` and `.venv/bin/wechat-mcp` installed.
- Launch an isolated verification stack with `verify_wechat_mcp.py launch --run-id "$RUN_ID"` using ephemeral loopback ports so concurrent runs and any live host `:8300` server stay isolated.
- Run `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` and require exit code `0` (`ok: true`, `3/3` SQLCipher Page 1 HMACs verified, Bearer auth returning `401`/`200`).
- Never drive a host instance with mutating commands (`POST /api/sync`, `daemon install`, `send`, `sync --watch` writing to `~/.local/share/wechat-mcp`). Use `live-audit` for strictly read-only host checks.

## Driving conventions

- Start every sandbox feature recipe from the launched baseline state unless its preconditions note a prerequisite feature (for example, `hybrid-search` runs `wechat-mcp index` before querying).
- Treat every command and flag as literal. Keep `--config`, `--run-id`, and `--json` flags intact.
- Drive sandbox features through `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature <name>` or the exact underlying `wechat-mcp` CLI / `curl` / MCP stdio commands shown in each feature file.
- Always run `verify_wechat_mcp.py cleanup --run-id "$RUN_ID"` after a run (even after failures). Cleanup removes `/tmp/verify-wechat-mcp-run-$RUN_ID` and preserves `/tmp/verify-wechat-mcp-evidence/$RUN_ID`.

## Proof and skip reporting

- Capture both the user action and the resulting observable state (exit code, HTTP status, JSON fields, file permissions `0600`, or magic bytes).
- Mutation proofs (`realtime-sync`, `triggers`) verify the outcome through a second user-facing view (CLI `find`, REST `GET`, archive file, or webhook capture).
- Dry-run proofs (`triggers check --dry-run`) explicitly observe the filesystem and webhook receiver to confirm no side effects occurred.
- Save proof artifacts under `/tmp/verify-wechat-mcp-evidence/<run-id>/`. Never write real chat bodies, `wxid_*`, Bearer tokens, or hex keys into repository files.
- Report any unmet precondition (for example, host `:8300` stopped or Whisper STT unconfigured) explicitly rather than weakening assertions or claiming coverage via another path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify_wechat_mcp.py` starts with `Preconditions:` and pairs each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

## Features

- [Doctor diagnostics](./doctor.md) covers `wechat-mcp doctor --json` and `--strict`, macOS permissions, SQLCipher 4 Page 1 HMAC validation, and media decoder readiness.
- [Real-time sync](./realtime-sync.md) covers `sync --watch` `kqueue` incremental decryption, `--status-file` updates, REST `/api/sync`, and read-only `daemon` inspection.
- [REST API (:8300)](./rest-api.md) covers Bearer auth (`401`/`200`), all 14 read endpoints + `POST /api/sync`, `/api/open-loops`, `/api/unread`, `/api/recalls`, `/api/index/search`, validation (`422`), and `privacy_scope` exclusion + fail-closed `503`.
- [MCP tools, resources & prompts](./mcp-tools.md) covers FastMCP stdio tool counts (`48` default vs `38` `--core-only`), core read tools + `wechat_core_health` privacy/send policy fields, `8` native resources (`5` static + `3` templates) and `4` prompts, and outbound safety blocks.
- [Hybrid semantic search](./hybrid-search.md) covers `index --chats --files --embed` (with idempotent `--chats` cursors), `find --mode lexical|hybrid|semantic`, REST hybrid search, MCP `wechat_core_search_all(semantic=True)`, and offline fallback.
- [Open loops](./open-loops.md) covers unanswered DM questions, unaddressed group `@mentions`, `my_commitment` / `their_commitment` vs closed commitments, and `--no-groups` across CLI, REST, MCP resource, and MCP prompt.
- [Read-only watch triggers](./triggers.md) covers `triggers check --dry-run` (zero state/lock side effects), non-loopback SSRF rejection, live `sync --watch --triggers` `O_APPEND` `archive_file` + `0600` `.trigger-state.json.lock` + loopback `webhook`, and dedupe/cooldown.
- [Media extraction](./media-extraction.md) covers V2 `.dat` image decode + Apple Vision OCR + native MCP `ImageContent`, SILK v3 16 kHz RIFF/WAVE WAV derivation, and `.txt`/`.docx` `extract_text=True` export.
