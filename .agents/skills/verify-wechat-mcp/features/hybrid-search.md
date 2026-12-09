# Hybrid semantic search

Hybrid search combines SQLite FTS5 trigram lexical matching with pure-offline loopback float32 embeddings (Ollama or OpenAI-compatible local server) using Reciprocal Rank Fusion (RRF), and falls back cleanly to lexical search when no embedding endpoint is reachable.

## Sub-features

- `hybrid-index-build` builds FTS5 (`--favorites`, chunked cursor-tracked `--chats`), document text (`--files`), and loopback float32 vector embeddings (`--embed`) via `wechat-mcp index`, and confirms a second `--chats` run is idempotent (`indexed == 0` new rows).
- `hybrid-cli-modes` exercises `wechat-mcp find` across `--mode lexical`, `--semantic` (`hybrid`), and `--mode semantic`, verifying cross-lingual semantic recall (`报销预算` matching English `reimbursement / travel budget` documents) and `rrf_score`.
- `hybrid-rest-mcp` verifies Bearer-authenticated `GET /api/index/search` (`q`, `mode`, `kind`, `session`, `limit`, `offset`) with `privacy_scope` filtering and MCP `wechat_core_search_all(include_index=True, semantic=True)`.
- `hybrid-offline-fallback` confirms `--semantic` degrades cleanly to lexical results with a non-empty CLI `index_fallback_reason` (REST reports `fallback_reason`) when the loopback embedding port is unreachable.

## How to get to it (user POV)

- Run `wechat-mcp index --favorites --chats --files --embed --embed-url http://127.0.0.1:11434 --embed-model nomic-embed-text` to build the local index and vectors.
- Run `wechat-mcp find "<query>" --semantic` (or `--mode lexical|hybrid|semantic`) in a terminal.
- Call `GET /api/index/search?q=<query>&mode=hybrid[&kind=...&session=...&limit=20&offset=0]` with a Bearer token on the REST API (`:8300`).
- Call `wechat_core_search_all(query="<query>", include_index=True, semantic=True)` from an MCP client.

## Driving it with verify_wechat_mcp.py

Preconditions:

- Isolated stack is launched via `verify_wechat_mcp.py launch --run-id "$RUN_ID"` (starts the deterministic loopback embedding server and seeds `.txt` + `.docx` attachments).
- `verify_wechat_mcp.py doctor --run-id "$RUN_ID"` returns exit code `0`.

- **End-to-end indexing, idempotent chat cursors, RRF fusion, REST/MCP parity, and fallback.** Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py drive --run-id "$RUN_ID" --feature hybrid-search`. Exit code `0` and `/tmp/verify-wechat-mcp-evidence/$RUN_ID/hybrid-search.json` report `"passed": true`, `chats_indexed.indexed > 0`, `chats_idempotent_second_run.indexed == 0`, `files_indexed.indexed >= 2`, `embeddings.embedded >= 2`, `cli_hybrid_has_rrf == true`, `cli_semantic_hits >= 1`, `rest_hybrid.mode == "hybrid"`, `mcp_semantic_index_hits >= 1`, and `cli_fallback_hits >= 1` (with non-empty `cli_fallback_reason` from CLI `index_fallback_reason`) when pointed at a closed loopback port.
- **Read-only live host check.** Probe hybrid fallback cleanly on the real host without mutating any index. Run `.venv/bin/python .agents/skills/verify-wechat-mcp/scripts/verify_wechat_mcp.py live-audit --run-id "live-$RUN_ID"`. `/tmp/verify-wechat-mcp-evidence/live-$RUN_ID/live-audit.json` records `checks.live_hybrid_find.passed == true` (mapping CLI `index_fallback_reason` to `fallback_reason` when local Ollama/embeddings are not running).

## Gotchas

- `LocalEmbeddingClient` rejects any non-loopback `embed_url` (only `127.0.0.1`, `localhost`, `[::1]`) and disables HTTP redirects to prevent SSRF.
- Fallback field names differ by surface: `wechat-mcp find --json` emits `index_fallback_reason`, whereas `GET /api/index/search` emits `fallback_reason`.
- `GET /api/index/search` requires Bearer auth and enforces `privacy_scope` hide-lists across `session`, `kind`, and post-filtered pagination (`has_more`).
- In `wechat-mcp index`, `--favorites` defaults to enabled (`--no-favorites` disables it), while `--chats`, `--images`, `--voice`, `--files`, and `--embed` are opt-in flags; `--chats` indexes incrementally in chunks using per-table cursors so re-runs report `indexed == 0` when no new messages arrived.
- When running `wechat-mcp -c <config.json> index --files` (or `--images`), pass the global `-c <config.json>` flag without `--db-dir`; passing `--db-dir <decrypted_dir>` overrides `cfg.wechat_base_dir` to its parent directory and causes file attachments under `msg/file/` to be reported as `skipped_unavailable`.
- `multimodal-index.sqlite` lives inside `decrypted_dir`. If the real host has not run `wechat-mcp index` yet (`doctor` shows `multimodal_index: info`), `live-audit` verifies graceful empty/fallback behavior rather than creating an index in `~/.local/share/wechat-mcp/decrypted`.
- Semantic/hybrid scoring only matches entries that already have embeddings stored for the active `embed_model`; re-run `index --embed` after switching models.
