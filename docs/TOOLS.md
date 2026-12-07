# FastMCP & REST API Reference

Full catalog of the 48 FastMCP tools, resource push protocol, and HTTP REST endpoints exposed by `wechat-mcp`.

## Core FastMCP Tools (38 Tools)

All tool outputs conform to `wechat.core.v1` envelopes (or redacted `wechat.core.error.v1` error envelopes).

| Tool Name | Parameters | Description | Output Schema |
|---|---|---|---|
| `wechat_core_health` | None | Reports live DB availability, active capabilities, send adapter scope, and outbound queue counts. | `wechat.core.v1` health dictionary |
| `wechat_core_sessions` | `limit: int = 100`, `offset: int = 0`, `refresh: bool = False`, `query: str = ""`, `is_group: bool?`, `unread_only: bool = False`, `since: int?` | Lists conversation sessions with optional text/group/unread/recency filters, message counts, and freshness. | `sessions: list[dict]`, `total`, `has_more` |
| `wechat_core_stats` | `refresh: bool = False` | Counts total chats, messages, contacts, shard count, and time bounds. | `chats`, `messages`, `contacts`, `shard_count` |
| `wechat_core_sync_history` | None | Refreshes snapshot reader without advancing event cursors. | `status: "synced"`, `refresh_performed: True` |
| `wechat_core_contacts` | `query: str = ""`, `limit: int = 50`, `refresh: bool = False`, `offset: int = 0` | Searches local contact directory by nickname, remark, or alias. | `contacts: list[dict]`, `total`, `has_more` |
| `wechat_core_group_members` | `group: str` (req), `limit: int = 100`, `offset: int = 0`, `refresh: bool = False` | Reads stored group member rows from `contact.db` (`chat_room` + `chatroom_member`). | `group`, `owner`, `members: list[dict]`, `total`, `unresolved_count` |
| `wechat_core_resolve_session` | `query: str` (req), `limit: int = 10`, `refresh: bool = False` | Resolves a fuzzy name, remark, alias, or wxid into ranked session candidates with ambiguity detection (enforces `PrivacyPolicy`). | `found`, `ambiguous`, `session`, `display_name`, `candidates: list[dict]` |
| `wechat_core_messages` | `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 50`, `cursor: str?`, `refresh: bool = False`, `offset: int = 0`, `order: str = "asc"`, `latest: bool = False`, `compact: bool = False`, `sender: str?`, `max_chars: int?` | Retrieves paged conversation messages (supports `latest=True`, `compact=True` XML summaries, sender filter, time bounds, and `max_chars` budget; enforces `PrivacyPolicy`). | `messages: list[dict]`, `count`, `has_more`, `next_cursor` |
| `wechat_core_context` | `session: str` (req), `server_id: int?`, `around_time: int?`, `before: int = 10`, `after: int = 10`, `compact: bool = True`, `refresh: bool = False` | Fetches chronological messages immediately before and after a `server_id` or timestamp anchor (enforces `PrivacyPolicy`). | `found`, `messages: list[dict]`, `count`, `anchor_index`, `before_count`, `after_count` |
| `wechat_core_unread` | `limit: int = 20`, `preview_messages: int = 3`, `compact: bool = True`, `include_groups: bool = True`, `refresh: bool = False` | Summarizes unread sessions with optional compact previews of the latest messages in one call (enforces `PrivacyPolicy`). | `unread_sessions: list[dict]`, `total_unread_sessions`, `total_unread_messages`, `has_more` |
| `wechat_core_dossier` | `contact: str` (req), `days: int = 90`, `max_messages: int = 100`, `format: str = "markdown"`, `refresh: bool = False` | Compiles an offline pre-meeting contact dossier across DMs, shared groups, Moments, recalls, and Favorites (enforces `PrivacyPolicy`). | `found`, `contact`, `format`, `markdown` or structured dossier dict |
| `wechat_core_favorites` | `query: str?`, `fav_type: str?`, `tag: str?`, `limit: int = 20`, `offset: int = 0`, `refresh: bool = False` | Lists or searches parsed WeChat Favorites with CDN/auth keys stripped and `PrivacyPolicy` filtering. | `available`, `favorites: list[dict]`, `total`, `has_more` |
| `wechat_core_timeline` | `session_type: str = "all"`, `since: int?`, `until: int?`, `query: str?`, `limit: int = 50`, `order: str = "desc"`, `cursor: str?`, `redact: bool = False`, `refresh: bool = False` | Cross-session chronological timeline across DMs/groups with opaque cursor pagination, `PrivacyPolicy` filtering, and optional PII/secret redaction. | `messages: list[dict]`, `count`, `has_more`, `next_cursor`, `meta` |
| `wechat_core_recalls` | `session: str?`, `since: int?`, `limit: int = 50`, `offset: int = 0`, `refresh: bool = True`, `compact: bool = True` | Lists withdrawn messages preserved by the anti-recall archive (`compact=True` summarizes XML & strips internal CDN URLs and local paths). | `recalls: list[dict]`, `total`, `freshness` |
| `wechat_core_recall_stats` | None | Summarizes recall coverage, indexed messages, tip vs diff counts. | `total`, `indexed_messages`, `tip`, `diff` |
| `wechat_core_search` | `query: str` (req), `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `refresh: bool = False`, `cursor: str?`, `offset: int = 0`, `type_: int?`, `sender: str?`, `compact: bool = False` | Searches decoded messages within a specific session with time/type/sender filters, compact snippets, and offset/cursor pagination. | `results: list[dict]`, `matches`, `offset`, `has_more`, `next_cursor` (plus `messages` when `compact=False`) |
| `wechat_core_search_all` | `query: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `cursor: str?`, `refresh: bool = False`, `include_index: bool = False`, `offset: int = 0`, `type_: int?`, `sender: str?`, `compact: bool = False` | Searches decoded messages across all authorized chat history (ordered by session recency), and optionally Favorites + multimodal FTS5 index (`include_index=True`). | `results: list[dict]`, `scanned`, `matches`, `offset`, `has_more`, `next_cursor`, optional index/favorite hits |
| `wechat_core_import_zip` | `zip_path: str` (req), `session_name: str?` | Imports a WeChat 4.1.13+ merge-forward ZIP archive safely into the configured private SQLite archive (`imported_archive_path` or `<runtime_dir>/imported/imported.sqlite`). | `status`, `archive_db_path`, `media_dir`, `sessions`, `imported`, `deduplicated`, `attachments_extracted` |
| `wechat_core_imported_search` | `query: str` (req), `session: str?`, `limit: int = 50`, `redact: bool = False` | Searches imported forward-ZIP archives (read-only) with `PrivacyPolicy` filtering and optional PII/secret redaction. | `results: list[dict]`, `count`, `total`, `archive_present`, `redacted` |
| `wechat_core_moments` | `limit: int = 20`, `offset: int = 0`, `user: str?`, `since: int = 0`, `until: int?`, `refresh: bool = False` | Reads paged Moments posts from decrypted snapshot. | `posts: list[dict]`, `total`, `has_more` |
| `wechat_core_moments_search` | `query: str` (req), `limit: int = 20`, `offset: int = 0`, `user: str?`, `refresh: bool = False` | Searches Moments posts by text or author. | `posts: list[dict]`, `matches`, `has_more` |
| `wechat_core_moments_image_export` | `tid: int` (req), `media_id: str?`, `quality: str = "full"`, `refresh: bool = False` | Exports or ISAAC-64 decrypts a Moments photo/video to a private (`0600`) file. | `wechat.core.v1` (`status`, `path`, `format`) |
| `wechat_core_moments_cache_export` | `limit: int = 10`, `refresh: bool = False` | Exports recently cached Moments photos/videos to private files on disk. | `exported: list[dict]`, `count` |
| `wechat_core_refresh` | None | Refreshes group history and discovery journal without sending. | `refreshed: True`, `new_events`, `status: "synced"` |
| `wechat_core_events` | `group: str` (req), `cursor: str?`, `limit: int = 100`, `refresh: bool = False` | Polls durable events from `EventJournal` with resumable cursor. | `wechat.core.events.v1`, `events: list`, `next_cursor` |
| `wechat_core_media_status` | `group: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `verify_after_open: bool = False` | Resolves local `hardlink.db` / `VoiceInfo` / disk availability and container encryption type. | `media_bytes_available`, `encrypted_container`, `resources`, `acquisition_plan` |
| `wechat_core_media_inbox` | `session: str = ""`, `since: int = 0`, `until: int?`, `limit: int = 50`, `refresh: bool = False` | Lists media messages missing verified local originals. | `items: list[dict]`, `total` |
| `wechat_core_download_original` | `session: str` (req), `source_server_id: str` (req) | Not implemented in local-only `wechat-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_media_operation` | `operation_id: str` (req), `refresh: bool = False` | Not implemented in local-only `wechat-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_media_retention` | `session: str = ""`, `since: int = 0`, `until: int?`, `limit: int = 50`, `refresh: bool = False`, `retention_seconds: int = 604800` | Lists missing local originals with arrival age and `expired` / `expiring_soon` / `within_window` hints. | `items: list[dict]`, `total`, `expired` |
| `wechat_core_media_export` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False` | Copies unchanged local media bytes to private `media_export_dir` (`0600`). | `wechat.core.media.export.v1`, `exported_path`, `sha256`, `size` |
| `wechat_core_audio_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `transcribe: bool = False` | Decodes local SILK v3 (`pilk`) or `OPUS_RAW_V1` (`libopus`) `VoiceInfo` audio to 16 kHz PCM WAV; optionally runs local STT (`transcribe=True`). | `wechat.core.media.audio-derivation.v1`, `wav_path`, `codec`, `duration_ms`, optional `transcript` |
| `wechat_core_image_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `ocr: bool = False`, `ocr_backend: str = "auto"` | Decodes plain, legacy XOR, V1, or V2 DAT images without mutating the source file or exposing keys; optionally runs local OCR (`ocr=True`). | `wechat.core.media.image-derivation.v1`, `image_path`, `format`, `width`, `height`, optional `ocr_text` |
| `wechat_core_send_text` | `body: str` (req), `idempotency_key: str` (req), `target: str` (req), `draft_only: bool = False`, `display_name: str = ""` | Sends or stages (`draft_only=True`) text via the explicitly configured outbound adapter; enforces queue pause, target policy, and SQLite idempotency. | `wechat.core.v1` (`status`, `idempotency_key`, `deduplicated`, `draft_only`) |
| `wechat_core_reply_quote` | `body: str` (req), `idempotency_key: str` (req), `source_server_id: str` (req), `target: str` (req) | Not implemented in `wechat-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_operation_get` | `idempotency_key: str` (req) | Reads outbound ledger state and attempts for an idempotency key without sending. | `idempotency_key`, `status`, `attempts`, `retry_unknown` |
| `wechat_core_reconcile` | `idempotency_key: str` (req), `refresh: bool = False`, `confirm: bool = False` | Reconciles ledger record and optionally checks local chat history for matching delivered messages. | `idempotency_key`, `status`, `state_confirmed_from_local_proof` |
| `wechat_core_queue_control` | `paused: bool` (req) | Persists paused/resumed state in the outbound SQLite ledger. | `paused: bool`, `counts` |

> **Snapshot Cursors:** In `wechat_core_messages`, `wechat_core_search`, and `wechat_core_search_all`, pass either `cursor` (`cursor_<offset>`) or `offset > 0`, not both. On `wechat_core_search` with `compact=True`, duplicate `messages` is omitted in favor of `results`.

Pass `--core-only` (or set `WECHAT_MCP_CORE_ONLY=1`) to `wechat-mcp mcp` or `wechat-mcp serve` to advertise only the 38 `wechat_core_*` tools without legacy aliases.

## Legacy Alias Tools (10 Tools)

| Legacy Tool | Alias Target | Notes |
|---|---|---|
| `wechat_stats` | `wechat_core_stats` | Direct pass-through |
| `wechat_chats` | `wechat_core_sessions` | Direct pass-through |
| `wechat_messages` | `wechat_core_messages` | Maps `username` to `session`; rejects non-zero or non-int `since_id` with `UnsafeLegacyCursor` error |
| `wechat_search` | `wechat_core_search_all` | Maps `q` to `query` (does not accept `include_index`) |
| `wechat_contacts` | `wechat_core_contacts` | Maps `q` to `query`; default `limit: int = 20` |
| `wechat_sync` | `wechat_core_sync_history` | Direct pass-through |
| `wechat_moments` | `wechat_core_moments` | Direct pass-through |
| `wechat_moments_search` | `wechat_core_moments_search` | Direct pass-through |
| `wechat_moments_image_export` | `wechat_core_moments_image_export` | Direct pass-through |
| `wechat_moments_cache_export` | `wechat_core_moments_cache_export` | Direct pass-through |

## Resource Push Protocol

- **URI template:** `wechat-core://events/{group}`
- **Schema:** `wechat.core.event-resource.v1`
- Emits atomic notifications with updated `head_cursor` when `kqueue` detects database modifications.

## REST API Endpoints (`:8300`)

Every endpoint requires an `Authorization: Bearer <token>` header. Read the token
from `api-token` in the [runtime directory](CONFIG.md#rest-authentication-and-private-files).
Missing or invalid credentials return HTTP 401.

> **Trusted Local Surface:** Unlike MCP tools and privacy-aware CLI commands (`timeline`, `dossier`, `find`, `resolve`, `context`, `report`, `export`), the bearer-authenticated loopback REST API is a trusted local admin/pipeline query surface and does not apply `PrivacyPolicy` hide-lists.

- `GET /api/stats` — Total chats, messages, and contact statistics.
- `GET /api/chats?limit=100&offset=0&q=&is_group=&unread_only=false&since_time=` — Paged chat session list with optional text/group/unread/recency filters.
- `GET /api/sessions/resolve?q=<query>&limit=10` — Resolve fuzzy name, remark, alias, or wxid into ranked session candidates with ambiguity detection.
- `GET /api/chats/{username}/messages?limit=100&offset=0&since_id=0&order=asc&latest=false&compact=false` — Conversation messages (also accepts `type`, `since_time`, `until_time`, and `sender`).
- `GET /api/chats/{username}/context?server_id=&around_time=&before=10&after=10&compact=true` — Chronological context window around a `server_id` or timestamp anchor.
- `GET /api/contacts?q=&limit=50` — Local contacts directory search.
- `GET /api/search?q=<query>&limit=50` — Full-text message search (accepts `session`, `since_time`, `until_time`, `offset`, `type`, `sender`, and `compact`).
- `GET /api/dossier/{contact}?days=90&max_messages=100` — Offline pre-meeting person dossier (DMs, shared groups, Moments, shared media/files, recalls, Favorites, open loops).
- `GET /api/favorites?q=&type=&tag=&limit=20&offset=0` — List or search parsed WeChat Favorites (`favorite.db`, secrets/CDN keys stripped).
- `GET /api/index/stats` — Private FTS5 trigram index counts and freshness.
- `GET /api/index/search?q=<query>&kind=&session=&limit=20&offset=0` — Search indexed Favorites, Chats, Apple Vision OCR images, and Whisper voice transcripts (`q` is required, `min_length=1`; optional `kind`: `favorite|chat|image_ocr|voice`).
- `POST /api/sync` — Trigger on-demand WAL checkpoint and decryption.

## MCP Resources & Prompts (Offline Capabilities)

To preserve a compact **48-tool** schema (or **38** with `--core-only`), multimodal index views and prompts remain exposed as native MCP Resources and Prompts (plus direct `wechat_core_resolve_session`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, and `wechat_core_favorites` tools):

- **Resources / Templates**:
  - `wechat-core://health`
  - `wechat-core://dossier/{contact}`
  - `wechat-core://favorites`
  - `wechat-core://favorites/search/{query}`
  - `wechat-core://index/stats`
  - `wechat-core://events/{group}`
- **Prompts**:
  - `pre_meeting_brief(contact, days=90)`
  - `search_multimodal_recall(query)`
  - `group_digest(group, limit=50)`
- **CLI Commands** (global flags: `--version`, `-c/--config FILE`, `-v/--verbose`):
  - `wechat-mcp setup [--client claude-desktop|cursor|claude-code|codex|antigravity] [--demo] [--demo-dir DIR] [--core-only] [--print] [--write] [--config-path FILE] [--json]` — guided onboarding checklist plus copyable snippet (`--print`) or safe JSON config merge with `.bak` backup (`--write`).
  - `wechat-mcp demo [--dir DIR] [--reset] [--clean] [--json]` and `wechat-mcp mcp --demo [--demo-dir DIR]` — create and serve an isolated synthetic sandbox (chats, V2 `.dat` image, SILK voice, Favorites, Moments, Recall) with zero SIP changes or real data access.
  - `wechat-mcp doctor [-c/--config FILE] [--db-dir DIR] [--json] [--strict]` — read-only environment, permission, key, snapshot, decoder, and send-scope diagnostic suite (`--strict` exits `1` only when `overall == "fail"`).
  - `wechat-mcp keys [-m/--method auto|lldb|vm] [-o/--output FILE] [--db-dir DIR] [--pid PID] [--timeout SEC] [--image-keys-only] [--shadow-bootstrap] [--wechat-app APP] [--passphrase-file FILE | --passphrase-hex HEX] [--discover-external] [--import/--import-path FILE] [--import-format auto|wxkey|wechat-cli|wcdb-key-tool|greenbubbles] [--json] [-c/--config FILE]` — extract, derive offline from passphrase (prefer `--passphrase-file` over `--passphrase-hex` to avoid `argv`/history exposure), discover external BYOK sources, or import/verify SQLCipher and V2 `.dat` image keys.
  - `wechat-mcp timeline [--db-dir DIR] [-c/--config FILE] [--session-type/--type all|dm|group] [--since TS] [--until TS] [--query/--search/-q TEXT] [--sender NAME] [--limit 50] [--order desc|asc] [--cursor CUR] [--redact] [--include-hidden] [--json]` — query unified cross-session chronological messages with `PrivacyPolicy` filtering and optional redaction.
  - `wechat-mcp import-zip ZIP_PATH [--archive-db FILE] [--media-dir DIR] [--session-name NAME] [-c/--config FILE] [--json]` — safely validate and import WeChat 4.1.13+ merge-forward ZIP transcripts & attachments into SQLite + FTS5.
  - `wechat-mcp report daily|favorites|portrait|style [--db-dir DIR] [-c/--config FILE] [--session ID] [--days N] [--limit N] [-o/--output FILE] [--redact] [--include-hidden] [--claims-file FILE] [--validate-evidence] [--json]` — generate zero-dependency interactive HTML or JSON reports with `PrivacyPolicy` filtering and optional `EvidenceValidator` checks.
  - `wechat-mcp export obsidian|html|csv|jsonl [--db-dir DIR] [-c/--config FILE] [--session ID] [--days N] [--since TS] [--until TS] [--limit N] -o/--output PATH [--redact] [--include-hidden] [--json]` — export `PrivacyPolicy`-filtered messages privately (`0600`/`0700`) to Obsidian Markdown, offline chat-bubble HTML, formula-safe CSV, or JSONL.
  - `wechat-mcp dossier <contact> [--days 90] [--max-messages 100] [--db-dir DIR] [--json]`, `wechat-mcp favorites [-q/--query TEXT] [--type TYPE] [--tag TAG] [--limit 20] [--offset 0] [--db-dir DIR] [--json]`, `wechat-mcp index [--favorites/--no-favorites] [--chats/--no-chats] [--images/--no-images] [--voice/--no-voice] [--limit 50] [--session ID] [--ocr auto|vision|tesseract] [--whisper-model FILE] [--transcribe-cmd CMD] [--stats] [--db-dir DIR] [--json]`, `wechat-mcp resolve <query> [--limit 10] [--db-dir DIR] [--json]`, `wechat-mcp context <session> [--server-id ID | --around-time TS] [--before 10] [--after 10] [--raw] [--db-dir DIR] [--json]`, `wechat-mcp find <query> [--kind favorite|chat|image_ocr|voice] [--session ID] [--since TS] [--until TS] [--sender NAME] [--compact] [--index-only] [--limit 20] [--db-dir DIR] [--json]`.
    (All CLI commands are exposed via both `wechat-mcp` and `popcornnn-wechat-mcp`.)
  - `wechat-mcp info [-c/--config FILE] [--db-dir DIR] [--wxid WXID]` — show resolved config, active account, and discovered storage paths.
  - `wechat-mcp sync [-f/--force] [--refresh] [--db-dir DIR] [-k/--keys FILE] [-o/--output DIR] [-c/--config FILE]` — checkpoint WAL and decrypt database shards (`--refresh` triggers a WeChat Moments timeline fetch).
  - `wechat-mcp decrypt DB_PATH OUTPUT_PATH -k/--key KEY` — decrypt a single SQLCipher 4 database file.
  - `wechat-mcp mcp [--transport stdio|sse] [--host HOST] [--port PORT] [--db-dir DIR] [-c/--config FILE] [--core-only] [--demo] [--demo-dir DIR]` — run the FastMCP server (`48` tools, or `38` with `--core-only` / `WECHAT_MCP_CORE_ONLY=1`).
  - `wechat-mcp api [--host HOST] [--port PORT] [--db-dir DIR] [-c/--config FILE]` — run the loopback FastAPI REST service (default `127.0.0.1:8300`).
  - `wechat-mcp serve [--host HOST] [--port PORT] [--mcp-port PORT] [--mode all|mcp|api] [--db-dir DIR] [--core-only] [-c/--config FILE]` — unified service runner (`--mode all` runs REST on `:8300` and FastMCP SSE on `:8301`).
  - `wechat-mcp recall [-i/--interval 2.0] [-a/--archive-dir DIR] [--db-dir DIR] [-s/--session ID] [--once] [-c/--config FILE]` — run dual-signal anti-recall monitor (CLI `--interval` defaults to `2.0`s).
  - `wechat-mcp upgrade [--check] [--json]` — check GitHub Releases and upgrade Homebrew / `uv` / `pipx` installations. (For outbound `send` and `reply` CLI options, see [REPLY.md](REPLY.md).)
