# FastMCP & REST API Reference

Full catalog of the 40 FastMCP tools, resource push protocol, and HTTP REST endpoints exposed by `wechat-mcp`.

## Core FastMCP Tools (30 Tools)

All tool outputs conform to `wechat.core.v1` envelopes (or redacted `wechat.core.error.v1` error envelopes).

| Tool Name | Parameters | Description | Output Schema |
|---|---|---|---|
| `wechat_core_health` | None | Reports live DB availability, active capabilities, send adapter scope, and outbound queue counts. | `wechat.core.v1` health dictionary |
| `wechat_core_sessions` | `limit: int = 100`, `offset: int = 0`, `refresh: bool = False` | Lists conversation sessions with message counts, last timestamp, and freshness. | `sessions: list[dict]`, `total`, `has_more` |
| `wechat_core_stats` | `refresh: bool = False` | Counts total chats, messages, contacts, shard count, and time bounds. | `chats`, `messages`, `contacts`, `shard_count` |
| `wechat_core_sync_history` | None | Refreshes snapshot reader without advancing event cursors. | `status: "synced"`, `refresh_performed: True` |
| `wechat_core_contacts` | `query: str = ""`, `limit: int = 50`, `refresh: bool = False`, `offset: int = 0` | Searches local contact directory by nickname, remark, or alias. | `contacts: list[dict]`, `total`, `has_more` |
| `wechat_core_group_members` | `group: str` (req), `limit: int = 100`, `offset: int = 0`, `refresh: bool = False` | Reads stored group member rows from `contact.db` (`chat_room` + `chatroom_member`). | `group`, `owner`, `members: list[dict]`, `total`, `unresolved_count` |
| `wechat_core_messages` | `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 50`, `cursor: str?`, `refresh: bool = False`, `offset: int = 0` | Retrieves paged conversation messages with snapshot cursor pagination. | `messages: list[dict]`, `count`, `next_cursor` |
| `wechat_core_recalls` | `session: str?`, `since: int?`, `limit: int = 50`, `offset: int = 0`, `refresh: bool = True` | Lists withdrawn messages preserved by the anti-recall archive. | `recalls: list[dict]`, `total`, `freshness` |
| `wechat_core_recall_stats` | None | Summarizes recall coverage, indexed messages, tip vs diff counts. | `total`, `indexed_messages`, `tip`, `diff` |
| `wechat_core_search` | `query: str` (req), `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `refresh: bool = False`, `cursor: str?` | Searches decoded messages within a specific session window. | `results: list[dict]`, `matches`, `has_more` |
| `wechat_core_search_all` | `query: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `cursor: str?`, `refresh: bool = False` | Searches decoded messages across all authorized chat history. | `results: list[dict]`, `scanned`, `matches` |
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
| `wechat_core_audio_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False` | Decodes local SILK v3 `VoiceInfo` audio to 16 kHz PCM WAV (requires `wechat-mcp[media]`). | `wechat.core.media.audio-derivation.v1`, `wav_path`, `duration_ms` |
| `wechat_core_image_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False` | Decodes plain, legacy XOR, V1, or V2 DAT images without mutating the source file or exposing keys. | `wechat.core.media.image-derivation.v1`, `image_path`, `format`, `width`, `height` |
| `wechat_core_send_text` | `body: str` (req), `idempotency_key: str` (req), `target: str` (req) | Sends text via the explicitly configured outbound adapter; enforces queue pause, target policy, and SQLite idempotency. | `wechat.core.v1` (`status`, `idempotency_key`, `deduplicated`) |
| `wechat_core_reply_quote` | `body: str` (req), `idempotency_key: str` (req), `source_server_id: str` (req), `target: str` (req) | Not implemented in `wechat-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_operation_get` | `idempotency_key: str` (req) | Reads outbound ledger state and attempts for an idempotency key without sending. | `idempotency_key`, `status`, `attempts`, `retry_unknown` |
| `wechat_core_reconcile` | `idempotency_key: str` (req), `refresh: bool = False`, `confirm: bool = False` | Reconciles ledger record and optionally checks local chat history for matching delivered messages. | `idempotency_key`, `status`, `state_confirmed_from_local_proof` |
| `wechat_core_queue_control` | `paused: bool` (req) | Persists paused/resumed state in the outbound SQLite ledger. | `paused: bool`, `counts` |

Pass `--core-only` to `wechat-mcp mcp` to advertise only the 30 `wechat_core_*` tools without legacy aliases.

## Legacy Alias Tools (10 Tools)

| Legacy Tool | Alias Target | Notes |
|---|---|---|
| `wechat_stats` | `wechat_core_stats` | Direct pass-through |
| `wechat_chats` | `wechat_core_sessions` | Direct pass-through |
| `wechat_messages` | `wechat_core_messages` | Rejects non-zero `since_id` with `UnsafeLegacyCursor` error |
| `wechat_search` | `wechat_core_search_all` | Query mapped to `q` parameter |
| `wechat_contacts` | `wechat_core_contacts` | Query mapped to `q` parameter |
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
from `api-token` in the [runtime directory](CONFIG.md#environment-variables).
Missing or invalid credentials return HTTP 401.

- `GET /api/stats` — Total chats, messages, and contact statistics.
- `GET /api/chats?limit=100&offset=0` — Paged chat session list with preview.
- `GET /api/chats/{username}/messages?limit=100&offset=0` — Conversation messages.
- `GET /api/contacts?q=&limit=50` — Local contacts directory search.
- `GET /api/search?q=&limit=20` — Full-text message search across all shards.
- `GET /api/dossier/{contact}?days=90&max_messages=100` — Offline pre-meeting person dossier (DMs, shared groups, Moments, shared media/files, recalls, Favorites, open loops).
- `GET /api/favorites?q=&type=&tag=&limit=20&offset=0` — List or search parsed WeChat Favorites (`favorite.db`, secrets/CDN keys stripped).
- `GET /api/index/stats` — Private FTS5 trigram index counts and freshness.
- `GET /api/index/search?q=&kind=&session=&limit=20&offset=0` — Search indexed Favorites, Apple Vision OCR images, and Whisper voice transcripts.
- `POST /api/sync` — Trigger on-demand WAL checkpoint and decryption.

## MCP Resources & Prompts (Offline Capabilities)

To preserve a compact **40-tool** schema (or **30** with `--core-only`), offline dossier, Favorites, and multimodal index views are exposed as native MCP Resources and Prompts (plus optional `include_index=True` on `wechat_core_search_all`):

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
- **CLI Commands**:
  - `wechat-mcp setup [--client claude-desktop|cursor|claude-code|codex|antigravity] [--demo] [--core-only] [--print] [--write] [--json]` — guided onboarding checklist plus copyable snippet (`--print`) or safe JSON config merge with `.bak` backup (`--write`).
  - `wechat-mcp demo [--dir DIR] [--reset] [--clean] [--json]` and `wechat-mcp mcp --demo [--demo-dir DIR]` — create and serve an isolated synthetic sandbox (chats, V2 `.dat` image, SILK voice, Favorites, Moments, Recall) with zero SIP changes or real data access.
  - `wechat-mcp doctor [--config FILE] [--db-dir DIR] [--json] [--strict]` — read-only environment, permission, key, snapshot, decoder, and send-scope diagnostic suite (`--strict` exits `1` when any check fails).
  - `wechat-mcp keys --image-keys-only [--db-dir DIR] [--output FILE]` — offline V2 `.dat` AES/XOR derivation & verification; exits non-zero if no verifiable V2 keys are found or if an existing `keys.json` cannot be safely parsed.
  - `wechat-mcp dossier <contact>`, `wechat-mcp favorites`, `wechat-mcp index`, `wechat-mcp find <query>`.
