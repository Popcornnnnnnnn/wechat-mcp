# FastMCP & REST API Reference

The default FastMCP server exposes 50 tools, 40 with `--core-only`, 34 with `--read-only`, or a chosen subset via `--toolsets`. The optional [connection profile](#connection-profile) has its own smaller catalog. The REST API is independent of both.

> **API compatibility (v0.8.0):** Following the brand rename to **ChatVault MCP** (`chatvault-mcp` / `chatvault_mcp`), all legacy MCP tool names (`wechat_core_*`, `wechat_*`, `wechat_desktop_*`, `wechat_social_*`, `wechat_sandbox_*`), resource URIs (`wechat-core://`), response schemas (`wechat.*`), MCP server IDs, and upstream Desktop Chat 4.x client paths remain unchanged for backward API compatibility.

[Project maintenance](MAINTENANCE.md) is available through the owner CLI and native window only. No tool can use those controls to clear caches, perform version checks or grant itself permissions.

## Native window status

The [explicit desktop check](COMPANION.md#native-window-check) has a separate stdio entry point. `chatvault-mcp companion window-status --app "$desk" --stdio` lists only `wechat_window_status`. It accepts `{}`, returns `wechat.window-survey.v1` and reports process and window counts only when the observations are consistent. Account count remains unknown. No standard, profile, REST or HTTP catalog gains this tool.

## Session counts

The separate [session totals command](COMPANION.md#session-totals-for-one-account) exposes one zero-argument stdio tool, `wechat_session_counts`. On success, `wechat.session-counts.v1` reports `state=observed`, the snapshot modification time in Unix seconds (`snapshot_at`), all `SessionTable` rows (`sessions`), rows with a positive unread count (`unread_sessions`) and the sum of unread counts (`unread_messages`). Counts may differ from a Dock badge or the number of visible chats.

An unavailable read omits all totals and supplies an error code. A pinned source with an empty output directory returns `state=unavailable`, `code=awaiting_snapshot` and `source_updated_at`. This Unix timestamp is the latest file modification time of the selected database and its nonempty write-ahead log. It cannot establish a login, a new message or an empty account. A matching publication becomes readable on the next call after verification. Neither the tool nor its caller can select a different source, browse content or send messages. The server returns `native_verified=false` and `external_dispatch=false`.

## Visible list observation

The [one-time owner observation](COMPANION.md#one-time-visible-list-observation) exposes only `wechat_visible_sessions` with no parameters. It returns `wechat.visible-sessions.v1` with `scope=visible_rows_only`, `visible_rows`, `red_badges`, `observed_at` and `expires_at`. An expired or revoked observation omits the counts. Repeating the request cannot refresh the sample. No existing server catalog or session snapshot is changed.

## Connection profile

Select one private profile with `mcp --connection-profile DIR`. The [operator guide](COMPANION.md) covers stdio, Streamable HTTP, registration and revocation. These nine tools form the default scoped registry. Resolve a name first, then supply the exact conversation ID to the other tools. Local results include `source=local_snapshot` and `live=false`. A policy denial returns a redacted error envelope with a stable `code`.

| Tool | Parameters | Result |
| --- | --- | --- |
| `wechat_core_health` | None | Connection and snapshot states, negotiated protocol, grants, source and filtered instance diagnostics |
| `wechat_core_instances` | None | Current registrations visible to the profile, including logged-out, disconnected and incompatible entries |
| `wechat_core_resolve_session` | `query`, optional `limit` (1–100) | Rank permitted snapshot contacts and conversations. A tied name yields stable candidates and no chosen session, even at limit 1 |
| `wechat_core_resolve_instance` | `session`, optional `capability` (read, media or events), `instance` and `generation` | Exact route and temporary handle. Multiple eligible matches produce `ambiguous_instance` |
| `wechat_core_messages` | `session`, optional `limit`, `cursor`, `latest`, `compact`, `since`, `until`, `type_`, `sender`, `order` | Stable snapshot ordering with a decimal `server_id_str` for exact selection |
| `wechat_core_context` | `session`, `server_id` (decimal string or integer), optional `before`, `after` | Local context around a unique message |
| `wechat_core_search` | `session`, `query`, optional `limit`, `cursor`, `since`, `until`, `type_`, `sender` | Local matches confined to the specified conversation |
| `wechat_core_media_status` | `group`, `source_server_id` | Availability and provenance under the media grant. No export or download |
| `wechat_core_events` | `group`, optional `cursor`, `limit`, `wait_seconds` (0–30), event `handle` | Up to 100 change hints, next cursor or an explicit gap |

Subscribe to `wechat-core://events/{group}` using a percent-encoded identifier. A resource notification signals that the head changed. Re-read `wechat_core_events` with the last processed cursor. Persist `next_cursor` after processing. Cancel idle requests with MCP cancellation or end a subscription with `resources/unsubscribe`. Resubscribe after reconnecting or changing permissions.

Legacy journal cursors use global sequence numbers, so gaps are normal and the head only identifies the last visible event.

The profile's opaque event cursors are separate from legacy numeric journal cursors and from message page cursors. A gap returns no events, a null `next_cursor`, a reason and `resume_cursor` for explicit recovery at the earliest retained position. Silent rewind and automatic account switching are disabled.

With `--message-tools`, the scoped server also offers `wechat_core_sessions` and `wechat_core_message_count`. The [offline action guide](MESSAGE_ACTIONS.md) describes these reads and the five extra `wechat_sandbox_*` tools on an explicitly configured synthetic stdio server. A standard server has no action sandbox.

An initialized profile can enable [ten scoped media tools](MEDIA_JOBS.md#stdio-and-cli-arguments) with `--media-tools` over stdio. These add search, inspection, sticker previews, a rule scan and durable job management. The server exposes 21 tools including scoped message reads, or 26 with an explicitly configured action sandbox. The standard server keeps its existing catalog. Native downloads remain closed.

The [social tool reference](SOCIAL.md#tool-reference) lists the optional `wechat_social_*` tools. With `--social-tools` a registered profile lists 21 tools in total and an initialized synthetic profile lists 24. With `--social-sandbox` the demo lists 27, or 44 alongside both the message sandbox and media jobs. Each of these options requires an explicit Companion and stdio. The terminal picker and ZIP save command stay local to the owner.

See the [desktop catalog](DESKTOP.md#read-only-stdio-tools) for the eight optional `wechat_desktop_*` reads. A connection profile with `--desktop-tools` alone lists 17 tools. Add this count independently of other optional catalogs. The flag requires stdio, an initialized workspace and a trusted companion. No tool here changes rules, reveals amounts or advances a rehearsal.

## Core FastMCP Tools (40 Tools)

Three extra tools are opt-in and not part of the 40. Use `--toolsets moments`, `social`, `core` or `all` to include Moments interactions.

Use `--toolsets read`, `core` or `all` to include group signups and friend requests. Both tools read local snapshots only. With `--read-only`, `refresh` never starts a sync for these tools. An unresolved group or a hidden participant hides the entire signup. Requests that repeat a ticket or encrypted identity in a public field are omitted. Search and paging use the visible text after optional redaction.

A missing archive or table returns an empty page. If the hide list requires unavailable or incomplete contact data, both tools return `PrivacyMetadataError` without results. Other read failures return an error. Retry `snapshot_unstable` after the snapshot settles.

All tool outputs conform to `wechat.core.v1` envelopes (or redacted `wechat.core.error.v1` error envelopes).

For media, decoded images, WAV files and Moments exports, follow the path in the result. The exporter separates different sources and content versions under the configured output directory. It checks existing bytes before reuse and preserves earlier files. A snapshot with no bound media directory cannot search the user's other account caches. These output protections do not isolate shared databases. Use the [local storage check](MAINTENANCE.md#compare-two-storage-configurations) for that comparison.

| Tool Name | Parameters | Description | Output Schema |
|---|---|---|---|
| `wechat_core_health` | None | Reports live DB availability, active capabilities, send adapter scope, and outbound queue counts. | `wechat.core.v1` health dictionary |
| `wechat_core_sessions` | `limit: int = 100`, `offset: int = 0`, `refresh: bool = False`, `query: str = ""`, `is_group: bool?`, `unread_only: bool = False`, `since: int?` | Lists conversation sessions with optional text/group/unread/recency filters, message counts, and freshness. | `sessions: list[dict]`, `total`, `has_more` |
| `wechat_core_stats` | `refresh: bool = False` | Counts total chats, messages, contacts, shard count, and time bounds. | `chats`, `messages`, `contacts`, `shard_count` |
| `wechat_core_sync_history` | None | Refreshes snapshot reader without advancing event cursors. | `status: "synced"`, `refresh_performed: True` |
| `wechat_core_contacts` | `query: str = ""`, `limit: int = 50`, `refresh: bool = False`, `offset: int = 0` | Searches local contact directory by nickname, remark, or alias. | `contacts: list[dict]`, `total`, `has_more` |
| `wechat_core_group_members` | `group: str` (req), `limit: int = 100`, `offset: int = 0`, `refresh: bool = False` | Reads stored group member rows from `contact.db` (`chat_room` + `chatroom_member`). | `group`, `owner`, `members: list[dict]`, `total`, `unresolved_count` |
| `wechat_core_resolve_session` | `query: str` (req), `limit: int = 10`, `refresh: bool = False` | Resolves a fuzzy name, remark, alias, or wxid into ranked session candidates with ambiguity detection (enforces `PrivacyPolicy`). | `found`, `ambiguous`, `session`, `display_name`, `candidates: list[dict]` |
| `wechat_core_messages` | `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 50`, `cursor: str?`, `refresh: bool = False`, `offset: int = 0`, `order: str = "asc"`, `latest: bool = False`, `compact: bool = False`, `sender: str?`, `max_chars: int?`, `type_: int?`, `include_recalls: bool = True`, `enrich_media: str = "none"`, `max_enrich: int = 3`, `exclude_noise: bool = False` | Retrieves paged conversation messages (supports `latest=True`, `compact=True`, inline media enrichment, noise filtering, `max_chars` budget, and silent in-place recall restoration via `include_recalls=True`; enforces `PrivacyPolicy`). | `messages: list[dict]`, `count`, `has_more`, `next_cursor` |
| `wechat_core_threads` | `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `max_messages: int = 500`, `time_gap_seconds: int = 300`, `exclude_noise: bool = False`, `include_acks: bool = True`, `max_messages_per_thread: int = 20`, `max_snippet_chars: int = 240`, `min_messages: int = 1`, `sort_by: str = "recency"`, `refresh: bool = False`, `include_recalls: bool = True` | Reconstructs deterministic reply threads (`<refermsg>` + time-gap clustering) with optional noise filtering (enforces `PrivacyPolicy`). | `threads: list[dict]`, `count`, `scanned_messages`, `filtered_noise_count` |
| `wechat_core_context` | `session: str` (req), `server_id: int?`, `around_time: int?`, `before: int = 10`, `after: int = 10`, `compact: bool = True`, `refresh: bool = False`, `include_recalls: bool = True`, `enrich_media: str = "none"`, `max_enrich: int = 3` | Fetches chronological messages immediately before and after a `server_id` or timestamp anchor with optional in-place recall restoration and inline media enrichment (enforces `PrivacyPolicy`). | `found`, `messages: list[dict]`, `count`, `anchor_index`, `before_count`, `after_count` |
| `wechat_core_unread` | `limit: int = 20`, `preview_messages: int = 3`, `compact: bool = True`, `include_groups: bool = True`, `refresh: bool = False`, `enrich_media: str = "none"`, `max_enrich: int = 3` | Summarizes unread sessions with optional compact previews and inline media enrichment in one call (enforces `PrivacyPolicy`). | `unread_sessions: list[dict]`, `total_unread_sessions`, `total_unread_messages`, `has_more` |
| `wechat_core_dossier` | `contact: str` (req), `days: int = 90`, `max_messages: int = 100`, `format: str = "markdown"`, `refresh: bool = False` | Compiles an offline pre-meeting contact dossier across DMs, shared groups, Moments, recalls, and Favorites (enforces `PrivacyPolicy`). | `found`, `contact`, `format`, `markdown` or structured dossier dict |
| `wechat_core_relationships` | `tag: str?`, `dormant_days: int?`, `min_messages: int = 0`, `sort_by: str = "recency"`, `limit: int = 50`, `between: list[str]?`, `redact: bool = False`, `refresh: bool = False` | Analyzes local contact relationship signals (cadence, dormant contacts, shared groups/artifacts, or pairwise comparison via `between`; enforces `PrivacyPolicy`). | `contacts: list[dict]` or pairwise `between` summary |
| `wechat_core_favorites` | `query: str?`, `fav_type: str?`, `tag: str?`, `limit: int = 20`, `offset: int = 0`, `refresh: bool = False` | Lists or searches parsed Favorites (`favorite.db`) with CDN/auth keys stripped and `PrivacyPolicy` filtering. | `available`, `favorites: list[dict]`, `total`, `has_more` |
| `wechat_core_solitaires` | `chat: str?`, `query: str?`, `since: int = 0`, `until: int?`, `limit: int = 50`, `offset: int = 0`, `refresh: bool = False`, `redact: bool = False` | Lists group solitaire records from `solitaire/solitaire.db` (enforces `PrivacyPolicy`). | `solitaires: list[dict]`, `total`, `has_more` |
| `wechat_core_friend_requests` | `direction: str = "all"`, `query: str?`, `since: int = 0`, `until: int?`, `limit: int = 50`, `offset: int = 0`, `refresh: bool = False`, `redact: bool = False` | Lists friend requests from `general/general.db` `FMessageTable` without exposing auth tickets (enforces `PrivacyPolicy`). | `requests: list[dict]`, `total`, `has_more` |
| `wechat_core_timeline` | `session_type: str = "all"`, `since: int?`, `until: int?`, `query: str?`, `limit: int = 50`, `order: str = "desc"`, `cursor: str?`, `redact: bool = False`, `refresh: bool = False`, `include_recalls: bool = True`, `enrich_media: str = "none"`, `max_enrich: int = 3`, `exclude_noise: bool = False` | Cross-session chronological timeline across DMs/groups with opaque cursor pagination, `PrivacyPolicy` filtering, in-place recall restoration, optional noise filtering, inline media enrichment, and PII/secret redaction. | `messages: list[dict]`, `count`, `has_more`, `next_cursor`, `meta` |
| `wechat_core_recalls` | `session: str?`, `since: int?`, `limit: int = 50`, `offset: int = 0`, `refresh: bool = True`, `compact: bool = True` | Lists withdrawn messages preserved by the anti-recall archive (`compact=True` summarizes XML & strips internal CDN URLs and local paths). | `recalls: list[dict]`, `total`, `freshness` |
| `wechat_core_recall_stats` | None | Summarizes recall coverage, indexed messages, tip vs diff counts. | `total`, `indexed_messages`, `tip`, `diff` |
| `wechat_core_search` | `query: str` (req), `session: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `refresh: bool = False`, `cursor: str?`, `offset: int = 0`, `type_: int?`, `sender: str?`, `compact: bool = False` | Searches decoded messages within a specific session with time/type/sender filters, compact snippets, and offset/cursor pagination. | `results: list[dict]`, `matches`, `offset`, `has_more`, `next_cursor` (plus `messages` when `compact=False`) |
| `wechat_core_search_all` | `query: str` (req), `since: int = 0`, `until: int?`, `limit: int = 20`, `cursor: str?`, `refresh: bool = False`, `include_index: bool = False`, `offset: int = 0`, `type_: int?`, `sender: str?`, `compact: bool = False`, `semantic: bool = False` | Searches decoded messages across all authorized chat history (ordered by session recency), and optionally Favorites + multimodal FTS5/vector index (`include_index=True` or `semantic=True`). | `results: list[dict]`, `scanned`, `matches`, `offset`, `has_more`, `next_cursor`, optional index/favorite hits |
| `wechat_core_import_zip` | `zip_path: str` (req), `session_name: str?` | Imports a Desktop Chat 4.1.13+ merge-forward ZIP archive safely into the configured private SQLite archive (`imported_archive_path` or `<runtime_dir>/imported/imported.sqlite`). | `status`, `archive_db_path`, `media_dir`, `sessions`, `imported`, `deduplicated`, `attachments_extracted` |
| `wechat_core_imported_search` | `query: str` (req), `session: str?`, `limit: int = 50`, `redact: bool = False` | Searches imported forward-ZIP archives (read-only) with `PrivacyPolicy` filtering and optional PII/secret redaction. | `results: list[dict]`, `count`, `total`, `archive_present`, `redacted` |
| `wechat_core_moments` | `limit: int = 20`, `offset: int = 0`, `user: str?`, `since: int = 0`, `until: int?`, `refresh: bool = False`, `redact: bool = False` | Reads posts with sanitized HTTP(S) links and optional Finder object IDs and feed types. Redaction removes locations and masks personal data in shared links. | `posts: list[dict]`, `total`, `has_more` |
| `wechat_core_moments_search` | `query: str` (req), `limit: int = 20`, `offset: int = 0`, `user: str?`, `refresh: bool = False`, `redact: bool = False` | Searches visible text, authors, shares, sanitized links and places after privacy filtering and optional redaction. | `posts: list[dict]`, `matches`, `has_more` |
| `wechat_core_moments_interactions` | `limit: int = 50`, `offset: int = 0`, `feed_id: int or decimal string?`, `interaction_type: str = "all"`, `user: str?`, `since: int = 0`, `until: int?`, `refresh: bool = False`, `redact: bool = False` | Opt in with `--toolsets moments`, `social`, `core` or `all`. Lists up to 200 non-deleted notifications (`all`, `like` or `comment`). Filter by actor or recipient and use `feed_id_str` for exact IDs. Totals exclude hidden posts and participants. Older snapshots without `SnsMessage_tmp3` return an empty page. | `interactions: list[dict]`, `total`, `has_more` |
| `wechat_core_moments_image_export` | `tid: int` (req), `media_id: str?`, `quality: str = "full"`, `refresh: bool = False` | Exports or ISAAC-64 decrypts a Moments photo/video to a private (`0600`) file. | `wechat.core.v1` (`status`, `path`, `format`) |
| `wechat_core_moments_cache_export` | `limit: int = 10`, `refresh: bool = False` | Exports recent photos/videos from the selected account's local cache. | `exported: list[dict]`, `count`. Missing source gives `status=unavailable`. Publication failures include `failed_count` and `partial` or `unavailable`. |
| `wechat_core_refresh` | None | Refreshes group history and discovery journal without sending. | `refreshed: True`, `new_events`, `status: "synced"` |
| `wechat_core_events` | `group: str` (req), `cursor: str?`, `limit: int = 100`, `refresh: bool = False` | Polls durable events from `EventJournal` with resumable cursor. | `wechat.core.events.v1`, `events: list`, `next_cursor` |
| `wechat_core_media_status` | `group: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `verify_after_open: bool = False` | Resolves local `hardlink.db` / `VoiceInfo` / disk availability and container encryption type. | `media_bytes_available`, `encrypted_container`, `resources`, `acquisition_plan` |
| `wechat_core_media_inbox` | `session: str = ""`, `since: int = 0`, `until: int?`, `limit: int = 50`, `refresh: bool = False` | Lists media messages missing verified local originals. | `items: list[dict]`, `total` |
| `wechat_core_download_original` | `session: str` (req), `source_server_id: str` (req) | Not implemented in local-only `chatvault-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_media_operation` | `operation_id: str` (req), `refresh: bool = False` | Not implemented in local-only `chatvault-mcp` (returns `NotImplementedError`). | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_media_retention` | `session: str = ""`, `since: int = 0`, `until: int?`, `limit: int = 50`, `refresh: bool = False`, `retention_seconds: int = 604800` | Lists missing local originals with arrival age and `expired` / `expiring_soon` / `within_window` hints. | `items: list[dict]`, `total`, `expired` |
| `wechat_core_media_export` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `extract_text: bool = False`, `max_chars: int = 20000`, `page_start: int = 1`, `page_limit: int = 10` | Copies unchanged local media bytes to private `media_export_dir` (`0600`); optionally extracts bounded document text (`.txt`/`.docx`/`.xlsx`/`.pptx`/`.pdf`). | `wechat.core.media.export.v1`, `exported_path`, `sha256`, `size`, optional `extracted_text` |
| `wechat_core_audio_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `transcribe: bool = False` | Decodes local SILK v3 (`pilk`) or `OPUS_RAW_V1` (`libopus`) `VoiceInfo` audio to 16 kHz PCM WAV; optionally runs local STT (`transcribe=True`). | `wechat.core.media.audio-derivation.v1`, `wav_path`, `codec`, `duration_ms`, optional `transcript` |
| `wechat_core_image_derive` | `resource_id: str` (req), `session: str` (req), `source_server_id: str` (req), `refresh: bool = False`, `ocr: bool = False`, `ocr_backend: str = "auto"`, `return_image: bool = False`, `max_dimension: int = 1280` | Decodes plain, legacy XOR, V1, or V2 DAT images without mutating the source file or exposing keys; optionally runs local OCR (`ocr=True`) or returns native MCP `ImageContent` (`return_image=True`). | `wechat.core.media.image-derivation.v1`, `image_path`, `format`, `width`, `height`, optional `ocr_text` / `ImageContent` |
| `wechat_core_send_text` | `body: str` (req), `idempotency_key: str` (req), `target: str` (req), `draft_only: bool = False`, `display_name: str = ""`, `require_elicitation: bool = False` | Sends or stages text via an explicitly configured adapter (optional MCP elicitation via `require_elicitation=True`). Requires a nonblank key. Keep the same key on subsequent inspection. | `status`, `state`, `operation_id`, `receipt`, `deduplicated`, optional `draft_only`. Hold `unknown` and `submitted` without replay |
| `wechat_core_reply_quote` | `body: str` (req), `idempotency_key: str` (req), `source_server_id: str` (req), `target: str` (req) | Native quote submission is unavailable. Do not downgrade to plain text. | `wechat.core.error.v1` (`NotImplementedError`) |
| `wechat_core_operation_get` | `idempotency_key: str` (req) | Reads the scoped operation and up to ten recent attempts without sending. | `idempotency_key`, `operation_id`, `status`, `attempts`, `attempt_history`, `receipt`, `delivery`, `retry_unknown=False` |
| `wechat_core_reconcile` | `idempotency_key: str` (req), `refresh: bool = False`, `confirm: bool = False` | Optionally corroborates the outbound server ID in local history. A text candidate never establishes delivery. See [receipts](REPLY.md#operation-receipts). | `status`, `reconciliation.observation`, `state_confirmed_from_local_proof`, `confirmed_at`, safe record without body or metadata |
| `wechat_core_queue_control` | `paused: bool` (req) | Persists paused/resumed state in the outbound SQLite ledger. | `paused: bool`, `counts` |

**Rich messages and cached speech.** Compact reads can include `forwarded_items` with `item_count`, `mini_program`, `announcement`, `pat`, `transfer` or `red_packet`. Forwarded records are omitted if their authors cannot be checked under an active hide list or if they exceed 100 items including nested records. A tight `max_chars` budget can omit these optional fields. Payment status comes from the local snapshot when available and may be stale.

When Weixin has already cached a voice transcript, message, context and timeline reads expose `voice_transcript`. Message and timeline search include this text without decoding audio or running a speech model. Run `chatvault-mcp index --chats --no-favorites` without an explicit `--limit` to refresh cached transcripts for previously indexed messages as well. These are `chat` entries. The separate `--voice` option runs local transcription.

> **Snapshot Cursors:** In `wechat_core_messages`, `wechat_core_search`, and `wechat_core_search_all`, pass `next_cursor` unchanged as `cursor` with the same filters and direction. Omit `offset` when using a cursor. Invalid or stale page tokens return `code="invalid_cursor"`. In `wechat_core_messages`, cursors are opaque process-local encrypted tokens bound to the active session, filters, recall ownership state, and privacy hide list: they expire on server restart, become invalid if the hide list changes, and are not portable across worker processes (multi-process deployments must pin pagination requests to the same worker process, or omit `cursor` to restart). Cross-request pagination on `wechat_core_messages` and `wechat_core_sessions` follows live snapshot order, so new messages or session reordering between separate requests may shift items across pages. On `wechat_core_search` with `compact=True`, duplicate `messages` is omitted in favor of `results`.

Pass `--core-only` (or `CHATVAULT_MCP_CORE_ONLY=1`) to `chatvault-mcp mcp` or `chatvault-mcp serve` to advertise only the 40 `wechat_core_*` tools without legacy aliases. Pass `--read-only` (`CHATVAULT_MCP_READ_ONLY=1`) for fail-closed `readOnlyHint=True` filtering (34 full / 27 core tools), or `--toolsets` (`CHATVAULT_MCP_TOOLSETS`) with atomic sets (`read`, `search`, `favorites`, `moments`, `recalls`, `media`, `outbound`, `admin`, `legacy`) or presets (`minimal`, `triage`/`default`, `social`, `ops`, `core`, `all`). Spotlighting (`--spotlighting` / `--no-spotlighting`, `--spotlighting-mode envelope|delimited`) frames untrusted chat content by default.

`--read-only` disables sending, exports, media derivation (`enrich_media="auto"` uses cached results), and changes to configuration or the delivery ledger. Pre-query sync, `refresh=True` and `wechat_core_recalls` may update only the local decrypted snapshot, sync state and recall archive (`recall-archive.sqlite`) to preserve withdrawn messages. Read-only demo tools write nothing.

- In read-only mode, `health.queue` and `operation_get` report expired `sending` leases as `unknown` with `inference_reason="lease_expired"` and `inference_persisted=false`. The queue also reports `inferred_unknown`. No attempts are recorded. If SQLite cannot safely read the WAL, `health.queue` returns `available=false` and a recovery hint instead of counts.
- `messages`, `threads`, `context` and session-scoped `search` return `session_found=false` and a recovery `hint` for missing or hidden sessions. Existing `excluded=true` flags remain visible. A known conversation can have an empty page.
- Without an event journal, `wechat_core_events` preserves the cursor and returns `available=false`, `reason="journal_not_configured"` and a `hint`.
- MCP marks top-level `wechat.core.error.v1` responses with `isError=true`. Drafts and pending approval remain normal results.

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

> **Privacy scope (fail-closed):** The bearer-authenticated loopback REST API enforces canonical `privacy_scope` (`PrivacyPolicy`) hide-lists (`excluded_contacts`, `excluded_groups`, `excluded_tags`) across query endpoints (returning `excluded: true` on directly queried hidden targets) and fails closed with HTTP `503` if privacy metadata is unreadable (`PrivacyMetadataError`).

- `GET /api/stats` — Total chats, messages, and contact statistics.
- `GET /api/chats?limit=100&offset=0&q=&is_group=&unread_only=false&since_time=` — Paged chat session list with optional text/group/unread/recency filters.
- `GET /api/sessions/resolve?q=<query>&limit=10` — Resolve fuzzy name, remark, alias, or wxid into ranked session candidates with ambiguity detection.
- `GET /api/chats/{username}/messages?limit=100&offset=0&since_id=0&order=asc&latest=false&compact=false&include_recalls=true&exclude_noise=false` — Conversation messages with optional in-place recall restoration and noise filtering (also accepts `type`, `since_time`, `until_time`, `sender`).
- `GET /api/chats/{username}/threads?since=0&until=&limit=20&max_messages=500&time_gap_seconds=300&exclude_noise=false&include_acks=true&max_messages_per_thread=20&max_snippet_chars=240&min_messages=1&sort_by=recency` — Reconstructed reply threads (`<refermsg>` + time-gap clustering).
- `GET /api/chats/{username}/context?server_id=&around_time=&before=10&after=10&compact=true&include_recalls=true` — Chronological context window around a `server_id` or timestamp anchor with optional in-place recall restoration (`include_recalls`).
- `GET /api/contacts?q=&limit=50&offset=0` — Local contacts directory search.
- `GET /api/search?q=<query>&limit=50` — Full-text message search (accepts `session`, `since_time`, `until_time`, `offset`, `type`, `sender`, and `compact`).
- `GET /api/dossier/{contact}?days=90&max_messages=100` — Offline pre-meeting person dossier (DMs, shared groups, Moments, shared media/files, recalls, Favorites, open loops).
- `GET /api/relationships?tag=&dormant_days=&min_messages=0&sort_by=recency&limit=50&between=&redact=false` — Local contact relationship signals and pairwise comparison.
- `GET /api/favorites?q=&type=&tag=&limit=20&offset=0` — List or search parsed Favorites (`favorite.db`, secrets/CDN keys stripped).
- `GET /api/unread?limit=20&preview_messages=2&compact=true` — Unread sessions summary with optional compact message previews.
- `GET /api/open-loops?days=14&limit=20&include_groups=true&session=` — Unanswered DMs, group `@mentions`, and open commitments.
- `GET /api/recalls?limit=20&offset=0&chatroom=&session=&since=0` — Preserved recalled messages from the local anti-recall archive.
- `GET /api/index/stats` — Private FTS5 trigram index counts and freshness.
- `GET /api/index/search?q=<query>&kind=&session=&mode=lexical&limit=20&offset=0` — Search indexed Favorites, Chats, Apple Vision OCR images, and Whisper voice transcripts (`q` required; `mode`: `lexical|semantic|hybrid`; `kind`: `favorite|chat|image_ocr|voice`).
- `POST /api/sync` — Trigger on-demand WAL checkpoint and decryption.

## MCP Resources & Prompts (Offline Capabilities)

To preserve a compact **50-tool** schema (or **40** with `--core-only`), multimodal index views and prompts remain exposed as native MCP Resources and Prompts:

- **Resources / Templates (5 static + 3 templates)**:
  - `wechat-core://health`
  - `wechat-core://favorites`
  - `wechat-core://index/stats`
  - `wechat-core://open-loops`
  - `wechat-core://events/{group}`
  - `wechat-core://dossier/{contact}`
  - `wechat-core://favorites/search/{query}`
  - `wechat-core://open-loops/{days}`
- **Prompts (4)**:
  - `pre_meeting_brief(contact, days=90)`
  - `search_multimodal_recall(query)`
  - `group_digest(group, limit=50)`
  - `open_loops_triage(days=14)`
- **CLI Commands** (global flags: `--version`, `-c`/`--config FILE`, `-v`/`--verbose`):
  - `chatvault-mcp setup [--client claude-desktop|cursor|claude-code|codex|antigravity|windsurf|openclaw] [--transport stdio|streamable-http] [--http-url URL] [--demo] [--demo-dir DIR] [--core-only] [--toolsets LIST] [--read-only] [--print] [--write] [--config-path FILE] [--verify] [-i/--interactive] [--outbound] [--outbound-url URL] [--outbound-mode ilink|stage|send] [--approval-mode non_allowlist|all|off] [-c FILE] [--json]` — guided onboarding checklist, verification, optional outbound bridge setup, and safe JSON config merge (`--write` supports JSON clients `claude-desktop`, `cursor`, `antigravity`, `windsurf`, `openclaw` with `.bak` backup; `codex` and `claude-code` use `--print`).
  - `chatvault-mcp demo [--dir DIR] [--reset] [--clean] [--json]` and `chatvault-mcp mcp --demo [--demo-dir DIR]` — create and serve an isolated synthetic sandbox with zero SIP changes or real data access.
  - `chatvault-mcp send-queue status --json` reports submitted, unknown and unbound work. `send-queue list --unbound [--limit N] [--json]` lists migration candidates without bodies. `send-queue bind KEY --account ACCOUNT --target TARGET` requires the configured account and exact target, removes earlier approval and places one local item in review. See [migration](REPLY.md#migrating-an-existing-ledger).
  - `chatvault-mcp doctor [-c FILE] [--db-dir DIR] [--json] [--strict]` — read-only environment, permission, key, window-sharing, snapshot, decoder, and send-scope diagnostic suite (`--strict` exits `1` only when `overall == "fail"`).
  - `chatvault-mcp keys [-m auto|lldb|vm] [-o FILE] [--db-dir DIR] [--pid PID] [--timeout SEC] [--image-keys-only] [--shadow-bootstrap] [--wechat-app APP] [--passphrase-file FILE | --passphrase-hex HEX] [--discover-external] [--import FILE] [--import-format auto|wxkey|wechat-cli|wcdb-key-tool|greenbubbles] [--save-passphrase] [--passphrase-store auto|keychain|file] [--clear-passphrase] [--json] [-c FILE]` — extract (macOS only: `lldb`, `vm`, `--shadow-bootstrap`), derive offline from passphrase (`--passphrase-file`), discover external BYOK sources, or import/verify SQLCipher and V2 `.dat` image keys. Linux and Windows have no built-in live extraction and require BYOK keys (`--import` / `--passphrase-file` / `--discover-external`) matching local databases.
    - A failed shadow run with no verified databases exits with status 1. The `diagnostic_code` field distinguishes `permission_denied`, `debugger_failed`, `timeout`, `no_databases`, `no_output`, `invalid_output`, `operation_failed` and `unverified`. Share only the code and software versions, never raw logs or key files. Keep system protections enabled. ZIP import and `wechat_core_imported_search` cover only exported messages and do not enable live sync.
  - `chatvault-mcp timeline [--db-dir DIR] [-c FILE] [--session-type all|dm|group] [--since TS] [--until TS] [-q TEXT] [--sender NAME] [--limit 50] [--order desc|asc] [--cursor CUR] [--redact] [--include-hidden] [--include-recalls/--no-include-recalls] [--exclude-noise] [--json]` — unified cross-session timeline with `PrivacyPolicy` filtering, in-place recall restoration, and optional redaction.
  - `chatvault-mcp threads SESSION [--since TS] [--until TS] [--limit 20] [--max-messages 500] [--time-gap 300] [--exclude-noise] [--no-acks] [--min-messages 1] [--sort recency|activity] [--db-dir DIR] [-c FILE] [--json]` — reconstruct deterministic `<refermsg>` + time-gap reply threads.
  - `chatvault-mcp crm [--dormant-days N] [--tag TAG] [--min-messages 0] [--sort-by recency|volume|dormant|shared_groups] [--between PAIR] [--limit 50] [--redact] [--db-dir DIR] [-c FILE] [--json]` — local contact relationship signals and pairwise comparison.
  - `chatvault-mcp open-loops [--days 14] [--limit 20] [--session ID] [--no-groups] [--db-dir DIR] [-c FILE] [--json]` — unanswered DMs, group `@mentions`, and open commitments.
  - `chatvault-mcp calls [--db-dir DIR] [-c FILE] [--days 30] [--since TS] [--until TS] [--missed/--all] [--session ID] [--limit 100] [--json]` — read-only local voice/video call records.
  - `chatvault-mcp calls --transcripts [--open ID] [--limit 100] [-c FILE] [--json]` — list or open saved assistant calls.
  - `chatvault-mcp calls --tasks [--done ID] [--limit 100] [-c FILE] [--json]` — list pending private call follow-ups or mark one done.
  - `chatvault-mcp call-assistant [--agent FILE] [--engine local|openai-live] [--live-voice NAME] [--route speaker|silent|loopback] [--mic-device NAME] [--speaker-volume N] [--capture-gain-db DB] [--capture-device DEV] [--playback-device DEV] [--list-devices] [--policy FILE] [--caller KEYS] [--disclosure TEXT] [--tts-voice NAME] [--brain-cmd CMD] [--whisper-model FILE] [--transcribe-cmd CMD] [--language zh] [--whisper-prompt TEXT] [--max-seconds N] [--idle-timeout SEC] [--vad-rms N] [--wait/--no-wait] [--wait-timeout SEC] [--switch-defaults/--no-switch-defaults] [--notify/--no-notify] [--log-transcript/--no-log-transcript] [--view] [--save-transcript/--no-save-transcript] [--json]` — [human-answered call screening on macOS](#call-assistant-on-macos).
  - `chatvault-mcp import-zip ZIP_PATH [--archive-db FILE] [--media-dir DIR] [--session-name NAME] [-c FILE] [--json]` — safely validate and import Desktop Chat 4.1.13+ merge-forward ZIP transcripts & attachments into SQLite + FTS5.
  - `chatvault-mcp report daily|favorites|portrait|style` (`--db-dir`, `-c`, `--session`, `--days`, `--limit`, `-o`/`--output`, `--redact`, `--include-hidden`, `--include-recalls`/`--no-include-recalls`, `--claims-file`, `--validate-evidence`, `--json`; `favorites` also accepts `-q`/`--type`/`--tag`; `style` accepts `--owner`/`--max-exemplars`) — generate offline HTML or JSON reports.
  - `chatvault-mcp export obsidian|html|csv|jsonl` (`--db-dir`, `-c`, `--session`, `--days`, `--since`, `--until`, `--limit`, `-o`/`--output`, `--redact`, `--include-hidden`, `--include-recalls`/`--no-include-recalls`, `--json`; `obsidian` also accepts `--tags`, `--copy-media`, `--incremental`, `--watermark-file`, `--with-media`, `--clippings`, `--all-favorites`) — private (`0600`/`0700`) exports.
  - `chatvault-mcp dossier <contact> [--days 90] [--max-messages 100] [--db-dir DIR] [-c FILE] [--json]`, `chatvault-mcp favorites [-q TEXT] [--type TYPE] [--tag TAG] [--limit 20] [--offset 0] [--db-dir DIR] [--json]`, `chatvault-mcp index [--favorites/--no-favorites] [--chats/--no-chats] [--images/--no-images] [--voice/--no-voice] [--files/--no-files] [--embed/--no-embed] [--embed-url URL] [--embed-model NAME] [--embed-provider auto|ollama|openai] [--embed-limit N] [--embed-force] [--limit 50] [--session ID] [--ocr auto|vision|tesseract] [--whisper-model FILE] [--transcribe-cmd CMD] [--stats] [--db-dir DIR] [--json]`, `chatvault-mcp resolve <query> [--limit 10] [--db-dir DIR] [-c FILE] [--json]`, `chatvault-mcp context <session> [--server-id ID | --around-time TS] [--before 10] [--after 10] [--raw] [--include-recalls/--no-include-recalls] [--db-dir DIR] [-c FILE] [--json]`, `chatvault-mcp find <query> [--kind KIND] [--session ID] [--since TS] [--until TS] [--sender NAME] [--compact] [--index-only] [--mode lexical|semantic|hybrid] [--semantic] [--embed-url URL] [--embed-model NAME] [--limit 20] [--db-dir DIR] [-c FILE] [--json]`.
    (All CLI commands are exposed via both `chatvault-mcp` and `popcornnn-chatvault-mcp`.)
  - `chatvault-mcp info [-c FILE] [--db-dir DIR] [--wxid WXID]` — show resolved config, active account, and discovered storage paths.
  - `chatvault-mcp sync [-f] [--refresh] [-w] [--scheduled] [--core-only] [--debounce-ms N] [--fallback-interval N] [--full-sync-interval N] [--triggers/--no-triggers] [--triggers-file FILE] [--status-file FILE] [--db-dir DIR] [-k FILE] [-o DIR] [-c FILE]` — checkpoint WAL and decrypt database shards (one-shot or continuous `kqueue`/polling watch).
  - `chatvault-mcp daemon install|status|uninstall` (macOS LaunchAgent) and `chatvault-mcp daemon task install|status|stop|uninstall [--label NAME] [-c FILE] [--json]` (Windows Task Scheduler; synthetic/CI-tested only).
  - `chatvault-mcp triggers check [--rules FILE] [--dry-run] [--backfill-seconds N] [--state-file FILE] [--db-dir DIR] [-c FILE] [--json]` — evaluate read-only watch trigger rules.
  - `chatvault-mcp decrypt DB_PATH OUTPUT_PATH -k KEY` — decrypt a single SQLCipher 4 database file.
  - `chatvault-mcp mcp [--transport stdio|streamable-http|sse] [--host HOST] [--port PORT] [--http-token-file FILE] [--insecure-no-auth] [--db-dir DIR] [-c FILE] [--core-only] [--toolsets LIST] [--read-only] [--spotlighting/--no-spotlighting] [--spotlighting-mode envelope|delimited] [--demo] [--demo-dir DIR]` — run the FastMCP server (`50` tools, `40` with `--core-only`, `34` with `--read-only`); HTTP and deprecated legacy SSE transports enforce loopback `Host`/`Origin` checks and Bearer auth by default.
  - `chatvault-mcp api [--host HOST] [--port PORT] [--db-dir DIR] [-c FILE]` — run the loopback FastAPI REST service (default `127.0.0.1:8300`).
  - `chatvault-mcp serve [--host HOST] [--port PORT] [--mcp-port PORT] [--mcp-transport sse|streamable-http] [--http-token-file FILE] [--insecure-no-auth] [--mode all|mcp|api] [--db-dir DIR] [--core-only] [--toolsets LIST] [--read-only] [--spotlighting/--no-spotlighting] [--spotlighting-mode envelope|delimited] [-c FILE]` — unified service runner (`--mode all` runs REST on `:8300` and secured FastMCP SSE on `:8301` or Streamable HTTP on `:8302/mcp`).
  - `chatvault-mcp recall [-i 2.0] [-a DIR] [--db-dir DIR] [-s ID] [--once] [-c FILE]` — run dual-signal anti-recall monitor (CLI `--interval` defaults to `2.0`s).
  - `chatvault-mcp upgrade [--check] [--json]` — check GitHub Releases and upgrade Homebrew / `uv` / `pipx` installations. (For outbound `send` and `reply` CLI options, see [REPLY.md](REPLY.md).)

### Call assistant on macOS

For the call agent, start with the [source install and device checks](CONFIG.md#call-agent).

Tested on real WeChat 4.2.2 calls: caller speech recognised; replies played through the speakers were clear on the caller's phone.

1. Install ffmpeg and one BlackHole 2ch loopback. For the default local engine, also install whisper.cpp with a local ggml model. Allow microphone access for the terminal if macOS asks. Use `chatvault-mcp call-assistant --list-devices` to check names.
2. For audible replies with `--route speaker`, use the built-in microphone and the system default speaker. Pause music, videos and other audio. System output goes to the transcription input during screening. The AI is audible in the room, and the physical mic also picks up room sounds.
3. Run this command with your caller label and model path. Verify the caller yourself and answer manually. The label is for policy checks and does not identify the actual caller. The assistant never operates the WeChat UI or hangs up the call.

```sh
chatvault-mcp call-assistant --route speaker --caller test --wait --tts-voice Tingting \
  --whisper-model "$HOME/.local/share/chatvault-mcp/models/ggml-large-v3-turbo-q5_0.bin"
```

- On macOS 14.2+ with CoreAudio process objects, speaker mode with `--wait` waits up to 120 seconds for WeChat to open its mic. It then switches only the default output and allows 12 seconds for WeChat to follow. Without `--wait`, answer first. New speech and uploads pause when the mic closes. A mic outage of 8 seconds during the first 30 seconds after switching defaults, or 1.5 seconds thereafter, ends screening with `ended_by_caller`. A change of mic process ends it immediately.
- If process objects are unavailable, only the local speaker route can use this fallback. `--wait` listens for audio on the existing capture route. Route call output to BlackHole manually for that mode, or use `--no-wait` after answering to let the assistant switch output. Automatic hang-up detection is unavailable in this fallback. Press Ctrl+C to stop.
- `--route speaker` uses the built-in speakers at `--speaker-volume 0.4` (above 0 through 1). Choose another speaker with `--playback-device`. The assistant sets BlackHole to full volume, applies `--capture-gain-db 32` (0–60 dB) and limits peaks before 16-bit conversion. The default speech threshold is `--vad-rms 350`. In local mode, wait for the assistant to finish speaking. Local mode discards audio during playback.
- While BlackHole is the default output, volume and mute keys affect BlackHole. The assistant keeps this loopback unmuted at full volume and restores its prior mute state on exit. The assistant restores routing and volumes on exit or at the next launch after a crash. It respects later speaker volume and output selections. Use `--no-switch-defaults` for manual routing.
- WeChat rejects ordinary duplex loopbacks and aggregate microphones. Only use `--route loopback` with apps that accept a second loopback as their mic. This local-only mode switches both defaults and has no WeChat process monitoring.
- Local mode removes private temporary audio files after use. Live audio stays in memory on the Mac. Plain output omits the transcript. `--json` includes it and `--log-transcript` prints it to stderr. The local notification includes the message unless you pass `--no-notify`.

#### Silent route (separate driver required)

Both engines default to `--route silent`, which requires a separate driver **not shipped with this package**. It supplies an input-only mic (`--mic-device "ChatVault Mic"`) and a separate output-only feed (`--playback-device "ChatVault Mic Feed"`). The assistant never falls back to speakers. CoreAudio process monitoring is required.

```sh
chatvault-mcp call-assistant --route silent --wait --caller test
```

Keep the Mac muted and answer manually. With `--wait`, sustained output from WeChat can trigger a tentative switch of both defaults while ringing. Short sounds may also trigger it. After nine quiet seconds without an answer, the settings are restored and waiting resumes within the original timeout. If already answered, switching starts immediately. Allow up to 50 seconds for WeChat to adopt both devices. GPT-Live may open a WebSocket while ringing, but sends no session start or audio before answer. Media waits for both devices to stabilize.

When the AI stops, capture stops and the Live connection closes. If the call continues, the assistant keeps the silent route until client audio stops. Hang up manually to restore the Mac devices. If monitoring fails, end the call before restarting the assistant to recover the saved settings.

#### Optional full-duplex conversation

[Install the Live extra and configure credentials](CONFIG.md#optional-gpt-live-call-assistant). Before starting, follow local rules for informing callers and obtaining consent. The speaker route is audible in the room. Pause other audio because the Live engine transmits the entire capture stream to OpenAI. With `store:false`, abuse-monitoring data may still be retained for up to 30 days.

```sh
chatvault-mcp call-assistant --engine openai-live --caller test --wait --live-voice bailin --max-seconds 240
```

- Only explicit `--engine openai-live` enables GPT-Live. Live requires CoreAudio process monitoring and a stable two-way route before starting a session. Audio activity is a proxy for a call and cannot identify the caller. Run it only for the intended call. It retries connection up to five times with four seconds per attempt. There is no automatic engine fallback.
- `--live-voice` defaults to `bailin`. The default greeting identifies the AI. The policy disclosure or `--disclosure` replaces the requested greeting. Spoken wording is model-generated. Keep `--brain-cmd`, `--tts-voice`, `--idle-timeout`, `--transcribe-cmd` and Whisper settings for local mode.
- Caller speech and silence continue during replies so the model can handle interruptions. Saying goodbye does not close the session. End the call or press Ctrl+C. The hard time limit includes connection setup after routing begins and excludes the initial wait for a caller. It defaults to 240 seconds unless the policy or `--max-seconds` sets it. A bounded shutdown collects final usage after media stops.
- `--json` includes the transcript, voice, duration, end reason, latest cumulative `usage`, `usage_finalized`, server reason and `estimated_cost_usd`. The estimate uses approximately US$0.05 per minute. Without final confirmation it also considers elapsed session time. The local notification uses caller words and urgency classification without another model request.

With [an owner-selected agent file](CONFIG.md#call-agent), GPT-Live can use public facts, take typed directions in the viewer and leave a local task. Each permission is independent. Directions use [Live instruction events](https://developers.openai.com/api/docs/guides/live-conversations). The service can accept a direction without saying it aloud.

#### View and reopen calls

Add `--view` to either engine to follow the conversation in your default browser. The assistant appears on the right. The local viewer uses a temporary private address on `127.0.0.1` and stops after serving the final page. Keep the tab open to read it. Viewing alone does not save a file.

Add `--save-transcript` to append text and metadata on this Mac during the call. Saving is off by default. [Configure a permanent preference or disable it for one call](CONFIG.md#local-call-transcripts). The CLI prints the saved ID (`transcript_id` with `--json`). Reopening uses the same viewer without accessing chat databases.

```sh
chatvault-mcp calls --transcripts --json
chatvault-mcp calls --transcripts --open ID
```

Replace `ID` with an ID from the list. The list includes metadata only. Adding `--json` to `--open ID` also prints both sides of the conversation.

**中文设置**　已在微信 Mac 版 4.2.2 真实通话中识别来电方语音。选择 `--route speaker` 后，回复由扬声器播放，经麦克风传给对方。安装一个 BlackHole 2ch 回环设备和 ffmpeg。本地引擎另需带模型的 whisper.cpp。暂停音乐等其他音频。外放模式使用内建麦克风，扬声器跟随系统默认输出。运行上面的命令后自行核对来电人并手动接听。外放时房间里的人能听到 AI，周围的声音也可能传给对方。微信不接受普通双向回环或聚合麦克风。默认静音模式 `--route silent` 需要另装尚未随包发布的驱动，响铃时可提前切换输入和输出，不会自动回退到扬声器。

支持进程监测时，外放模式下的 `--wait` 会等微信打开麦克风，再切换默认输出，最多等 12 秒确认微信跟随。切换后的前 30 秒容许麦克风断开 8 秒，之后容许 1.5 秒。断开期间暂停新语音和上传。仅本地外放模式支持旧系统回退。请先手动将通话输出设为 BlackHole 再等待声音，或接听后用 `--no-wait` 自动切换。旧系统无法检测挂断，按 Ctrl+C 停止。默认扬声器音量为 40%，通话中的音量键调节的是 BlackHole。退出或崩溃后下次启动时会恢复设置。默认不打印逐字稿，桌面通知含留言，可用 `--no-notify` 关闭。

默认引擎为 `local`。可选的 `--engine openai-live` 支持边听边说，默认音色为 `bailin`，时限 240 秒。请先按当地规定告知来电人并取得必要的同意。回环设备中的音频将传给 OpenAI，费用约每分钟 0.05 美元。即使设置了 `store:false`，滥用监测数据仍可能保留最多 30 天。GPT-Live 要求能监测到稳定的双向音频。音频活动无法核实来电身份。Ctrl+C 只能停止 AI，请手动挂断。静音模式会等通话音频结束再恢复设备。若监测中断，请挂断后重新启动助手恢复设置。

加 `--view` 可在默认浏览器实时查看双方对话，右侧为 AI。请勿分享本机临时网址。默认不保存逐字稿。加 `--save-transcript` 或设置 `CHATVAULT_SAVE_TRANSCRIPT=1` 后，文本和时间等信息只保存在本机，不保存音频。可用 `--no-save-transcript` 单次关闭。用 `chatvault-mcp calls --transcripts` 列出记录，加 `--open ID` 重看。

### Watch trigger delivery

With a new state file, the first check records the engine startup second and returns
`seeded: true`. Subsequent checks include that second. With `--backfill-seconds N`,
the first check starts immediately at the startup second minus N, inclusive.
The initial cutoff applies to newly discovered chats. The state file retains
each chat's cutoff across restarts, even when the chat is idle.

Each check scans oldest first, normally handling up to 40 new messages per chat
plus up to 40 due retries. It remembers completed messages over the latest 300
seconds to catch out-of-order arrivals. This window never extends the initial
backfill. Future timestamps are delivered normally but cannot advance the
window past the current clock. Invalid timestamps are skipped and counted in
`skipped_invalid`. If the clock moves backwards, future cooldowns expire and
each retry waits at most its current backoff interval from the new time.

Under storage pressure the engine closes the oldest complete seconds first, so very
late arrivals can be skipped. The engine reserves space for retries before
dispatch. When pending retries or an unfinished second prevent compaction
within 8 MiB, checks log a warning and return `deferred: true`. New rows
stay in the source for a later check while outstanding retries continue. If a
single second alone exceeds the limit, it cannot drain without more space.
A non-match or a message suppressed by cooldown is final, as in 0.9.0.

Delivery is **at least once** with bounded retries. Each successful action is
checkpointed atomically. If the process dies between delivery and the checkpoint,
one action can replay. Deduplicate webhook requests by `event_id`, which is stable
for the rule, chat and message. Each action gets up to eight attempts, including
the first. Subsequent checks retry after delays of 5, 10, 20, 40, 80, 160 and
320 seconds, even across restarts. The final attempt is due no sooner than
10 minutes and 35 seconds after the first. The eighth failure logs a warning and
appears in the JSON result as `outcome: "abandoned"` and an `abandoned` count.
Retries recheck privacy and matching rules. They do not repeat successful actions
or compete with new messages for the same batch limit. A deleted message,
hidden conversation or removed rule abandons its pending actions.

The engine remembers both server identity and shard-local identity (shard,
local ID and timestamp). A server acknowledgement does not retrigger a local
message. Pending actions follow the merged identity. Before acknowledgement,
copies in distinct shards with no server ID can trigger separately because local
IDs are not unique across shards.

Checks sharing a state file hold its lock through dispatch and checkpointing.
A slow loopback webhook delays the batch. The socket timeout is 5 seconds per
operation and other processes wait up to 15 seconds for the lock. There is no
wall-clock deadline for an entire batch.

When upgrading from 0.9.0, the engine honors `seen_keys` and treats the entire
old cursor second as completed because old and new rows within it cannot be
distinguished. Later seconds are scanned normally.

Corrupt or unknown state is renamed with a `.corrupt-<timestamp>` suffix.
Removing state while a watcher is running also resets its cutoff to the
current second. The engine logs a warning,
returns it in `warning` and restarts at the current second without backfill.
A dry run leaves the original file in place and sends nothing.
