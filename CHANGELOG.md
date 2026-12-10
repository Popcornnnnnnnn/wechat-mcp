# Changelog

All notable changes to `wechat-mcp` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **CI:** Pull requests and `main` run macOS tests on Python 3.10 and 3.13. Python 3.11 and 3.12 run daily. Lint and packaging run on Ubuntu. Tagged releases check the version, build, and publish without repeating the full pytest suite.
- **WeChat 4.2.1 read path:** Document a local read-only check of WeChat 4.2.1 build 270604. `doctor` passed, and Moments cache paths `business/sns/bkg` and `cache/.../Sns/Video` are still present.
- **4.2+ outbound default:** Document official iLink plus `send --stage` as the default send path. Desktop `wxsend` stays on 4.0/4.1.

## [0.7.0] - 2026-12-10

### Added
- **Windows Phase 1 portability & `windows-latest` CI:** Guarded POSIX-only calls and permissions, adopted SQLite URI file paths, added Windows `Documents\xwechat_files` and registry storage discovery, guarded optional `pilk` imports, and enabled `windows-latest` CI testing covering pure-Python SQLCipher 4 decryption, BYOK key import, multi-shard queries, REST API, MCP server, `demo`, and wheel smoke checks (#32, #33).
- **Cross-platform `platform/` seams & `crypto/kdf.py`:** Extracted `src/wechat_mcp/platform/` (`paths.py`, `fs.py`, `secrets.py`, `notifier.py`, `process.py`) and standalone `src/wechat_mcp/crypto/kdf.py`, cut reverse module dependencies, and added interruptible polling fallback when `kqueue` is unavailable (#33, #37).
- **macOS live verification skill & harness:** Added `.agents/skills/verify-wechat-mcp` with feature checklists and a live end-to-end verification harness aligned with `main` (#31, #36).

### Changed
- **Key management decomposition:** Decomposed `src/wechat_mcp/crypto/passphrase_keys.py` into `src/wechat_mcp/crypto/byok_import.py` and `src/wechat_mcp/platform/macos/shadow_bootstrap.py`, extracting the inline LLDB shadow script into lintable `src/wechat_mcp/platform/macos/lldb_shadow_script.py` (#35).
- **Documentation:** Updated `README.md` and `README_CN.md` with honest Windows Phase 1 support boundaries and caveats, fail-closed `privacy_scope` coverage, and corrected `popcornnn-wechat-mcp[media]` install extra naming.

### Security & Hardening
- **Unified fail-closed `privacy_scope` & concurrency lock hardening:** Consolidated canonical privacy metadata resolution and filtering into `src/wechat_mcp/privacy_scope.py` across MCP (including `group_digest`), REST (returning HTTP `503` on unreadable privacy metadata), `open-loops`, and CLI `find`; hardened concurrency locks across `MultimodalIndex`, `SenderResolver`, and `RecallArchive` (#34, #37).

### Fixed
- **P1 privacy, shard, config, and CLI/doctor fixes:** Guarded `moments_cache_export` with privacy filtering, fixed `TimelineReader` to read overflow shards, redacted `summary_api_key` in `Config.to_dict()` (`summary_api_key_configured` boolean), moved `find_wechat_pid` into `platform/process.py` (Windows-safe, returns `None` on Windows), fixed `popcornnn-wechat-mcp[media]` hints in `doctor`, and hardened sync, triggers, and shard edge cases (#32, #33, #37).
- **Recall watcher:** `sync --watch` waits the full `debounce_ms` instead of capping that sleep at 1 second, and recall scans skip databases whose file signature has not changed. `Tuple` is imported for those signature annotations so Ruff F821 passes (#39).

## [0.6.0] - 2026-12-09

### Added
- **Pure-offline loopback embeddings & RRF hybrid search:** Added stdlib-only `src/wechat_mcp/db/embeddings.py` supporting loopback-only (`127.0.0.1`, `localhost`, `[::1]`) Ollama (`/api/embed` + `/api/embeddings`) and OpenAI (`/v1/embeddings`) embedding servers with L2-normalized `float32` SQLite storage (`index_embeddings`), cosine search, Reciprocal Rank Fusion (`rrf_fuse`), and graceful lexical fallback, exposed via `wechat-mcp index --embed`, `find --mode/--semantic`, REST `/api/index/search?mode=`, and `wechat_core_search_all(semantic=True)` (#27).
- **Cross-session Open Loops tracker & triage workflow:** Added `OpenLoopsTracker` (`src/wechat_mcp/db/open_loops.py`) with WeChat 4.x `_4hex` container `self_wxid` normalization (`wxid_xxx_f1a6` -> `wxid_xxx`), tracking unanswered DM questions, unaddressed group `@mentions` (`<atuserlist>` and `@name`), and open commitments with closure suppression; exposed via `wechat-mcp open-loops`, `GET /api/open-loops`, `wechat-core://open-loops` / `wechat-core://open-loops/{days}` MCP resources, and the `open_loops_triage` prompt while preserving the exact 48/38 MCP tool count (#28, #29).
- **Config-driven read-only watch triggers:** Added `WatchTriggerEngine` (`src/wechat_mcp/watcher/triggers.py`) supporting keyword/regex/sender/session/`mentions_me` rules with cold-start cursor seeding, per-session cooldown/dedupe, strictly read-only `notify` / loopback `webhook` / `0600` `archive_file` / `log` actions, `wechat-mcp triggers check --dry-run`, and `wechat-mcp sync --watch --triggers` integration (#28, #29).
- **Document text extraction & native MCP `ImageContent`:** Wired `doc_parser.py` into `msg/file/` disk fallback, `wechat_core_media_export(extract_text=True)`, and `wechat-mcp index --files` (Apple PDFKit, OOXML, plain text); added bounded macOS `sips` resize/transcode and native MCP `[TextContent, ImageContent]` return via `wechat_core_image_derive(return_image=True, max_dimension=1280)` (preserving `structured_output=False` across Python 3.10–3.13 FastMCP) (#26).
- **REST parity & uniform `PrivacyPolicy`:** Added `GET /api/unread`, `GET /api/recalls` (supporting both `chatroom` and `session` filters without creating empty archive DBs, matching [wechat-send-bridge v0.3.0](https://github.com/Popcornnnnnnnn/wechat-send-bridge/releases/tag/v0.3.0) mobile commands), and enforced `PrivacyPolicy` consistently across all REST endpoints (#27, #28, #29).

### Hardening & Fixes
- Added `_is_valid_adhoc_signed_bundle()`, `inspect_shadow_bootstrap_risks()`, WeChat 4.2 OpenSSL/BoringSSL/SQLCipher `PKCS5_PBKDF2_HMAC` / `EVP_CipherInit_ex` / `sqlite3_key` / `sqlite3_key_v2` LLDB hooks, and shifted `codec_ctx` offset probing in `MachVMScanner.scan_codec_contexts()` (#26).
- Hardened `WatchTriggerEngine` against historical alert storms on newly discovered sessions, verified symlink checks before `archive_file` directory creation, cached `PrivacyPolicy` name indices in `wechat_core_search_all`, and unified `_build_api_meta_map` + `has_more` saturation handling on `/api/index/search` (#29).

## [0.5.1] - 2026-12-08

### Added
- Live Mach VM `codec_ctx` scanner (`MachVMScanner.scan_codec_contexts`) via pure-ctypes `mach_vm_region_recurse`, with self-contained 32-byte WCDB 2.x XOR-mask recovery from `keyspec` parity (`_recover_codec_key_candidates`) to extract live WeChat 4.1 keys without restarting or re-logging in (#24).

### Fixed
- Pure-Python macOS `UF_IMMUTABLE` (`uchg`) flag clearing (`_clear_immutable_flags`) before stale shadow-bundle removal, immediately after `ditto --noqtn`, and on error cleanup in `ShadowWeChatBootstrap.prepare_shadow_app`, plus redacted first-line `stderr` surfacing on `CalledProcessError` (#23).

### Changed
- Refreshed `README.md`, `README_CN.md`, and `skills/wechat-mcp-setup/SKILL.md` with live PyPI install commands (`popcornnn-wechat-mcp`), WeChat 4.1 `Mach VM` support, and top-level `v0.5.0` continuous sync, `--core-only`, draft staging, and key auto-heal highlights.

## [0.5.0] - 2026-12-08

### Added
- Continuous `kqueue` incremental sync daemon mode (`wechat-mcp sync --watch` supporting `--core-only`, `--debounce-ms`, `--fallback-interval`, `--full-sync-interval`, and aggregate `--status-file`), cross-process `flock` serialization, nanosecond `is_stale`, O(1) stat/inode shard & sender cache auto-invalidation, and MCP pre-query incremental auto-sync (`WECHAT_MCP_AUTO_SYNC`, `WECHAT_MCP_AUTO_SYNC_INTERVAL`) (#20).
- Fast read-only per-DB Page 1 HMAC health verification in `wechat-mcp doctor`, optional Keychain/0600 account passphrase storage with automatic single-DB salt-rotation self-heal during sync (`keys --save-passphrase` / `--clear-passphrase`), and built-in macOS LaunchAgent daemon management (`wechat-mcp daemon install|status|uninstall`) (#21).
- Standalone `skills/wechat-mcp-setup/SKILL.md` interactive onboarding skill, one-sentence agent setup prompts in README, `--interactive` plain-language outbound explanations, and WeChat `4.2+` GUI automation guard (#19).
- Outbound `iLink` bridge alignment and setup UX polish (#18).

### Security
- Enforced `/usr/bin/security -i` stdin-pipe passphrase writes (zero secret in process `argv`), isolated Keychain probes from sandboxed tests, symlink & NUL-byte guards on Page 1 HMAC health verification, and shared `cross_process_file_lock` across key extraction and auto-heal writes (#21).

## [0.4.1] - 2026-12-08

### Fixed
- Match the case-sensitive Official MCP Registry GitHub namespace (`io.github.Popcornnnnnnnn/wechat-mcp`) in `server.json` and the `README.md` `mcp-name` ownership marker so `mcp-publisher publish` passes PyPI package verification.

## [0.4.0] - 2026-12-08

### Added
- No-SIP shadow passphrase bootstrap (`wechat-mcp keys --shadow-bootstrap`), BYOK / external key discovery and import (`--discover-external`, `--import`, `--passphrase-file`, `--passphrase-hex`), LLDB mode/PBKDF hooks, cross-session `TimelineReader` (`wechat_core_timeline`), `LiveSQLCipherPool`, configurable `PrivacyPolicy` filtering/redaction across MCP/CLI/REST, and packaged `skills/wechat-mcp` agent skill (#10).
- Agent-UX formatting and resolution upgrades across MCP/API/CLI: compact message mode (`compact=True`), latest-first window (`latest=True`), fuzzy session resolution (`wechat_core_resolve_session`), chronological context anchoring (`wechat_core_context`), unread summary (`wechat_core_unread`), V2 image key `crashinfo` fallback, and zero-write recall scanning (#11, #13).
- Zero-SIP WeChat 4.1.13+ merge-forward ZIP importer (`wechat_core_import_zip`, `wechat_core_imported_search`), `OPUS_RAW_V1` voice decoding, rich XML/document/emoticon parsing, evidence verifier, zero-dependency HTML/CLI reports, style distillation, and private Obsidian/CSV exporters (#12).
- `WECHAT_MCP_CORE_ONLY` / `--core-only` toggle exposing the slim 38-tool `wechat_core_*` set (vs 48 tools with legacy aliases), `wechat-send-bridge` draft staging (`draft_only=True`) with symmetric `STAGED` ledger reconciliation and HTTP 202 approval handling, and on-demand single-item Apple Vision OCR (`wechat_core_image_derive(ocr=True)`) and local STT (`wechat_core_audio_derive(transcribe=True)`) (#15).

### Fixed
- Cold-start zero-write safety and clearer `doctor` reporting explaining V2 image key gaps instead of bare `not_found` (#14).
- Sender SQL pushdown, WeChat 4.2 LLDB key extraction hardening, `RecallArchive` latest scan sorting, and XML redaction / malformed-XML sanitization (#11, #13).

### Security
- Enforced `PrivacyPolicy` redaction/hide-list checks consistently across MCP/CLI/REST tools, stripped credentials/userinfo from extracted URLs, and hardened symlink and path-traversal checks across ZIP import and private exporters (#10, #12, #13).

## [0.3.0] - 2026-12-07

### Added
- Incremental FTS5 chat indexing CLI flag (`wechat-mcp index --chats [--session ID] [--limit N]`) and `--kind chat` filtering on `wechat-mcp find`, integrated with `wechat_core_search_all(include_index=True)` and `wechat-core://index/stats`.
- Lazy `ShardManager` `TEMP VIEW` creation (only materializing views on demand) and overflow attachment support beyond SQLite's 10-`ATTACH` cap for full multi-shard accounts (`list_all_chat_tables()`).
- Full-history fallback pagination in `search_messages` past the initial 500-row scan window across sharded tables.
- Incremental WAL frame replay in `decrypt_database` for faster re-sync on large databases, plus batched/cached Apple Vision OCR extraction.
- PyPI package rename to unclaimed `popcornnn-wechat-mcp` while preserving dual CLI scripts (`wechat-mcp` and `popcornnn-wechat-mcp`), MCP Registry manifest (`server.json`), and OIDC Trusted Publishing support in `.github/workflows/release.yml`.
- 4-Python (`3.10`–`3.13`) macOS CI matrix, Ruff lint gate, standalone sanitization verification, `CONTRIBUTING.md`, `SECURITY.md`, and issue/PR templates.

### Security
- SSRF and redirect validation (DNS/literal IP checks, private/loopback/link-local blocking) for Moments/Summary outbound HTTP fetches.
- Multi-frame `zstd` and `zlib`/`gzip` bounded streaming decompression to prevent memory-exhaustion bombs.
- Strict path, symlink, and NUL-byte traversal guards in `MediaManager`, safer `sudo` `keys.json` ownership handling, Mach VM alignment/deallocation hardening, and deterministic resource cleanup in `RecallArchive`, `EventJournal`, `kqueue` watchers, and FastAPI lifecycle.

## [0.2.3] - 2026-12-07

### Added
- Defense-in-depth outbound send guardrails (`SendSafetyPolicy` + atomic SQLite `OutboundLedger` claims in `BEGIN IMMEDIATE`): allowlist-first target enforcement, group & XML blocks, rate limits, sliding-window quotas, duplicate/broadcast dedupe, optional quiet hours with `ReplyEngine` jitter, auto-pause circuit breaker, and human approval queue (`wechat-mcp send-queue`).
- Companion open-source macOS UI bridge reference ([Popcornnnnnnnn/wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge)) with Vision OCR header verification and `flock` serialization.

## [0.2.2] - 2026-12-07

### Added
- Isolated synthetic sandbox (`wechat-mcp demo --dir ... --reset --clean --json`) and `wechat-mcp mcp --demo` mode with zero SIP or real data requirements.
- Guided onboarding checklist and MCP client configuration helper (`wechat-mcp setup`) supporting `claude-desktop`, `cursor`, `claude-code`, `codex`, and `antigravity` (`--print`, `--write` with `.bak` backup, `--demo`, `--core-only`).
- Blank-`HOME` end-to-end CLI and live FastMCP stdio JSON-RPC test suite (`tests/test_clean_env_e2e.py`) and macOS GitHub Actions CI workflow.
- LINUX DO community link in `README.md` and `README_CN.md`.

### Fixed
- Demo subpath symlink/path traversal guards, `--reset` directory safety, setup path resolution, and CI watcher debounce test stability.

## [0.2.1] - 2026-12-07

### Added
- Read-only diagnostic suite (`wechat-mcp doctor [--strict] [--json]`) checking WeChat.app, Full Disk Access, SIP/LLDB readiness, `keys.json`, decrypted snapshots, media decoders, multimodal index, and outbound send scope.
- Offline V2 `.dat` image AES/XOR key derivation from local `kvcomm` metadata (`wechat-mcp keys --image-keys-only`).
- macOS WeChat 4.0/4.1/4.2 compatibility matrix, media caveats, front AI-agent install prompt, and collapsible manual setup in `README.md` and `README_CN.md`.

### Fixed
- Safer atomic `keys.json` merge validation, `doctor` diagnostics, and media crypto error handling.

## [0.2.0] - 2026-12-07

### Added
- Pre-meeting person dossier (`wechat-mcp dossier`, `GET /api/dossier/{contact}`, `wechat-core://dossier/{contact}` resource, and `pre_meeting_brief` prompt) across DMs, shared groups, Moments, shared files, recalls, and Favorites.
- WeChat Favorites (`favorite.db`) parser (`wechat-mcp favorites`, `GET /api/favorites`, `wechat-core://favorites`, `wechat-core://favorites/search/{query}`).
- Private SQLite FTS5 trigram multimodal index (`wechat-mcp index`, `wechat-mcp find`, `GET /api/index/stats`, `GET /api/index/search`, `wechat-core://index/stats`, `search_multimodal_recall` and `group_digest` prompts, and `include_index` on `wechat_core_search_all`) with Apple Vision OCR (`/usr/bin/swift`) / Tesseract fallback and optional `whisper-cli` / custom command STT.
- Moments (`sns.db`) reader and ISAAC-64 media decryption (`wechat_core_moments*` tools).
- Local media availability inspection, unchanged export, SILK v3 to 16 kHz WAV decoding (`wechat-mcp[media]` / `pilk`), V1/V2/XOR `.dat` image derivation, and group member directory reads (`wechat_core_group_members`).
- Auto-reply pipeline (`wechat-mcp reply` with `OutboundLedger`, `RuleSet`, `ReplyEngine`, and `CommandTransport`) and hardened optional outbound HTTP send adapter (`wechat-mcp send` and `wechat_core_send_text`).

### Security
- Enforced `Authorization: Bearer` authentication on all REST endpoints (`:8300`) with owner-only `0600` `api-token`, `keys.json`, and exported private media files, plus configured snapshot fallback when live WeChat sources are unavailable.
- Added atomic outbound queue claims, self-`wxid` reply loop guards, URL token/CDN key stripping in Favorites, and single-pass Favorites / index schema hardening.

## [0.1.3] - 2026-11-30

### Fixed
- Skipped automatic recall archive initialization in the MCP server when no configuration is present.

## [0.1.2] - 2026-11-26

### Fixed
- Avoided creating a recall archive directory from the CLI when configuration is missing.

## [0.1.1] - 2026-11-23

### Added
- Daily GitHub Release update notification check (`WECHAT_MCP_NO_UPDATE_CHECK`, `WECHAT_MCP_CACHE_DIR`) and `wechat-mcp upgrade` command (`--check`, `--json`).
- Chinese `README_CN.md` documentation and extracted `docs/CONFIG.md` and `docs/TOOLS.md` reference guides.

## [0.1.0] - 2026-11-22

### Added
- Initial public release under GNU GPL-3.0-or-later (`LICENSE`).
- Pure-Python SQLCipher 4 decryptor (`AES-256-CBC` + `PBKDF2-HMAC-SHA512`), Mach VM / LLDB key capture, and non-blocking 3-tier WAL snapshot sync.
- Multi-shard SQLite `ATTACH` / `TEMP VIEW` query engine with per-shard `Name2Id` mapping and WCDB `zstd` / `zlib` decompression.
- FastMCP server (40 tools: 30 `wechat_core_*` + 10 legacy aliases) with `wechat.core.v1` envelopes, PII redaction, and `wechat-core://events/{group}` push subscriptions.
- FastAPI REST service (`:8300`), `kqueue` vnode file watcher with `EventJournal`, dual-signal anti-recall archive, 4-stage group link summary pipeline, and automated sanitization test suite.

[Unreleased]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Popcornnnnnnnn/wechat-mcp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Popcornnnnnnnn/wechat-mcp/releases/tag/v0.1.0
