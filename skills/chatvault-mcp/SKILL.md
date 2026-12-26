---
name: chatvault-mcp
description: Operate macOS Desktop Chat 4.x local history, timelines, pre-meeting dossiers, Favorites, multimodal search, ZIP archive imports, evidence reports, and MCP setup with ChatVault MCP (chatvault-mcp). Use when verifying permissions/SIP with doctor or demo, bootstrapping SQLCipher or V2 image keys, querying chats/contacts/Moments safely, or applying privacy hide-lists and PII/secret redaction.
---

# ChatVault MCP Agent Skill

On-device macOS Desktop Chat (4.0 / 4.1 / 4.2) history intelligence, SQLCipher decryption, and MCP workflow guide.
Install this skill (plus `chatvault-mcp-setup` for first-time interactive onboarding) via `npx skills add Popcornnnnnnnn/chatvault-mcp`.

> **First-time setup?** Use [chatvault-mcp-setup](../chatvault-mcp-setup/SKILL.md) to probe the host read-only and walk the user through key acquisition, client wiring, privacy hide-lists, and optional `iLink` / `wxsend` outbound options.

> **Availability (key bootstrap paths since v0.4.0, CLI renamed in v0.8.0):** `doctor`, `demo`, `setup`, `info`, `keys` (including `--image-keys-only`, `--shadow-bootstrap`, `--passphrase-file` / `--passphrase-hex`, `--discover-external`, and `--import` / `--import-path`), `sync`, `timeline`, `threads`, `crm`, `open-loops`, `calls`, `call-assistant` (macOS, human answers), `import-zip`, `report` (`daily`, `favorites`, `portrait`, `style`), `export` (`obsidian`, `html`, `csv`, `jsonl`), `mcp` (`40` core `wechat_core_*` / `50` total tools, `34` with `--read-only`, or composable `--toolsets`—MCP tool names remain unchanged for API compatibility—including `wechat_core_resolve_session`, `wechat_core_threads`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_relationships`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_import_zip`, and `wechat_core_imported_search`), `api`, `serve`, `dossier`, `favorites`, `index`, `find`, `resolve`, `context`, `recall`, `excluded_*` / `CHATVAULT_EXCLUDED_*` (legacy `WECHAT_EXCLUDED_*`) privacy hide-lists, `imported_archive_path` (`CHATVAULT_IMPORTED_ARCHIVE_PATH`), `OPUS_RAW_V1` (`libopus`) voice decode, and `live_sqlcipher_enabled` (`CHATVAULT_LIVE_SQLCIPHER`) are **active now**. Linux and Windows are not yet verified on real desktop clients and have no built-in live key extraction (BYOK only).

For `call-assistant --caller test --wait`, have the human verify the caller and answer manually. Pause music and other audio. Use one BlackHole 2ch loopback, the built-in speakers and a physical mic. The AI is audible in the room. WeChat rejects virtual microphones, so reserve `--route loopback` for other apps. Tested on real WeChat 4.2.2 calls: caller speech recognised; the reply route goes through speakers and mic. Caller-side sound quality has not been verified. Keep transcripts out of logs unless explicitly requested.

## 1. Cold-Start Verification (Active CLI)

Run read-only diagnostics before accessing any live Desktop Chat 4.x storage:

```bash
chatvault-mcp doctor --json
chatvault-mcp doctor --strict
```

`doctor` checks macOS Full Disk Access, SIP/LLDB readiness, `keys.json` permissions (`0600`), decrypted snapshots, media decoders (`pilk`, `libopus`, Apple Vision OCR, Whisper/STT), imported ZIP archive permissions (`0600`), outbound send guardrails, external BYOK key source presence, active privacy rule counts, and `SKILL.md` availability.

For a zero-risk, isolated synthetic workspace (no Full Disk Access, SIP changes, or personal data required):

```bash
chatvault-mcp demo --json
chatvault-mcp mcp --demo --core-only
chatvault-mcp setup --client claude-desktop --demo --write
```

## 2. Key Bootstrap & Sync

Choose the safest key acquisition path supported by the host:

- **Offline V2 image keys (active CLI, no SIP change required):**
  ```bash
  chatvault-mcp keys --image-keys-only
  ```
- **Discover or import existing BYOK keys/passphrases (active CLI):**
  ```bash
  chatvault-mcp keys --discover-external --json
  chatvault-mcp keys --import ~/.config/chatvault-mcp/imported-keys.json --import-format auto
  chatvault-mcp keys --passphrase-hex <64-hex-passphrase>
  ```
- **No-SIP shadow client bootstrap (active CLI):**
  ```bash
  chatvault-mcp keys --shadow-bootstrap --output ~/.config/chatvault-mcp/keys.json
  ```
- **Standard live extraction (active CLI when SIP debugging restrictions are relaxed):**
  ```bash
  chatvault-mcp keys --method auto --output ~/.config/chatvault-mcp/keys.json
  ```

Decrypt and checkpoint WAL updates into local snapshots (`~/.local/share/chatvault-mcp/decrypted/message/message_0.db`, `contact/contact.db`, `session/session.db`):

```bash
chatvault-mcp sync
chatvault-mcp sync --refresh   # also triggers Moments refresh when needed
```

## 3. Core Workflows

### Active Now (CLI & MCP)

| Workflow | Command / Tool | Purpose |
|---|---|---|
| **Timeline** | `chatvault-mcp timeline --limit 50 --order desc --redact` / `wechat_core_timeline` | Cross-session chronological query across DMs & groups with cursor pagination, hide-lists, and redaction |
| **Dossier** | `chatvault-mcp dossier "Alice" --days 90` | Offline pre-meeting brief (DMs, shared groups, Moments, media, recalls, Favorites, open loops) |
| **Favorites** | `chatvault-mcp favorites -q "roadmap" --tag work` | Query parsed `favorite.db` entries with CDN/auth query tokens stripped |
| **Unified Find** | `chatvault-mcp find "invoice"` | Search across chats, Favorites, Apple Vision OCR (`index --images`), and voice STT (`index --voice`) |
| **Live SQLCipher** | `chatvault_mcp.db.live_sqlcipher.LiveSQLCipherPool` (`live_sqlcipher_enabled`) | Staged read-only snapshot queries over live shards (`SELECT`/`WITH` only) |
| **ZIP Import** | `chatvault-mcp import-zip ./export.zip --json` / `wechat_core_import_zip` & `wechat_core_imported_search` | Safe, zero-SIP import and FTS5 search of Desktop Chat 4.1.13+ merge-forward ZIP transcripts & attachments |
| **Interactive Reports** | `chatvault-mcp report daily --redact -o report.html` (`daily`, `favorites`, `portrait`, `style`) | Zero-dependency interactive HTML / JSON reports with `PrivacyPolicy`, `--redact`, and `EvidenceValidator` |
| **Private Exporters** | `chatvault-mcp export obsidian --redact -o out` (`obsidian`, `html`, `csv`, `jsonl`) | Private (`0600`/`0700`) Obsidian Markdown, offline chat-bubble HTML, formula-safe CSV, and JSONL exports |
| **On-Demand Media & Draft Staging** | `wechat_core_image_derive(..., ocr=True)` / `wechat_core_audio_derive(..., transcribe=True)` / `wechat_core_send_text(..., draft_only=True)` | Inspect single cached images/voices via Vision OCR or Whisper without pre-indexing, and stage replies into the companion send bridge without sending (`CHATVAULT_MCP_CORE_ONLY=1` trims schemas to 40 core tools) |

See [references/workflows.md](references/workflows.md) for Python library snippets, full flag combinations, cursor pagination, MCP client setup, and troubleshooting.

## 4. Privacy Hide-List & `--redact`

`PrivacyPolicy` is wired across `Config`, `chatvault-mcp timeline`, `chatvault-mcp threads`, `chatvault-mcp crm`, `chatvault-mcp dossier`, `chatvault-mcp find`, `chatvault-mcp resolve`, `chatvault-mcp context`, `chatvault-mcp report`, `chatvault-mcp export`, `doctor`, REST `:8300` (fail-closed `503`), and MCP tools/resources/prompts (`wechat_core_resolve_session`, `wechat_core_threads`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_relationships`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_imported_search`, `wechat_core_sessions`, `wechat_core_messages`, `wechat_core_search`, `wechat_core_search_all`, `wechat_core_contacts`, `wechat_core_group_members`, `wechat_core_recalls`, `wechat_core_moments`, `wechat_core_events`, `wechat_core_media_status`, `wechat-core://dossier/{contact}`, `pre_meeting_brief`, `group_digest`, `open_loops_triage`, and count-only `wechat_core_health`):

- **Hide-list inputs** (`config.json` and env vars):
  - Config keys: `excluded_contacts`, `excluded_groups`, `excluded_tags`
  - Environment variables (comma-separated): `CHATVAULT_EXCLUDED_CONTACTS`, `CHATVAULT_EXCLUDED_GROUPS`, `CHATVAULT_EXCLUDED_TAGS` (with backward fallback to `WECHAT_EXCLUDED_*`)
- Matching is case-insensitive and whitespace-normalized across username, remark, nickname, alias, tags, and `Msg_<md5>` table hashes.
- Excluded sessions are skipped by default across MCP read tools and `timeline` (`--include-hidden` is CLI-only and never exposed to MCP agents).
- Redaction (`--redact` on `timeline` CLI / `wechat_core_timeline(..., redact=True)` / `redact_text` / `redact_message`) masks CN mobile and international phone numbers, emails, 18-digit CN IDs, 13–19 digit card/account runs (while sparing timestamps and UUIDs), API keys/tokens (`sk-`, `ghp_`, `gho_`, `AIza`, `AKIA`, `xoxb-`, `Bearer`), PEM private key blocks, SQLCipher hex key pragmas, and optionally URLs.

## 5. Strict Key-Hygiene & Safety Rules

1. **Never inspect or echo raw secrets:** Never print, quote, log, or paste `keys.json` contents, SQLCipher 64-hex keys, `x'<hex>'` pragmas, `CHATVAULT_IMAGE_AES_KEY` (or `WECHAT_IMAGE_AES_KEY`), or `api-token` into chat, markdown reports, or Git commits.
2. **Enforce owner-only permissions:** Keep `keys.json`, `api-token`, and decrypted `.db` files at `0600` inside `0700` directories; never relocate decrypted databases into repo workspaces or shared folders.
3. **Prefer non-invasive paths first:** Default to `doctor`, `--demo`, `--image-keys-only`, `--shadow-bootstrap`, `--import`, or `--passphrase-file` (`0600`) rather than instructing users to disable macOS SIP. Avoid passing secrets with `--passphrase-hex` on shared systems because command-line `argv` leaks into shell history and `ps`.
4. **Preserve outbound read-only defaults:** Never bypass `SendSafetyPolicy`, allowlists, or `send-queue` approvals; outbound sending requires explicit user authorization and adapter configuration.
5. **Verify before reporting:** Treat missing decrypted shards, un-wired CLI flags, or unverified media caches explicitly rather than guessing or claiming unrun checks passed.
