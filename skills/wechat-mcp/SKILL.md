---
name: wechat-mcp
description: Operate macOS WeChat 4.x local history, timelines, pre-meeting dossiers, Favorites, multimodal search, ZIP archive imports, evidence reports, and MCP setup with wechat-mcp. Use when verifying permissions/SIP with doctor or demo, bootstrapping SQLCipher or V2 image keys, querying chats/contacts/Moments safely, or applying privacy hide-lists and PII/secret redaction.
---

# wechat-mcp Agent Skill

Local-first macOS WeChat (4.0 / 4.1 / 4.2) history intelligence, SQLCipher decryption, and MCP workflow guide.
Install this skill (plus `wechat-mcp-setup` for first-time interactive onboarding) via `npx skills add Popcornnnnnnnn/wechat-mcp`.

> **First-time setup?** Use [wechat-mcp-setup](../wechat-mcp-setup/SKILL.md) to probe the host read-only and walk the user through key acquisition, client wiring, privacy hide-lists, and optional `iLink` / `wxsend` outbound options.

> **Availability:** `doctor`, `demo`, `setup`, `info`, `keys` (including `--image-keys-only`, `--shadow-bootstrap`, `--passphrase-file` / `--passphrase-hex`, `--discover-external`, and `--import` / `--import-path`), `sync`, `timeline`, `import-zip`, `report` (`daily`, `favorites`, `portrait`, `style`), `export` (`obsidian`, `html`, `csv`, `jsonl`), `mcp` (`38` core `wechat_core_*` / `48` total tools including `wechat_core_resolve_session`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_import_zip`, and `wechat_core_imported_search`), `api`, `serve`, `dossier`, `favorites`, `index`, `find`, `resolve`, `context`, `recall`, `excluded_*` / `WECHAT_EXCLUDED_*` privacy hide-lists, `imported_archive_path` (`WECHAT_IMPORTED_ARCHIVE_PATH`), `OPUS_RAW_V1` (`libopus`) voice decode, and `live_sqlcipher_enabled` (`WECHAT_LIVE_SQLCIPHER`) are **active now**.

## 1. Cold-Start Verification (Active CLI)

Run read-only diagnostics before accessing any live WeChat storage:

```bash
wechat-mcp doctor --json
wechat-mcp doctor --strict
```

`doctor` checks macOS Full Disk Access, SIP/LLDB readiness, `keys.json` permissions (`0600`), decrypted snapshots, media decoders (`pilk`, `libopus`, Apple Vision OCR, Whisper/STT), imported ZIP archive permissions (`0600`), outbound send guardrails, external BYOK key source presence, active privacy rule counts, and `SKILL.md` availability.

For a zero-risk, isolated synthetic workspace (no Full Disk Access, SIP changes, or personal data required):

```bash
wechat-mcp demo --json
wechat-mcp mcp --demo --core-only
wechat-mcp setup --client claude-desktop --demo --write
```

## 2. Key Bootstrap & Sync

Choose the safest key acquisition path supported by the host:

- **Offline V2 image keys (active CLI, no SIP change required):**
  ```bash
  wechat-mcp keys --image-keys-only
  ```
- **Discover or import existing BYOK keys/passphrases (active CLI):**
  ```bash
  wechat-mcp keys --discover-external --json
  wechat-mcp keys --import ~/.config/wechat-mcp/imported-keys.json --import-format auto
  wechat-mcp keys --passphrase-hex <64-hex-passphrase>
  ```
- **No-SIP shadow WeChat bootstrap (active CLI):**
  ```bash
  wechat-mcp keys --shadow-bootstrap --output ~/.config/wechat-mcp/keys.json
  ```
- **Standard live extraction (active CLI when SIP debugging restrictions are relaxed):**
  ```bash
  wechat-mcp keys --method auto --output ~/.config/wechat-mcp/keys.json
  ```

Decrypt and checkpoint WAL updates into local snapshots (`~/.local/share/wechat-mcp/decrypted/message/message_0.db`, `contact/contact.db`, `session/session.db`):

```bash
wechat-mcp sync
wechat-mcp sync --refresh   # also triggers Moments refresh when needed
```

## 3. Core Workflows

### Active Now (CLI & MCP)

| Workflow | Command / Tool | Purpose |
|---|---|---|
| **Timeline** | `wechat-mcp timeline --limit 50 --order desc --redact` / `wechat_core_timeline` | Cross-session chronological query across DMs & groups with cursor pagination, hide-lists, and redaction |
| **Dossier** | `wechat-mcp dossier "Alice" --days 90` | Offline pre-meeting brief (DMs, shared groups, Moments, media, recalls, Favorites, open loops) |
| **Favorites** | `wechat-mcp favorites -q "roadmap" --tag work` | Query parsed `favorite.db` entries with CDN/auth query tokens stripped |
| **Unified Find** | `wechat-mcp find "invoice"` | Search across chats, Favorites, Apple Vision OCR (`index --images`), and voice STT (`index --voice`) |
| **Live SQLCipher** | `wechat_mcp.db.live_sqlcipher.LiveSQLCipherPool` (`live_sqlcipher_enabled`) | Staged read-only snapshot queries over live shards (`SELECT`/`WITH` only) |
| **ZIP Import** | `wechat-mcp import-zip ./export.zip --json` / `wechat_core_import_zip` & `wechat_core_imported_search` | Safe, zero-SIP import and FTS5 search of WeChat 4.1.13+ merge-forward ZIP transcripts & attachments |
| **Interactive Reports** | `wechat-mcp report daily\|favorites\|portrait\|style --redact -o report.html` | Zero-dependency interactive HTML / JSON reports with `PrivacyPolicy`, `--redact`, and `EvidenceValidator` |
| **Private Exporters** | `wechat-mcp export obsidian\|html\|csv\|jsonl --redact -o out` | Private (`0600`/`0700`) Obsidian Markdown, offline chat-bubble HTML, formula-safe CSV, and JSONL exports |
| **On-Demand Media & Draft Staging** | `wechat_core_image_derive(..., ocr=True)` / `wechat_core_audio_derive(..., transcribe=True)` / `wechat_core_send_text(..., draft_only=True)` | Inspect single cached images/voices via Vision OCR or Whisper without pre-indexing, and stage replies into `wechat-send-bridge` without sending (`WECHAT_MCP_CORE_ONLY=1` trims schemas to 38 core tools) |

See [references/workflows.md](references/workflows.md) for Python library snippets, full flag combinations, cursor pagination, MCP client setup, and troubleshooting.

## 4. Privacy Hide-List & `--redact`

`PrivacyPolicy` is wired across `Config`, `wechat-mcp timeline`, `wechat-mcp dossier`, `wechat-mcp find`, `wechat-mcp resolve`, `wechat-mcp context`, `wechat-mcp report`, `wechat-mcp export`, `doctor`, and MCP tools/resources/prompts (`wechat_core_resolve_session`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_imported_search`, `wechat_core_sessions`, `wechat_core_messages`, `wechat_core_search`, `wechat_core_search_all`, `wechat_core_contacts`, `wechat_core_group_members`, `wechat_core_recalls`, `wechat_core_moments*`, `wechat_core_events`, `wechat_core_media_*`, `wechat-core://dossier/{contact}`, `pre_meeting_brief`, `group_digest`, and count-only `wechat_core_health`):

- **Hide-list inputs** (`config.json` and env vars):
  - Config keys: `excluded_contacts`, `excluded_groups`, `excluded_tags`
  - Environment variables (comma-separated): `WECHAT_EXCLUDED_CONTACTS`, `WECHAT_EXCLUDED_GROUPS`, `WECHAT_EXCLUDED_TAGS`
- Matching is case-insensitive and whitespace-normalized across username, remark, nickname, alias, tags, and `Msg_<md5>` table hashes.
- Excluded sessions are skipped by default across MCP read tools and `timeline` (`--include-hidden` is CLI-only and never exposed to MCP agents).
- Redaction (`--redact` on `timeline` CLI / `wechat_core_timeline(..., redact=True)` / `redact_text` / `redact_message`) masks CN mobile and international phone numbers, emails, 18-digit CN IDs, 13–19 digit card/account runs (while sparing timestamps and UUIDs), API keys/tokens (`sk-`, `ghp_`, `gho_`, `AIza`, `AKIA`, `xoxb-`, `Bearer`), PEM private key blocks, SQLCipher hex key pragmas, and optionally URLs.

## 5. Strict Key-Hygiene & Safety Rules

1. **Never inspect or echo raw secrets:** Never print, quote, log, or paste `keys.json` contents, SQLCipher 64-hex keys, `x'<hex>'` pragmas, `WECHAT_IMAGE_AES_KEY`, or `api-token` into chat, markdown reports, or Git commits.
2. **Enforce owner-only permissions:** Keep `keys.json`, `api-token`, and decrypted `.db` files at `0600` inside `0700` directories; never relocate decrypted databases into repo workspaces or shared folders.
3. **Prefer non-invasive paths first:** Default to `doctor`, `--demo`, `--image-keys-only`, `--shadow-bootstrap`, `--import`, or `--passphrase-file` (`0600`) rather than instructing users to disable macOS SIP. Avoid passing secrets with `--passphrase-hex` on shared systems because command-line `argv` leaks into shell history and `ps`.
4. **Preserve outbound read-only defaults:** Never bypass `SendSafetyPolicy`, allowlists, or `send-queue` approvals; outbound sending requires explicit user authorization and adapter configuration.
5. **Verify before reporting:** Treat missing decrypted shards, un-wired CLI flags, or unverified media caches explicitly rather than guessing or claiming unrun checks passed.
