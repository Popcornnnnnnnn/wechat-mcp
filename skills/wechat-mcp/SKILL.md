---
name: wechat-mcp
description: Operate macOS WeChat 4.x local history, timelines, pre-meeting dossiers, Favorites, multimodal search, ZIP archive imports, evidence reports, and MCP setup with wechat-mcp. Use when verifying permissions/SIP with doctor or demo, bootstrapping SQLCipher or V2 image keys, querying chats/contacts/Moments safely, or applying privacy hide-lists and PII/secret redaction.
---

# wechat-mcp Agent Skill

Local-first macOS WeChat (4.0 / 4.1 / 4.2) history intelligence, SQLCipher decryption, and MCP workflow guide.
Install this skill via `npx skills add Popcornnnnnnnn/wechat-mcp`.

> **Version availability:** `doctor`, `demo`, `setup`, `info`, `keys --image-keys-only`, `keys --method auto|lldb|vm`, `sync`, `mcp`, `api`, `serve`, `dossier`, `favorites`, `index`, `find`, and `recall` are active CLI/MCP commands in v0.2.3/v0.3.0. `TimelineReader`, `PrivacyPolicy` (`redact_text`, `redact_message`), and `LiveSQLCipherPool` are available now as Python library APIs; their CLI/config entrypoints (`wechat-mcp timeline`, `import-zip`, `report`, `keys --shadow-bootstrap`, `keys --import`, and automatic `WECHAT_EXCLUDED_*` / `--redact` CLI wiring) are scheduled for **v0.4.0** (verify with `wechat-mcp --help` on the installed build).

## 1. Cold-Start Verification (Active CLI)

Run read-only diagnostics before accessing any live WeChat storage:

```bash
wechat-mcp doctor --json
wechat-mcp doctor --strict
```

`doctor` checks macOS Full Disk Access, SIP/LLDB readiness, `keys.json` permissions (`0600`), decrypted snapshots, media decoders (`pilk`, Apple Vision OCR, Whisper/STT), and outbound send guardrails.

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
- **Standard live extraction (active CLI when SIP debugging restrictions are relaxed):**
  ```bash
  wechat-mcp keys --method auto --output ~/.config/wechat-mcp/keys.json
  ```
- **No-SIP shadow WeChat bootstrap & BYOK import (CLI wiring in v0.4.0):**
  ```bash
  wechat-mcp keys --shadow-bootstrap
  wechat-mcp keys --import ~/.config/wechat-mcp/imported-keys.json
  ```

Decrypt and checkpoint WAL updates into local snapshots (`~/.local/share/wechat-mcp/decrypted/message/message_0.db`, `contact/contact.db`, `session/session.db`):

```bash
wechat-mcp sync
wechat-mcp sync --refresh   # also triggers Moments refresh when needed
```

## 3. Core Workflows

### Active in v0.2.3/v0.3.0 (CLI & MCP)

| Workflow | Command | Purpose |
|---|---|---|
| **Dossier** | `wechat-mcp dossier "Alice" --days 90` | Offline pre-meeting brief (DMs, shared groups, Moments, media, recalls, Favorites, open loops) |
| **Favorites** | `wechat-mcp favorites -q "roadmap" --tag work` | Query parsed `favorite.db` entries with CDN/auth query tokens stripped |
| **Unified Find** | `wechat-mcp find "invoice"` | Search across chats, Favorites, Apple Vision OCR (`index --images`), and voice STT (`index --voice`) |

### Library Modules Now / CLI Entrypoints Wired in v0.4.0

| Workflow | Python Library API (Available Now) | Planned v0.4.0 CLI Entrypoint |
|---|---|---|
| **Timeline** | `wechat_mcp.db.timeline.TimelineReader(reader, privacy_policy=...)` | `wechat-mcp timeline --limit 50 --order desc --redact` |
| **ZIP Import** | — (v0.4.0 feature branch) | `wechat-mcp import-zip ./export.zip` |
| **Report** | — (v0.4.0 feature branch) | `wechat-mcp report --redact` |
| **Live SQLCipher** | `wechat_mcp.db.live_sqlcipher.LiveSQLCipherPool(db_dir, keys_map)` | Staged read-only snapshot queries over live shards |

See [references/workflows.md](references/workflows.md) for Python library snippets, full flag combinations, cursor pagination, MCP client setup, and troubleshooting.

## 4. Privacy Hide-List & `--redact`

`wechat_mcp.privacy.PrivacyPolicy` (`from_env_and_config`), `redact_text`, and `redact_message` are implemented in the Python library now; automatic CLI/MCP `config.json` and `--redact` flag wiring lands in **v0.4.0**:

- **Hide-list inputs** (`PrivacyPolicy.from_env_and_config`, and v0.4.0 `config.json` / env wiring):
  - Config keys: `excluded_contacts`, `excluded_groups`, `excluded_tags`
  - Environment variables (comma-separated): `WECHAT_EXCLUDED_CONTACTS`, `WECHAT_EXCLUDED_GROUPS`, `WECHAT_EXCLUDED_TAGS`
- Matching is case-insensitive and whitespace-normalized across username, remark, nickname, alias, tags, and `Msg_<md5>` table hashes.
- Excluded sessions are skipped by default (`include_hidden=False` in `TimelineReader`; `--include-hidden` in v0.4.0 CLI only when explicitly requested).
- Redaction (`redact_text` / `redact_message`, and `--redact` in v0.4.0 CLI) masks CN mobile and international phone numbers, emails, 18-digit CN IDs, 13–19 digit card/account runs (while sparing timestamps and UUIDs), API keys/tokens (`sk-`, `ghp_`, `gho_`, `AIza`, `AKIA`, `xoxb-`, `Bearer`), PEM private key blocks, SQLCipher hex key pragmas, and optionally URLs.

## 5. Strict Key-Hygiene & Safety Rules

1. **Never inspect or echo raw secrets:** Never print, quote, log, or paste `keys.json` contents, SQLCipher 64-hex keys, `x'<hex>'` pragmas, `WECHAT_IMAGE_AES_KEY`, or `api-token` into chat, markdown reports, or Git commits.
2. **Enforce owner-only permissions:** Keep `keys.json`, `api-token`, and decrypted `.db` files at `0600` inside `0700` directories; never relocate decrypted databases into repo workspaces or shared folders.
3. **Prefer non-invasive paths first:** Default to `doctor`, `--demo`, `--image-keys-only`, or v0.4.0 `--shadow-bootstrap` / `--import` rather than instructing users to disable macOS SIP.
4. **Preserve outbound read-only defaults:** Never bypass `SendSafetyPolicy`, allowlists, or `send-queue` approvals; outbound sending requires explicit user authorization and adapter configuration.
5. **Verify before reporting:** Treat missing decrypted shards, un-wired CLI flags, or unverified media caches explicitly rather than guessing or claiming unrun checks passed.
