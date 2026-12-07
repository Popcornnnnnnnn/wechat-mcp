---
name: wechat-mcp
description: Operate macOS WeChat 4.x local history, timelines, pre-meeting dossiers, Favorites, multimodal search, ZIP archive imports, evidence reports, and MCP setup with wechat-mcp. Use when verifying permissions/SIP with doctor or demo, bootstrapping SQLCipher or V2 image keys, querying chats/contacts/Moments safely, or applying privacy hide-lists and PII/secret redaction.
---

# wechat-mcp Agent Skill

Local-first macOS WeChat (4.0 / 4.1 / 4.2) history intelligence, SQLCipher decryption, and MCP workflow guide.
Install this skill via `npx skills add Popcornnnnnnnn/wechat-mcp`.

## 1. Cold-Start Verification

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

- **Offline V2 image keys (no SIP change required):**
  ```bash
  wechat-mcp keys --image-keys-only
  ```
- **No-SIP shadow WeChat bootstrap (stock SIP intact):**
  ```bash
  wechat-mcp keys --shadow-bootstrap
  ```
- **BYOK / existing key import:**
  ```bash
  wechat-mcp keys --import ~/.config/wechat-mcp/imported-keys.json
  ```
- **Standard live extraction (when SIP debugging restrictions are relaxed):**
  ```bash
  wechat-mcp keys --method auto --output ~/.config/wechat-mcp/keys.json
  ```

Decrypt and checkpoint WAL updates into local snapshots:

```bash
wechat-mcp sync
wechat-mcp sync --refresh   # also triggers Moments refresh when needed
```

## 3. Core Workflows

| Workflow | Command | Purpose |
|---|---|---|
| **Timeline** | `wechat-mcp timeline --limit 50 --order desc --redact` | Cross-session chronological feed (`all` \| `dm` \| `group`) with cursor pagination |
| **Dossier** | `wechat-mcp dossier "Alice" --days 90` | Offline pre-meeting brief (DMs, shared groups, Moments, media, recalls, Favorites, open loops) |
| **Favorites** | `wechat-mcp favorites -q "roadmap" --tag work` | Query parsed `favorite.db` entries with CDN/auth query tokens stripped |
| **Unified Find** | `wechat-mcp find "invoice"` | Search across chats, Favorites, Apple Vision OCR (`index --images`), and voice STT (`index --voice`) |
| **ZIP Import** | `wechat-mcp import-zip ./export.zip` | Ingest exported WeChat backup ZIP archives into isolated local storage |
| **Report** | `wechat-mcp report --redact` | Build structured evidence/summary reports with privacy filtering and redaction |

See [references/workflows.md](references/workflows.md) for full flag combinations, cursor pagination, MCP client configuration, and troubleshooting.

## 4. Privacy Hide-List & `--redact`

Protect sensitive conversations before surfacing history to an agent or report:

- **Hide-list configuration** in `~/.config/wechat-mcp/config.json` (`excluded_contacts`, `excluded_groups`, `excluded_tags`) or environment variables:
  - `WECHAT_EXCLUDED_CONTACTS` (comma-separated usernames, remarks, or nicknames)
  - `WECHAT_EXCLUDED_GROUPS` (comma-separated group IDs or display names)
  - `WECHAT_EXCLUDED_TAGS` (comma-separated tags)
- Matching is case-insensitive and whitespace-normalized across username, remark, nickname, and tags.
- Excluded sessions are skipped by default; pass `--include-hidden` only when the user explicitly requests hidden items.
- Pass `--redact` before sharing outputs or sending text to external LLMs. Redaction masks CN mobile and international phone numbers, emails, 18-digit CN IDs, 13–19 digit card/account runs (while sparing timestamps and UUIDs), API keys/tokens (`sk-`, `ghp_`, `gho_`, `AIza`, `AKIA`, `xoxb-`, `Bearer`), PEM private key blocks, SQLCipher hex key pragmas, and optionally URLs.

## 5. Strict Key-Hygiene & Safety Rules

1. **Never inspect or echo raw secrets:** Never print, quote, log, or paste `keys.json` contents, SQLCipher 64-hex keys, `x'<hex>'` pragmas, `WECHAT_IMAGE_AES_KEY`, or `api-token` into chat, markdown reports, or Git commits.
2. **Enforce owner-only permissions:** Keep `keys.json`, `api-token`, and decrypted `.db` files at `0600` inside `0700` directories; never relocate decrypted databases into repo workspaces or shared folders.
3. **Prefer non-invasive paths first:** Default to `doctor`, `--demo`, `--image-keys-only`, `--shadow-bootstrap`, or `--import` rather than instructing users to disable macOS SIP.
4. **Preserve outbound read-only defaults:** Never bypass `SendSafetyPolicy`, allowlists, or `send-queue` approvals; outbound sending requires explicit user authorization and adapter configuration.
5. **Verify before reporting:** Treat missing decrypted shards or unverified media caches explicitly rather than guessing or claiming unrun checks passed.
