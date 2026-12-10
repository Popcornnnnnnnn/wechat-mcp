---
name: wechat-mcp-setup
description: Interactive AI-agent onboarding wizard for macOS WeChat MCP (wechat-mcp) and optional controlled outbound messaging (wechat-send-bridge / iLink Bot). Probes environment read-only first, then guides the user with plain-language multiple-choice options and explicit confirmation before editing configs.
---

# wechat-mcp-setup — Interactive Agent Onboarding Skill

Use this skill when a user asks you to install, set up, configure, verify, or connect `wechat-mcp` (and optionally `wechat-send-bridge`) on their Mac.

## Core Interaction Principles

1. **Match the user's language** (Chinese or English).
2. **Probe read-only first** before asking any question — never ask about things you can detect automatically.
3. **Present clear multiple-choice options** with `(Recommended)` and 1-line plain-language explanations (use your host agent's structured question UI if available; otherwise clean numbered choices `1 / 2 / 3`).
4. **Never expose bare jargon** without explaining what each option does (for example, always explain what `ilink`, `stage`, `send`, `non_allowlist`, and `--shadow-bootstrap` mean in practice).
5. **Confirm before writing** configs or touching data, and **pause cleanly** whenever macOS UI interaction is needed (Full Disk Access, shadow WeChat sign-in, or QR login).

---

## Phase 1: Read-Only Environment Probe (Zero Writes)

Run only non-mutating checks first:

```bash
command -v wechat-mcp && wechat-mcp --version || true
```

- **If `wechat-mcp` (`>= 0.5.0`) is installed**, inspect read-only diagnostics and setup recommendations:
  ```bash
  wechat-mcp doctor --json
  wechat-mcp setup --json
  ```
- **If missing or outdated**, also check package managers and installed WeChat version read-only:
  ```bash
  command -v brew uv python3 || true
  defaults read /Applications/WeChat.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || true
  ```

Summarize findings concisely in 3–5 bullets (WeChat version/series, Full Disk Access status, SIP/LLDB state, keys/snapshots/archive/BYOK availability, and detected MCP clients) without printing raw secrets or personal paths.

---

## Phase 2: Guided Multiple-Choice Questions

Ask **only** the questions still undecided after Phase 1:

### 1. Install or Upgrade Method *(only if missing or outdated)*
- **Homebrew (`brew install Popcornnnnnnnn/tap/wechat-mcp`) (Recommended)** — Bundles `pilk` voice decoding cleanly and supports `wechat-mcp upgrade`.
- **`uv tool` (`uv tool install popcornnn-wechat-mcp` from PyPI, or from a release wheel)** — Fast Python-isolated install (`~250 KB`). Release wheel example: `uv tool install https://github.com/Popcornnnnnnnn/wechat-mcp/releases/download/v0.7.0/popcornnn_wechat_mcp-0.7.0-py3-none-any.whl`.
- **Source checkout / `.venv`** — Use only if contributing to a local clone.

### 2. Target Mode
- **Read-Only WeChat History & Search (Recommended)** — Analyze chats, contacts, Moments, Favorites, dossiers, and anti-recall locally (`send` stays disabled).
- **30-Second Demo Sandbox** — Try every MCP tool on synthetic data (`wechat-mcp demo` / `--demo`) with zero permissions or real WeChat data.
- **Read + Controlled Outbound Messaging** — Also wire `wechat-send-bridge` for guarded sending or `iLink` Bot replies.

### 3. Data & Key Acquisition Path *(only if live history is chosen and not yet ready)*
Pick options based on Phase 1 diagnostics (never recommend disabling SIP as the first step):
- **Keys already present, snapshots missing** -> Run `wechat-mcp sync` (or `wechat-mcp daemon install` for continuous background incremental sync).
- **Database salt rotated / Page 1 HMAC mismatch in `wechat-mcp doctor`** -> Re-extract keys (`wechat-mcp keys --method vm` on SIP-relaxed WeChat 4.1 without restarting, `wechat-mcp keys`, or `wechat-mcp keys --shadow-bootstrap`), optionally adding `--save-passphrase` if the user opts in to automatic future salt-rotation self-heal (`keys --clear-passphrase` removes it anytime).
- **External BYOK keys detected (`external_byok_sources`)** -> Run `wechat-mcp keys --discover-external` / `wechat-mcp keys --import <file>` (no SIP change needed).
- **SIP enabled (standard macOS)** -> Offer:
  1. **Zero-SIP Shadow Bootstrap (Recommended for live DBs)** — `wechat-mcp keys --shadow-bootstrap` (creates a temporary local APFS shadow WeChat instance to derive keys cleanly without disabling SIP; add `--save-passphrase` optionally for auto-heal).
  2. **Zero-SIP Forward-ZIP Archive (No Full Disk Access / No Decrypt Needed)** — `wechat-mcp import-zip <export.zip>` imports exported WeChat 4.1.13+ merged ZIP transcripts immediately into local FTS5 SQLite.
  3. **Advanced: Relax SIP Debug Restrictions + LLDB** — Direct live attach (`DevToolsSecurity` + Recovery Mode SIP debug relax), then `wechat-mcp keys`.
- **SIP debugging relaxed + LLDB/VM ready** -> On a logged-in WeChat 4.1 session, run `wechat-mcp keys --method vm` (recovers live SQLCipher keys including XOR-masked WCDB 2.x `codec_ctx` without restarting WeChat) or `wechat-mcp keys --save-passphrase`, then `wechat-mcp sync` (and optionally `wechat-mcp daemon install`).

### 4. MCP Client & Tool Profile
- Show detected clients from `setup --json` (`claude-desktop`, `cursor`, `antigravity`, `claude-code`, `codex`) and highlight the user's active host client.
- Ask tool profile:
  1. **Core 38 Tools (`--core-only`) (Recommended)** — Clean, low-token `wechat_core_*` tool schemas without legacy aliases.
  2. **Full 48 Tools** — Includes 10 legacy compatibility aliases.

### 5. Privacy Hide-List *(Optional)*
- Ask whether the user wants to exclude specific sensitive contacts, group chats, or tags in `~/.config/wechat-mcp/config.json` (`excluded_contacts`, `excluded_groups`, `excluded_tags`) before exposing tools to the MCP client.

### 6. Controlled Outbound Mode *(ONLY if user chose Read + Outbound)*

Check WeChat version from Phase 1 (`recommendation.wechat_version` / `recommendation.wechat_series` in `setup --json`, or `wechat_app.details.version` in `doctor --json`):

- **If WeChat is `4.2+` (or unknown):**
  Explain clearly that macOS WeChat `4.2+` enables `NSWindowSharingNone` (blocking screenshot OCR and hiding Accessibility nodes) and enforces strict GUI automation checks that risk **forced re-login / logout**. Never recommend `wxsend` GUI driving or `WS_VERIFY_TARGET=off` on `4.2+`. Offer:
  1. **Official `ilink` Bot (Recommended for 4.2+)** — Connects Tencent's official 1:1 iLink/ClawBot gateway via QR scan (in your `wechat-send-bridge` repo checkout, run `python3 src/ilink.py qr-login --open`) and `BRIDGE_TRANSPORT=ilink`; never touches desktop WeChat UI.
  2. **Keep Read-Only** — Skip outbound bridge and configure read-only MCP now.

- **If WeChat is `4.0` / `4.1`:**
  Explain every `outbound-mode` choice plainly:
  1. **`stage` — Desktop Draft Only (Recommended for 4.0/4.1)** — Uses `wxsend` to verify the active chat header and paste your reply into the input box **without pressing Send**, leaving the final click to you.
  2. **`ilink` — Official 1:1 iLink Bot** — Official Bot API via QR login (`BRIDGE_TRANSPORT=ilink`); never touches your desktop window, ideal for mobile owner queries (`/unread`, `/open-loops`, `/summary`, `/find`, `/stats`, `/search`, `/dossier`, `/recalls`).
  3. **`send` — Direct Guarded Desktop Send** — Uses `wxsend` to send messages under allowlist, rate/quota, quiet-hours, dedupe, and approval guardrails.

- **Approval Guardrail (`approval-mode`):**
  1. **`non_allowlist` (Recommended)** — Targets on your allowlist (`filehelper` + `send_allowed_targets`) send/stage normally; any other target pauses in `send-queue` for human approval.
  2. **`all`** — Hold every outbound message for explicit manual review before delivery.
  3. **`off`** — Only allowlisted targets are permitted (all others are rejected outright without queueing).

---

## Phase 3: Confirm & Execute Safely

1. Summarize exact actions and files to modify (e.g. client JSON config, `~/.config/wechat-mcp/config.json` at `0600` with `.bak`), and wait for explicit user confirmation.
2. When human action is needed in macOS UI, pause cleanly and give exact steps:
   - **Full Disk Access**: System Settings -> Privacy & Security -> Full Disk Access -> enable terminal/IDE, then sign into WeChat 4.x once.
   - **iLink QR Login** (in `wechat-send-bridge`):
     ```bash
     ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/ilink.py qr-login --open
     BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/bridge.py
     ```
3. Prefer idempotent built-in CLI commands over hand-editing JSON:
   ```bash
   # Connect MCP client (use --demo if Demo Sandbox selected)
   wechat-mcp setup --client <client> --core-only --write   # or --print for codex / claude-code

   # Only if outbound bridge was chosen:
   wechat-mcp setup --outbound --outbound-url http://127.0.0.1:36060/send --outbound-mode <ilink|stage|send> --approval-mode <non_allowlist|all|off>
   ```

   *(Terminal fallback for users who prefer direct CLI prompts instead of agent flags: `wechat-mcp setup --interactive`, which is incompatible with `--json` / `--print`.)*

---

## Phase 4: Verify & Hand Off

1. Run read-only query verification (never printing message bodies or raw `wxid`s):
   ```bash
   wechat-mcp setup --verify --json
   ```
   *(Pass `--demo` if demo sandbox was configured.)*
2. If outbound bridge is configured, verify loopback connectivity and inspect queue/approval state strictly **read-only** (never auto-approve or auto-dispatch queued messages during setup verification):
   ```bash
   wechat-mcp send-queue bridge-status --json
   wechat-mcp send-queue list --json
   wechat-mcp send-queue bridge-approvals --json
   wechat-mcp send-queue ilink-senders --json
   ```
   **Operator-only interactive review (user runs in their own terminal, never auto-run by the agent):**
   ```bash
   wechat-mcp send-queue review   # human interactively reviews approvals & quarantined iLink senders
   ```
3. Remind the user to restart their MCP client (if needed) and provide 2 example queries they can run right away.

---

## Non-Negotiable Safety Rules

- **Never** print or log `keys.json` contents, SQLCipher hex keys, `bot_token`, `send_api_token`, `api-token`, raw `wxid`s, or private message content.
- **Never** bypass `SendSafetyPolicy`, allowlists, or `WS_VERIFY_TARGET` checks (`off`).
- Keep `~/.config/wechat-mcp/` secrets and configs `0600` inside `0700` dirs (`private_output`), never inside shared folders or Git repositories.
