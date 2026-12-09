<!-- mcp-name: io.github.Popcornnnnnnnn/wechat-mcp -->
# wechat-mcp

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python: >=3.10](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Platform: macOS | Windows (Phase 1)](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20(Phase%201)-lightgrey)](#windows-phase-1-support)
[![FastMCP Tools](https://img.shields.io/badge/FastMCP-48%20Tools-success)](https://modelcontextprotocol.io/)
[![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-1c1c1e)](https://linux.do/)

**English** | [简体中文](README_CN.md)

Unified WeChat 4.x **Model Context Protocol (MCP)** server, pure-Python **SQLCipher 4** decryptor, multi-shard query engine, REST API (`:8300`), and anti-recall watcher (`GPL-3.0-or-later`). **macOS (WeChat 4.0 / 4.1 / 4.2)** is the primary full-featured platform, with **Windows Phase 1** support (CI-tested on `windows-latest`) for BYOK decryption, queries, MCP, REST, `demo`, and outbound iLink bridging.

## Install with your AI agent

Skip reading docs or deciphering flags by hand — paste this one sentence into **Claude Code, Codex, Cursor, Antigravity, or any coding agent**, and let it inspect your Mac and walk you through clean options:

```text
Follow https://raw.githubusercontent.com/Popcornnnnnnnn/wechat-mcp/main/skills/wechat-mcp-setup/SKILL.md to inspect my Mac read-only and guide me step by step through setting up wechat-mcp with clear plain-language choices before making any changes.
```

You can also install the repository skills (`wechat-mcp-setup` for interactive onboarding, `wechat-mcp` for day-to-day workflows) via `npx skills add Popcornnnnnnnn/wechat-mcp`.

## Architecture

```mermaid
flowchart LR
    DB["WeChat 4.x Shards (WCDB SQLCipher 4 + WAL)"] -->|"Mach VM (4.0/4.1) · LLDB · Shadow · BYOK"| DEC["Pure-Python SQLCipher 4 + Multi-Shard Engine"]
    DEC -->|"TEMP VIEW UNION + zstd/zlib + privacy_scope"| SERV["CLI · FastMCP (38/48 Tools + SSE) · REST (:8300)"]
    DB -->|"kqueue (macOS) / polling"| WATCH["Continuous Sync (watch/daemon) + Pre-Query Auto-Sync + Anti-Recall"]
    WATCH --> SERV
```

## Key Features & Compatibility

- **Continuous incremental sync & key health auto-heal:** Foreground `kqueue` watcher (`sync --watch` with debounce and cross-process `flock`), built-in macOS LaunchAgent CLI (`daemon install|status|uninstall`), MCP pre-query auto-sync (`WECHAT_MCP_AUTO_SYNC`), fast per-DB Page 1 HMAC checks in `doctor`, and optional Keychain/`0600` `keys --save-passphrase` salt-rotation self-heal.
- **Pure-Python decryption:** AES-256-CBC + PBKDF2-HMAC-SHA512 with zero native C dependencies; non-blocking 3-tier WAL snapshots.
- **Multi-shard queries & media:** Cross-shard `ATTACH` / `TEMP VIEW` queries, `Name2Id` mapping, WCDB zstd/zlib decompression, SILK v3 & `OPUS_RAW_V1` → WAV audio, XOR/V1/V2 DAT → image, and bounded document/emoticon helpers.
- **48 FastMCP tools (or 38 `--core-only`) + REST API:** 38 standardized `wechat_core_*` tools (`wechat.core.v1` + PII redaction, including `wechat_core_resolve_session`, `wechat_core_context`, `wechat_core_unread`, `wechat_core_dossier`, `wechat_core_favorites`, `wechat_core_timeline`, `wechat_core_import_zip`, `wechat_core_imported_search`, bounded document text extraction via `wechat_core_media_export(extract_text=True)`, native MCP `ImageContent` via `wechat_core_image_derive(return_image=True)`, and on-demand Vision OCR / STT), optional `--core-only` / `WECHAT_MCP_CORE_ONLY=1` slim profile, 10 legacy aliases, `wechat-core://events/{group}` push, and FastAPI on `:8300` (`/api/open-loops`, `/api/unread`, `/api/recalls`, `/api/index/search?mode=hybrid`) enforcing unified fail-closed `privacy_scope` (returning HTTP `503` if privacy metadata is unreadable).
- **Open Loops, read-only watch triggers & hybrid semantic search:** Track unanswered DM questions, unaddressed group `@mentions`, and commitments with closure cues (`open-loops` CLI, `wechat-core://open-loops`, `open_loops_triage` prompt); evaluate read-only `notify` / loopback `webhook` / `archive_file` triggers during `sync --watch --triggers`; and combine SQLite FTS5 with pure-offline loopback Ollama/OpenAI embeddings (`index --files --embed` / `find --semantic` / `wechat_core_search_all(semantic=True)`).
- **Zero-SIP ZIP import, HTML reports & private exports:** Import WeChat 4.1.13+ merge-forward ZIP transcripts (`import-zip` / `wechat_core_import_zip`), generate zero-dependency interactive HTML reports (`report daily|favorites|portrait|style` with `EvidenceValidator`), and export privately (`export obsidian|html|csv|jsonl` at `0600`/`0700`) with `PrivacyPolicy` + `--redact` enforcement.
- **Cross-session timeline, fail-closed privacy & agent skill:** Unified chronological `timeline` CLI & `wechat_core_timeline` MCP tool; canonical fail-closed `privacy_scope` (`excluded_contacts` / `excluded_groups` / `excluded_tags`, `WECHAT_EXCLUDED_*`) enforced across MCP, REST (HTTP `503` on unreadable privacy metadata), `open-loops`, and CLI `find`; `--redact` PII/secret scrubbing; no-SIP `--shadow-bootstrap`; BYOK `--import` / `--discover-external`; and `npx skills add Popcornnnnnnnn/wechat-mcp`.
- **Pre-meeting dossier, Favorites & multimodal FTS5 search:** Offline `dossier` synthesis across DMs, shared groups, Moments, files, recalls, and open loops; parsed `favorites` (`favorite.db`); and incremental local FTS5 trigram indexing (`index --chats --images --voice --files` / `find`) using Apple Vision OCR, PDFKit/OOXML text extraction, and optional Whisper/custom STT.
- **Native MCP Resources & Prompts:** Read-only `wechat-core://dossier/{contact}`, `wechat-core://open-loops`, `wechat-core://open-loops/{days}`, `wechat-core://favorites`, `wechat-core://index/stats`, `wechat-core://health` resources plus `pre_meeting_brief`, `open_loops_triage`, `search_multimodal_recall`, and `group_digest` prompts.
- **Anti-recall & link summaries:** Dual-signal (`sysmsg` + vanished-body diff) recall archive plus a 4-stage group-link editorial pipeline.
- **Open-source send companion:** Guarded outbound sending (`send` / `send --stage` draft staging / `reply` / `send-queue` with `draft_only=True` support) pairs with [Popcornnnnnnnn/wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge) (`v0.3.0+`) for UI-verified desktop delivery (`wxsend` on 4.0/4.1) and official 1:1 `iLink / ClawBot` mobile owner assistant (`/unread`, `/open-loops`, `/summary`, `/find`, `/dossier`, `/recalls` on 4.2+).

### Feature Compatibility & Caveats (macOS WeChat 4.0 / 4.1 / 4.2)

| Feature | 4.0 | 4.1 | 4.2 | Requirements & Caveats |
| --- | --- | --- | --- | --- |
| **Chats, Contacts, Groups, Favorites, Dossier, Anti-recall** | Supported | Supported | Supported | Needs **Full Disk Access** and extracted SQLCipher 4 keys in `keys.json` (`wechat_mcp.crypto.decrypt`). |
| **Database key extraction (`keys`)** | Mach VM / LLDB / Shadow / BYOK | Mach VM / LLDB / Shadow / BYOK | LLDB / Shadow / BYOK | Stock signed WeChat uses **Hardened Runtime** (no `get-task-allow`), so macOS SIP blocks direct LLDB/`task_for_pid` attachment unless SIP debugging restrictions are relaxed. On WeChat 4.1 with SIP debugging relaxed, `keys --method vm` scans live WCDB 2.x 32-byte XOR-masked `codec_ctx` structs directly without restarting or re-logging in. On stock SIP-enabled Macs, use `keys --shadow-bootstrap` (no-SIP APFS shadow WeChat capture; note older pinned 4.1 builds may encounter WeChat's server version prompt during fresh shadow login), `keys --passphrase-hex`, or `keys --discover-external` / `keys --import` for BYOK sources (`wxkey`, `wechat-cli`, `wcdb-key-tool`, `greenbubbles`). |
| **Moments (`sns.db` + ISAAC-64 decrypt)** | If `sns.db` present | Verified (4.1.12) | Schema compatible | `sync --refresh` triggers **`Cmd+4`** via macOS Accessibility; `moments_cache_export` cache paths (`business/sns/bkg`, `cache/.../Sns/Video`) were verified on 4.1.12 and may differ on newer 4.2.x builds. |
| **Chat pictures (`image_derive` & Vision OCR)** | Auto (`V1` fixed key) | Auto (`V2` via `kvcomm`) | Auto (`V2` via `kvcomm`) | Local-only (must already be cached in WeChat). Plain/V1/XOR images decode automatically; 4.1/4.2 **V2 `.dat`** images now derive AES/XOR keys offline from local `kvcomm` metadata (`wechat-mcp keys --image-keys-only`), with `WECHAT_IMAGE_AES_KEY` as manual override. |
| **Chat voices (`audio_derive` & local STT)** | Supported | Supported | Supported | SILK v3 → WAV uses optional `popcornnn-wechat-mcp[media]` (`pilk`, bundled in Homebrew bottles from `v0.2.1+`; no prebuilt Windows wheel by default); WeChat 4.x `OPUS_RAW_V1` streams decode via system `libopus`. Voice indexing requires a local Whisper `ggml-*.bin` (`WECHAT_WHISPER_MODEL`) or custom `WECHAT_TRANSCRIBE_CMD`. |
| **Chat videos (`media_export`)** | Supported | Supported | Supported | Exports playable local `.mp4` files from `msg/video/` unchanged (`0600`). Videos must already be downloaded/opened in WeChat; `wechat-mcp index` does not auto-index video frames/audio yet. |
| **Outbound send & auto-reply (`send` / `reply` / `send-queue`)** | External adapter | External adapter | External adapter | **Read-only by default; guarded when enabled.** Sending requires an explicitly configured external adapter (e.g. [wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge)) and defaults to allowlist-only (`filehelper` + `WECHAT_SEND_ALLOWED_TARGETS`), groups blocked, XML blocked, ≤500 chars, atomic rate/quota limits (`10s`/target, `3s` global, `3/min`, `25/hr`, `120/day`), duplicate/broadcast dedupe, optional quiet hours & human approval queue (`send-queue`), and a 2-failure auto-pause circuit breaker. These safeguards reduce accidental spam/loops rather than guaranteeing account immunity; see [docs/REPLY.md](docs/REPLY.md). |

### Windows Phase 1 Support

macOS (WeChat 4.0 / 4.1 / 4.2) remains the primary full-featured platform. **Windows Phase 1** is CI-tested on `windows-latest` with explicit boundaries:

- **Supported today:** Pure-Python SQLCipher 4 decryption, BYOK key import (`keys --passphrase-hex` / `--import` / `--discover-external`), `Documents\xwechat_files` and Windows Registry path discovery, multi-shard query engine, REST API (`:8300`), FastMCP server, `demo` sandbox, and outbound iLink via [wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge).
- **Phase 1 caveats:**
  - **Key extraction:** Native Windows live key extraction (equivalent to macOS Mach VM / LLDB / Shadow Bootstrap) is planned for **Phase 2** — use BYOK key import (`keys --import` / `--passphrase-hex`) on Windows today.
  - **macOS-only features & optional codecs:** `daemon install` (LaunchAgent), `kqueue` event-driven watching (falls back to interruptible polling on Windows), and Apple Vision OCR are macOS-only; `pilk` SILK decoding (`popcornnn-wechat-mcp[media]`) has no prebuilt Windows wheel by default.

<details>
<summary><strong>Manual setup, CLI commands &amp; MCP client config (for agents or manual install)</strong></summary>

## Prerequisites & Install

1. Grant **Full Disk Access** to your terminal/IDE under **System Settings → Privacy & Security** so it can read `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/`.
2. Enable LLDB developer attachment (for `wechat-mcp keys`; note that stock Hardened Runtime WeChat binaries also require relaxed SIP debugging or a debug-signed binary copy to attach):
   ```bash
   sudo DevToolsSecurity -enable
   sudo dscl . append /Groups/_developer GroupMembership "$(whoami)"
   ```
3. Install with [Homebrew](https://brew.sh/) (recommended):
   ```bash
   brew install Popcornnnnnnnn/tap/wechat-mcp
   ```
   On Homebrew 7+, trust the formula once if prompted (`brew trust --formula popcornnnnnnnn/tap/wechat-mcp`). If `ghcr.io` bottle downloads are slow on your network, the ~250 KB `uv tool install` wheel below is much faster.
   Update anytime with:
   ```bash
   wechat-mcp upgrade
   ```
   Or install with `uv` / `pip` from PyPI (`popcornnn-wechat-mcp`), the GitHub Release wheel, or from source:
   ```bash
   uv tool install popcornnn-wechat-mcp   # or: uvx popcornnn-wechat-mcp mcp --demo
   pip install popcornnn-wechat-mcp
   # or directly from the GitHub Release wheel:
   uv tool install https://github.com/Popcornnnnnnnn/wechat-mcp/releases/download/v0.6.0/popcornnn_wechat_mcp-0.6.0-py3-none-any.whl
   # or from source:
   git clone https://github.com/Popcornnnnnnnn/wechat-mcp.git && cd wechat-mcp
   pip install .                # or: uv pip install -e ".[dev]"
   ```
   Both `wechat-mcp` and `popcornnn-wechat-mcp` CLI entrypoints are installed. Interactive CLI commands check GitHub Releases at most once every 24 hours (never during `mcp`/`serve` stdio or non-TTY runs); set `WECHAT_MCP_NO_UPDATE_CHECK=1` to disable.

## Quick Start

```bash
wechat-mcp doctor                                        # check Full Disk Access, SIP/LLDB, Page 1 HMAC keys, WeChat 4.2+ & bridge health
wechat-mcp setup --interactive                           # guided onboarding wizard + --verify + optional iLink bridge
wechat-mcp setup --verify                                # read-only readiness & query smoke verification
wechat-mcp setup --outbound --outbound-mode ilink        # configure safe localhost bridge (WeChat 4.2+ iLink Bot)
wechat-mcp setup --client claude-desktop --demo --write  # optional: try synthetic sandbox in 30s (zero SIP/data)
wechat-mcp setup --client claude-desktop --write         # connect Claude Desktop / Cursor / Codex / Antigravity
wechat-mcp info                                          # discover active account & storage paths
wechat-mcp keys --output ~/.config/wechat-mcp/keys.json  # extract SQLCipher + V2 image keys (add --save-passphrase to opt in to auto-heal)
wechat-mcp keys --method vm                              # live Mach VM scan (incl. 4.1 XOR-masked codec_ctx, no restart)
wechat-mcp keys --shadow-bootstrap                       # capture keys via no-SIP APFS shadow WeChat
wechat-mcp keys --discover-external                      # probe external BYOK key/passphrase files
wechat-mcp keys --import ./keys.json                     # verify & merge BYOK keys/passphrase
wechat-mcp keys --image-keys-only                        # derive V2 DAT image keys offline (no SIP change)
wechat-mcp sync                                          # checkpoint WAL & decrypt all shards
wechat-mcp sync --watch --core-only                      # continuous kqueue incremental sync for core DBs
wechat-mcp daemon install                                # install KeepAlive macOS LaunchAgent running sync --watch
wechat-mcp daemon status                                 # check LaunchAgent PID & last aggregate sync counts
wechat-mcp timeline --limit 50 --redact                  # cross-session chronological timeline
wechat-mcp import-zip ./wechat-export.zip --json         # import merge-forward ZIP into SQLite + FTS5
wechat-mcp report daily --days 7 --redact -o digest.html # zero-dep interactive HTML daily digest
wechat-mcp export obsidian --session wxid_alice -o vault # private Obsidian Markdown export (0600/0700)
wechat-mcp send filehelper "Draft note" --stage          # stage a draft into the input/approval flow without sending
wechat-mcp mcp --transport stdio                         # FastMCP stdio server (add --demo / --core-only)
wechat-mcp api                                           # REST API on http://127.0.0.1:8300
wechat-mcp recall --interval 2.0                         # real-time anti-recall watcher
wechat-mcp dossier "Alice"                               # offline pre-meeting contact dossier
wechat-mcp favorites -q "roadmap"                        # search parsed WeChat Favorites
wechat-mcp index --chats --images --files --embed     # build FTS5 + loopback vector index (incl. PDF/Office docs)
wechat-mcp find "reimbursement" --semantic               # offline hybrid RRF lexical + semantic search
wechat-mcp find "budget" --kind chat --index-only        # filter FTS5 index to indexed chat history
wechat-mcp open-loops --days 14                          # list unanswered DMs, @mentions & open commitments
wechat-mcp triggers check --dry-run                      # preview read-only watch trigger rules without mutating state
wechat-mcp serve --mode all --port 8300 --mcp-port 8301  # REST (:8300) + FastMCP SSE (:8301)
```

REST clients need a bearer token. See [REST authentication](docs/CONFIG.md#rest-authentication-and-private-files).

Minimal stdio MCP client entry (see [docs/CONFIG.md](docs/CONFIG.md) for full `env` options and client configs):

```json
{
  "mcpServers": {
    "wechat": { "command": "wechat-mcp", "args": ["mcp", "--transport", "stdio"] }
  }
}
```

</details>

## Documentation & License

- [FastMCP & REST Tool Reference](docs/TOOLS.md) — all 48 MCP tools, Resources & Prompts, SSE push, and REST endpoints
- [Configuration, Clients & Troubleshooting](docs/CONFIG.md) — `config.example.json`, env vars (including `WECHAT_MCP_AUTO_SYNC`, `WECHAT_MCP_AUTO_SYNC_INTERVAL`, `WECHAT_EXCLUDED_*`, `WECHAT_LIVE_SQLCIPHER`, Whisper/STT, and outbound guardrails), client snippets, and FAQ
- Continuous incremental sync: `wechat-mcp sync --watch` (supports `--core-only`, `--debounce-ms`, `--fallback-interval`, `--full-sync-interval`, `--status-file`), managed background `LaunchAgent` (`wechat-mcp daemon install|status|uninstall`), optional Keychain/0600 passphrase salt-rotation auto-heal (`keys --save-passphrase` / `--clear-passphrase`), per-DB Page 1 HMAC checks in `wechat-mcp doctor`, and MCP pre-query auto-sync (`WECHAT_MCP_AUTO_SYNC`, `WECHAT_MCP_AUTO_SYNC_INTERVAL`)
- Agent Skill: `npx skills add Popcornnnnnnnn/wechat-mcp` ([SKILL.md](skills/wechat-mcp/SKILL.md))
- [Auto-Reply & Outbound Guardrails](docs/REPLY.md) — rule pipeline, `SendSafetyPolicy` limits, circuit breaker, and `send-queue` approval CLI
- Licensed under [GPL-3.0-or-later](LICENSE)
- Community: [LINUX DO](https://linux.do/)
