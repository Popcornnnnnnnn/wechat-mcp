# ChatVault MCP

[简体中文](README.md) | **English**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python: >=3.10](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%2F%20Linux%20in%20testing-lightgrey)](#platform-and-version-support)
[![MCP tools 50/40](https://img.shields.io/badge/MCP%20tools-50%20%2F%2040-success)](docs/TOOLS.md)
[![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-1c1c1e)](https://linux.do/)

**Let your AI search, organise and summarise your own chat history.** ChatVault reads the local data of Desktop Chat 4.x on your computer and makes it available to Claude, Codex, Cursor and other AI tools.

- **Your data stays on your machine:** Decryption, indexing and search run locally, with no telemetry. The AI you connect sees what it looks up, so whether that leaves your machine depends on your model.
- **Read-only by default:** ChatVault never changes the chat client or its original data. Sending messages is something you turn on.
- **Built for macOS** (client 4.0 / 4.1 / 4.2). Windows and Linux are in testing: they have only been tested with synthetic data so far, and you need to supply your own database key.

Once it is set up, you can ask:

> - Which messages haven't I replied to today? Put the important ones first.
> - Who mentioned the expense report last month? Show me the exact words and the context.
> - I'm meeting Alice tomorrow. What have we discussed in the last three months, and what is still open?
> - This group had 300 messages today. Summarise the decisions and what I need to do.
> - What did they just recall? (Start the recall watcher beforehand.)

## Features

Features marked "opt-in" are off by default. The rest work once setup and the first sync are done.

### Chat history

| Feature | What it does |
| --- | --- |
| **Global search** | Search all direct and group chats, filtered by chat, time, sender and message type |
| **Semantic search** (opt-in) | Find messages by meaning, with embeddings from Ollama or a compatible service on your machine |
| **Context and reply threads** | Read the messages around a hit and rebuild group discussions from quoted replies |
| **Unread triage** | Summarise unread chats with a preview of recent messages |
| **Timeline** | See every chat in one chronological view |
| **Recalled messages** (opt-in) | With the watcher running beforehand, recalled messages are kept locally and shown in their original place in reads and exports |
| **Message cards** | Read transfers, red packets, mini programs, links, group announcements, pats and merged forwards |
| **Service accounts** (opt-in) | Read and search template cards such as payment and delivery notices, and article pushes |
| **ZIP import** | Import merged-forward ZIP files exported by the client and search them without a database key |

### Images, voice and files

| Feature | What it does |
| --- | --- |
| **Images** | Decode encrypted local images so that a vision-capable AI can look at them |
| **Text in images** | Extract text from screenshots and photos, and index it for search |
| **Voice to text** | Use transcripts the client already made, or transcribe with a local Whisper |
| **File contents** | Extract text from PDF, Office and text files |
| **Media export** | Export images, voice, video and files already cached on your machine |

### Moments, favorites and groups

| Feature | What it does |
| --- | --- |
| **Moments** | Browse and search cached posts, including shared links, Channels cards and places, and export photos and videos |
| **Moments interactions** (opt-in) | See likes and comments from your notifications |
| **Favorites** | Search saved messages, links, notes and chat records |
| **Group members** | See the owner and the member list |
| **Group signups** (opt-in) | Look up signup lists and who joined |
| **Friend requests** (opt-in) | Look up requests you received and sent |
| **Call records** | List voice and video calls, or only the missed ones |

### People and follow-ups

| Feature | What it does |
| --- | --- |
| **Contacts** | Find people by nickname, remark or ID, with candidates to choose from when names match |
| **Meeting brief** | Summarise direct chats, shared groups, Moments and favorites for one person |
| **Relationship signals** | See how often you talk, who has gone quiet and which groups you share, or compare two contacts |
| **Open loops** | Find unanswered direct messages, group mentions and promises not yet kept |

### Automation and export

| Feature | What it does |
| --- | --- |
| **Continuous sync** | Update incrementally in the background, optionally from sign-in |
| **Watch rules** (opt-in) | Show a notification, save a copy or call a local webhook when a new message matches a rule |
| **Reports** | Create offline HTML reports: daily digest, favorites, a person's portrait and messaging style |
| **Export** | Export to Obsidian, HTML, CSV or JSONL |
| **Sending** (opt-in) | Stage a draft for you to confirm, or send to allowlisted one-to-one chats through the official iLink Bot |
| **Auto-reply** (opt-in) | Reply by your own rules, with an allowlist, rate limits and a review queue |
| **Call assistant** (experimental) | Answer manually on macOS. Local and silent by default. Silent mode needs a separate driver not yet shipped. Select `--route speaker` for audible replies. Read both sides with `--view`. Saving is off by default. With `--save-transcript`, saved text stays on the Mac. Opt-in GPT-Live sends audio to OpenAI at about US$0.05/minute. With `store:false`, abuse monitoring may still retain data for up to 30 days. Follow local notice and consent rules. [Setup](docs/TOOLS.md#call-assistant-on-macos) |
| **Call agent** (opt-in) | The v0.9.2 release lacks this feature. [Try it from source](docs/CONFIG.md#call-agent). With GPT-Live, choose which facts to share, type a direction during a call or keep a local follow-up. Facts and directions go to OpenAI and may reach any caller. Follow-ups store a message excerpt even when transcript saving is off. |

### Privacy and integration

| Feature | What it does |
| --- | --- |
| **Hide list** | Hide contacts, groups or tags across reads, statistics and exports. If the settings cannot be read, access is refused |
| **Redaction** | Mask phone numbers, emails, ID numbers and links in the commands and tools that support it |
| **Read-only mode** | Expose only reading tools with `--read-only` |
| **Prompt-injection guard** | Mark chat content as untrusted data and hold suspicious cross-chat sends |
| **Multiple accounts** | Separate configuration, keys, sync and MCP server for each account |
| **MCP** | 50 tools by default, 40 in core mode, plus 8 resources and 4 prompts, over stdio, HTTP or SSE |
| **REST API** | For scripts and other programs, with token authentication |
| **Desktop workspace** (optional) | A separate bilingual macOS app for testing reply rules and viewing alerts |

See the [tool reference](docs/TOOLS.md) and [configuration guide](docs/CONFIG.md) for parameters and how to turn features on.

## Install

### Let your AI set it up (recommended)

Paste this into Claude Code, Codex, Cursor or Antigravity. It inspects your Mac read-only and asks before changing anything:

```text
Follow https://raw.githubusercontent.com/Popcornnnnnnnn/chatvault-mcp/main/skills/chatvault-mcp-setup/SKILL.md to inspect my Mac read-only and guide me step by step through setting up ChatVault MCP with clear plain-language choices before making any changes.
```

### Try the demo data first

No chat data or key needed:

```bash
uvx --from popcornnn-chatvault-mcp chatvault-mcp mcp --demo
```

### Install it yourself

```bash
brew install Popcornnnnnnnn/tap/chatvault-mcp
chatvault-mcp setup --interactive
```

`uv tool install popcornnn-chatvault-mcp` works too. Permissions, common commands and client configuration are in the collapsed section below.

### Agent Skills and plugins

- Skills: `npx skills add Popcornnnnnnnn/chatvault-mcp`
- Claude Code plugin: `claude plugin install chatvault-mcp --marketplace Popcornnnnnnnn/chatvault-mcp`
- Antigravity plugin (local clone): `agy plugin install ./plugins/chatvault-mcp`

<details>
<summary><strong>Manual install, quick-start commands, and minimal MCP config</strong></summary>

### Prerequisites and install

1. Grant **Full Disk Access** to your terminal or IDE in **System Settings > Privacy & Security** so it can read the local Desktop Chat 4.x container directory (see [docs/CONFIG.md](docs/CONFIG.md) for exact paths).
2. Enable LLDB developer attachment if using live key extraction:
   ```bash
   sudo DevToolsSecurity -enable
   sudo dscl . append /Groups/_developer GroupMembership "$(whoami)"
   ```
3. Install with Homebrew (recommended on macOS), `uv`, or `pip`:
   ```bash
   brew install Popcornnnnnnnn/tap/chatvault-mcp
   # or fast wheel install via uv / pip:
   uv tool install popcornnn-chatvault-mcp
   pip install popcornnn-chatvault-mcp
   # or sandbox trial with zero setup:
   uvx --from popcornnn-chatvault-mcp chatvault-mcp mcp --demo
   ```
   If Homebrew 6.0+ refuses the formula as untrusted, run `brew trust --formula popcornnnnnnnn/tap/chatvault-mcp` and retry.
   Update anytime with `chatvault-mcp upgrade`. Set `CHATVAULT_MCP_NO_UPDATE_CHECK=1` to disable daily interactive update checks.

### Core CLI commands

```bash
chatvault-mcp doctor                                           # check permissions, SIP/LLDB, Page 1 HMAC keys, and bridge health
chatvault-mcp setup --interactive                              # guided onboarding + --verify + optional iLink bridge
chatvault-mcp setup --client claude-desktop --write            # write JSON MCP config (Claude Desktop / Cursor / Antigravity / Windsurf / OpenClaw; use --print for Codex / Claude Code)
chatvault-mcp keys -m lldb -o ~/.config/chatvault-mcp/keys.json # 4.2+ non-sudo LLDB RW scan (or -m vm on 4.1, --shadow-bootstrap, --import)
chatvault-mcp keys --image-keys-only                           # offline V2 .dat image key derivation
chatvault-mcp sync --watch --core-only                         # continuous kqueue incremental sync
chatvault-mcp recall --interval 2.0                            # dual-signal anti-recall monitor and local archive
chatvault-mcp daemon install                                   # install KeepAlive macOS LaunchAgent
chatvault-mcp index --chats --images --files --embed           # build FTS5 + loopback vector index
chatvault-mcp find "reimbursement" --semantic                  # hybrid RRF lexical + semantic search
chatvault-mcp dossier "Alice"                                  # offline pre-meeting contact dossier
chatvault-mcp open-loops --days 14                             # unanswered DMs, @mentions, and open commitments
chatvault-mcp timeline --limit 50 --redact                     # cross-session timeline with PII redaction
chatvault-mcp import-zip ./chat-export.zip --json              # zero-SIP merge-forward ZIP import
chatvault-mcp report daily --days 7 --redact -o digest.html    # interactive offline HTML report
chatvault-mcp export obsidian --session wxid_alice -o vault    # private Obsidian Markdown export (0600/0700)
chatvault-mcp send filehelper "Draft note" --stage             # 4.2+ default: stage draft without pressing Send
chatvault-mcp companion session-counts --config source.json    # inode-pinned read-only session totals
chatvault-mcp maintenance diagnose                             # account-free startup and package check
chatvault-mcp maintenance isolation a.json b.json --strict     # verify disjoint multi-account storage paths
chatvault-mcp mcp --transport stdio --core-only                # FastMCP stdio server (40 core tools; omit --core-only for 50)
chatvault-mcp serve --mode all --port 8300 --mcp-port 8301     # REST API (:8300) + FastMCP SSE (:8301)
```

### Minimal MCP client config

```json
{
  "mcpServers": {
    "chatvault": { "command": "chatvault-mcp", "args": ["mcp", "--transport", "stdio", "--core-only"] }
  }
}
```

For REST bearer tokens, environment variables (`CHATVAULT_*` with legacy fallback), MCP API compatibility details, and per-client snippets, see [docs/CONFIG.md](docs/CONFIG.md).

</details>

## Platform and version support

**Desktop client 4.2.2 (270861) on macOS** — An existing setup can still read the database. First access from a fresh setup is [unverified](CONTRIBUTING.md#client-update-checks). The main window blocks screenshots, which does not affect database reads in the existing setup.

**Linux and Windows are not yet verified on a real desktop chat client, and neither has built-in live key extraction.** Both are in testing, and their automated tests use synthetic databases only. Signing into the desktop client on Linux or Windows does not create a key file or give ChatVault database keys; you must supply your own authorized matching key file or 32-byte passphrase (`keys --import` / `keys --passphrase-file` / `keys --discover-external`), or use `demo` / `import-zip`.

| Capability | macOS 4.0 | macOS 4.1 | macOS 4.2 | Windows (in testing, synthetic data only) | Linux (in testing, synthetic data only) |
| --- | --- | --- | --- | --- | --- |
| Decrypt, query, MCP, REST, `demo` | Supported | Supported | Supported (4.2.2 verification covers only database access with an existing setup) | Supported | Supported |
| Live key extraction (`vm` / `lldb` / `shadow`) | Supported | Supported | 4.2.2 unverified | Import your own key | Import your own key |
| Offline V2 `.dat` image keys (`kvcomm`) | V1 fixed key | Supported | Supported | Your own key or manual override | Your own key or manual override |
| Moments (`sns.db` + cache export) | If present | Verified (4.1.12) | Verified (4.2.1) | Read `sns.db` if present | Read `sns.db` if present |
| Real-time sync (`kqueue` / LaunchAgent) | Supported | Supported | Supported | Polling with optional Task Scheduler startup | Polling, no automatic startup yet |
| Apple Vision OCR / `pilk` SILK extra | Supported | Supported | Supported | No Vision OCR; no default `pilk` wheel | Tesseract OCR, optional `pilk` |
| Outbound send | `wxsend` / iLink | `wxsend` / iLink | iLink + `--stage` | iLink bridge | Not verified |

### Background sync on Windows

Tested with synthetic data only. Live desktop chat on Windows remains unverified. Set absolute paths for `db_dir`, `keys_file`, `decrypted_dir` and `runtime_dir` in the configuration.

Use a persistent Python installation with `pythonw.exe`. From a standard account, run
`chatvault-mcp daemon task install --config "C:\ChatVault\config.json"`.
The task starts immediately and at sign-in. A one-minute schedule restarts missing processes and ignores ticks while sync is running.
Use `daemon task status --json` for process state, `daemon task stop` to disable automatic starts, and repeat install to resume.
Use `daemon task uninstall` before changing configuration paths or removing Python. Add the same `--label` to each command for separate accounts.

## Not supported

- **Changing the chat client:** ChatVault does not inject code, patch the client or launch a second copy. Recalled messages therefore appear in ChatVault results, not in the client window.
- **Background sending to ordinary friends or groups:** The official iLink Bot covers one-to-one bot chats only.
- **Sending quoted replies or downloading originals from the server:** ChatVault only handles files already cached on your machine.
- **Bypassing system protection:** If the system or the client does not allow reading the key, leave that protection on. You can still import a ZIP or use the demo data.

## Multi-account isolation

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/multi-account-en-dark.svg">
  <img alt="ChatVault MCP dual-account and multi-account isolation" src="docs/assets/multi-account-en-light.svg">
</picture>

- **Full runtime separation**: Run separate config, `keys.json`, decrypted snapshot directory, LaunchAgent daemon, named MCP server instances (e.g. `chatvault`, `chatvault-b`), and optional iLink Bot bridge per running Desktop Chat 4.x account.
- **Fail-closed verification**: `chatvault-mcp maintenance isolation` blocks overlapping storage paths, and `chatvault-mcp companion session-counts` pins source device/inode identities and rejects crossed snapshots with `snapshot_mismatch`.
- **Zero GUI focus stealing**: Background sync uses `kqueue`, key extraction on 4.2+ uses non-sudo LLDB RW memory scanning, and dual-account sending uses official iLink Bots without UI clicks.

## Architecture

ChatVault syncs the client's encrypted databases into a decrypted copy on your machine, searches and indexes that copy, and serves the results over MCP, REST or the command line. Decryption uses a built-in pure-Python SQLCipher 4 implementation.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-en-dark.svg">
  <img alt="ChatVault MCP architecture" src="docs/assets/architecture-en-light.svg">
</picture>

## Documentation

| Topic | Guide |
| --- | --- |
| All 50/40 FastMCP tools, Resources, Prompts, Streamable HTTP, SSE, REST endpoints | [docs/TOOLS.md](docs/TOOLS.md) |
| Configuration, env vars, privacy scope, REST auth, client configs, FAQ | [docs/CONFIG.md](docs/CONFIG.md) |
| Outbound send, iLink, guardrails, `send-queue`, P1 operation receipts, queue migration | [docs/REPLY.md](docs/REPLY.md) |
| Multi-account profiles, Swift Companion, `session-counts`, Streamable HTTP | [docs/COMPANION.md](docs/COMPANION.md) |
| Optional bilingual macOS Desktop Workspace | [docs/DESKTOP.md](docs/DESKTOP.md) |
| Contacts, groups, Moments ZIP export, and synthetic social rehearsals | [docs/SOCIAL.md](docs/SOCIAL.md) |
| Scoped media search, resumable export jobs, and acquisition limits | [docs/MEDIA_JOBS.md](docs/MEDIA_JOBS.md) |
| Targeted message queries and offline action rehearsal | [docs/MESSAGE_ACTIONS.md](docs/MESSAGE_ACTIONS.md) |
| Maintenance CLI, storage isolation checks, cache cleanup, offline build kit | [docs/MAINTENANCE.md](docs/MAINTENANCE.md) |
| Capability roadmap (P0 to P7), multi-account boundaries, and live evidence log | [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PROGRESS.md](docs/PROGRESS.md) |
| Agent skill workflows (`npx skills add Popcornnnnnnnn/chatvault-mcp`) | [skills/chatvault-mcp/SKILL.md](skills/chatvault-mcp/SKILL.md) |

Licensed under [GPL-3.0-or-later](LICENSE). Community: [LINUX DO](https://linux.do/).
