# wechat-mcp Reference Workflows

Detailed operational guide for `wechat-mcp` active CLI commands, Python library APIs, v0.4.0 CLI/config integration, MCP integration, and diagnostics.

## Installation & Upgrades

```bash
# Homebrew (recommended on macOS)
brew install Popcornnnnnnnn/tap/wechat-mcp
wechat-mcp upgrade

# Or uv tool install from wheel
uv tool install wechat-mcp

# Agent Skill installation
npx skills add Popcornnnnnnnn/wechat-mcp
```

## Cold-Start Checklist (Active CLI in v0.2.3/v0.3.0)

1. **Diagnose environment:**
   ```bash
   wechat-mcp doctor --json
   ```
   Verify:
   - `full_disk_access`: Terminal/IDE can read `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/`.
   - `keys_file`: `~/.config/wechat-mcp/keys.json` exists with `0600` permissions (or offline V2 image keys are derivable).
   - `decrypted_snapshots`: `~/.local/share/wechat-mcp/decrypted/` contains decrypted shards such as `decrypted/message/message_0.db`, `decrypted/contact/contact.db`, and `decrypted/session/session.db`.
2. **Safe dry-run with synthetic sandbox:**
   ```bash
   wechat-mcp demo --json
   wechat-mcp dossier wxid_alice --db-dir ~/.local/share/wechat-mcp/demo/decrypted
   wechat-mcp find "Coffee" --db-dir ~/.local/share/wechat-mcp/demo/decrypted
   ```
   Clean up sandbox anytime with `wechat-mcp demo --clean`.

## Key Bootstrap Modes

- **Offline V2 image key derivation** (active CLI, zero process attachment):
  ```bash
  wechat-mcp keys --image-keys-only --output ~/.config/wechat-mcp/keys.json
  ```
- **Direct LLDB / Mach VM capture** (active CLI; requires DevToolsSecurity + relaxed SIP debugging):
  ```bash
  wechat-mcp keys --method lldb --timeout 180
  ```
- **Shadow bootstrap** (CLI flag wired in v0.4.0; no-SIP debug-signed shadow WeChat copy for key capture):
  ```bash
  wechat-mcp keys --shadow-bootstrap --output ~/.config/wechat-mcp/keys.json
  ```
- **Import BYOK / backup keys** (CLI flag wired in v0.4.0; passphrase or pre-exported key file):
  ```bash
  wechat-mcp keys --import /path/to/exported-keys.json --output ~/.config/wechat-mcp/keys.json
  ```

After acquiring keys, materialize decrypted SQLite snapshots:

```bash
wechat-mcp sync
```

## Active Query Commands (v0.2.3/v0.3.0 CLI)

### Person Dossier (`dossier`)

Compile an offline pre-meeting contact dossier across DMs, shared groups, Moments, media/files, recalls, Favorites, and open-loop questions/commitments:

```bash
wechat-mcp dossier "Alice" --days 90 --max-messages 100
wechat-mcp dossier wxid_alice --json
```

### Favorites & Multimodal Search (`favorites`, `index`, `find`)

```bash
wechat-mcp favorites -q "architecture" --type link --tag work --limit 20
wechat-mcp index --favorites --images --ocr vision
wechat-mcp index --voice --whisper-model /path/to/ggml-base.bin
wechat-mcp find "invoice" --kind image_ocr --limit 20 --json
```

## Python Library APIs (Available Now) & v0.4.0 CLI Entrypoints

> Note: `TimelineReader`, `PrivacyPolicy` (`redact_text`, `redact_message`), and `LiveSQLCipherPool` are available directly via Python imports now. The corresponding CLI subcommands (`timeline`, `import-zip`, `report`) and automatic `config.json` / `WECHAT_EXCLUDED_*` CLI/MCP wiring are planned for **v0.4.0**.

### Cross-Session Timeline (`TimelineReader` / v0.4.0 `wechat-mcp timeline`)

Python library usage (available now):

```python
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.db.timeline import TimelineReader
from wechat_mcp.privacy import PrivacyPolicy

policy = PrivacyPolicy.from_env_and_config(
    {"excluded_groups": ["Private Ops"], "excluded_tags": ["medical"]}
)
tl = TimelineReader(HistoryReader("~/.local/share/wechat-mcp/decrypted"), privacy_policy=policy)
page = tl.query_timeline(since=1700000000, limit=50, order="desc", session_type="all", redact=True)
```

Planned v0.4.0 CLI usage:

```bash
wechat-mcp timeline --since 1700000000 --until 1790000000 --type all --order desc --limit 100 --redact --json
wechat-mcp timeline --type group --sender "Alice" --cursor "<next_cursor>" --json
wechat-mcp timeline --include-hidden --redact   # explicit override to include hide-listed chats
```

### Read-Only Live SQLCipher Snapshots (`LiveSQLCipherPool`)

```python
from wechat_mcp.db.live_sqlcipher import LiveSQLCipherPool

with LiveSQLCipherPool(db_dir, keys_map) as pool:
    rows = pool.query("message/message_0.db", "SELECT COUNT(*) AS n FROM Name2Id")
```

`LiveSQLCipherPool` stages isolated `0o700`/`0o600` snapshots of `.db`, `-wal`, and `-shm`, refreshes automatically on `(mtime_ns, size)` changes, requires 64-hex keys, and enforces strict read-only `SELECT`/`WITH` queries.

### ZIP Archive Import & Evidence Reports (v0.4.0 CLI)

Planned v0.4.0 CLI commands:

```bash
wechat-mcp import-zip ./wechat-export.zip --json
wechat-mcp report --since 1700000000 --redact --output ./summary-report.md
```

Always pass `--redact` when generating shareable evidence or summary reports.

## Privacy Policy Configuration

Use `PrivacyPolicy.from_env_and_config(config_dict, env)` in Python now (automatic loading from `config.json` in `Config` / CLI / MCP lands in **v0.4.0**):

```json
{
  "excluded_contacts": ["wxid_bob", "Confidential Alias"],
  "excluded_groups": ["demo_team@chatroom", "Private Ops"],
  "excluded_tags": ["personal", "medical"]
}
```

Or pass comma-separated environment variables:

```bash
export WECHAT_EXCLUDED_CONTACTS="wxid_bob,Confidential Alias"
export WECHAT_EXCLUDED_GROUPS="demo_team@chatroom,Private Ops"
export WECHAT_EXCLUDED_TAGS="personal,medical"
```

### Redaction Guarantees

`redact_text` / `redact_message` (and v0.4.0 `--redact`) removes:
- CN mobile (`+86 138...`, `0086138...`, `13812345678`) and international phone numbers (`+1-...`, `+44 ...`, `(415) ...`)
- Email addresses (including sentence-final punctuation like `bob@example.com.`, while preserving WeChat `@chatroom` and `@im.chatroom` session identifiers)
- 18-digit CN Resident ID numbers
- 13–19 digit card/account runs (explicitly guarded against Unix second/ms/us/ns timestamps, `YYYYMMDDHHMMSS`, and UUIDs)
- API keys & credentials (`sk-`, `ghp_`, `gho_`, `AIza`, `AKIA`, `xoxb-`, `Bearer <token>`, PEM private key blocks, SQLCipher `x'<hex>'` pragmas)
- URLs when `redact_urls=True`

## MCP Client & Server Setup (Active CLI)

```bash
# Print config snippet without modifying client files
wechat-mcp setup --client codex --core-only --print

# Safely merge into Claude Desktop config (writes .bak backup)
wechat-mcp setup --client claude-desktop --core-only --write

# Run stdio MCP server (30 core tools with --core-only, 40 total by default)
wechat-mcp mcp --transport stdio --core-only
```

## Troubleshooting

- **Permission denied reading `xwechat_files`:** Grant Full Disk Access to the terminal or MCP host in macOS System Settings -> Privacy & Security -> Full Disk Access.
- **LLDB `task_for_pid` blocked by SIP:** Do not disable SIP unnecessarily; use `wechat-mcp demo`, `wechat-mcp keys --image-keys-only`, or v0.4.0 `keys --shadow-bootstrap` / `keys --import`.
- **Database locked / stale snapshot:** Run `wechat-mcp sync --force` so 3-tier WAL checkpointing produces a clean read-only snapshot.
- **Key hygiene incident check:** Never paste raw keys or decrypted `.db` files into prompts or commits; verify `~/.config/wechat-mcp/keys.json` mode is `0600`.
