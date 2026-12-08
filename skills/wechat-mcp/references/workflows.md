# wechat-mcp Reference Workflows

Detailed operational guide for `wechat-mcp` active CLI commands, MCP tools (`38` core / `48` total), Python library APIs, privacy hide-lists, and diagnostics.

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

## Cold-Start Checklist (Active CLI in v0.4.0)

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
- **Shadow bootstrap** (active CLI; no-SIP debug-signed shadow WeChat copy for key capture):
  ```bash
  wechat-mcp keys --shadow-bootstrap --output ~/.config/wechat-mcp/keys.json
  ```
- **Discover & import BYOK / backup keys or passphrases** (active CLI):
  ```bash
  wechat-mcp keys --discover-external --json
  wechat-mcp keys --import ~/.config/wechat-mcp/imported-keys.json --import-format auto --output ~/.config/wechat-mcp/keys.json
  wechat-mcp keys --passphrase-file ~/.config/wechat-mcp/passphrase.key --output ~/.config/wechat-mcp/keys.json
  wechat-mcp keys --passphrase-hex <64-hex-passphrase> --output ~/.config/wechat-mcp/keys.json
  ```
  > Prefer `--passphrase-file` (`0600` regular file, 64-hex text or 32 raw bytes); `--passphrase-hex` exposes the passphrase in shell history and process `argv` (`ps`).

After acquiring keys, materialize decrypted SQLite snapshots:

```bash
wechat-mcp sync
```

## Active Query Commands (v0.4.0 CLI)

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

## Cross-Session Timeline (`wechat-mcp timeline` & `wechat_core_timeline`)

Active CLI & MCP usage (`38` core / `48` total tools):

```bash
wechat-mcp timeline --since 1700000000 --until 1790000000 --session-type all --order desc --limit 100 --redact --json
wechat-mcp timeline --type group --query "deploy" --cursor "<next_cursor>" --json
wechat-mcp timeline --include-hidden --redact   # CLI-only override to include hide-listed chats
```

Python library usage:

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

### Read-Only Live SQLCipher Snapshots (`LiveSQLCipherPool`)

```python
from wechat_mcp.db.live_sqlcipher import LiveSQLCipherPool

with LiveSQLCipherPool(db_dir, keys_map) as pool:
    rows = pool.query("message/message_0.db", "SELECT COUNT(*) AS n FROM Name2Id")
```

`LiveSQLCipherPool` stages isolated `0o700`/`0o600` snapshots of `.db`, `-wal`, and `-shm`, refreshes automatically on `(mtime_ns, size)` changes, requires 64-hex keys, and enforces strict read-only `SELECT`/`WITH` queries (config toggle: `live_sqlcipher_enabled` / `WECHAT_LIVE_SQLCIPHER=1`).

### ZIP Archive Import, Interactive Reports & Private Exporters

Active CLI & MCP entrypoints (`38` core / `48` total tools, configured via `imported_archive_path` / `WECHAT_IMPORTED_ARCHIVE_PATH`):

```bash
# Import merge-forward ZIP into private SQLite + FTS5 (0600/0700)
wechat-mcp import-zip ./wechat-export.zip --json

# Generate zero-dep interactive HTML or JSON reports with PrivacyPolicy + --redact
wechat-mcp report daily --days 7 --redact --claims-file ./claims.json --validate-evidence -o ./digest.html
wechat-mcp report favorites -q "architecture" --redact -o ./favorites.html
wechat-mcp report portrait --session wxid_alice --days 90 --redact -o ./portrait.html
wechat-mcp report style --session wxid_alice --redact --json

# Export PrivacyPolicy-filtered chats privately (0600/0700)
wechat-mcp export obsidian --session wxid_alice --redact -o ./vault
wechat-mcp export html --session wxid_alice --redact -o ./alice.html
wechat-mcp export csv --since 1700000000 --redact -o ./chats.csv
wechat-mcp export jsonl --days 30 --redact -o ./chats.jsonl
```

Rich media & document/audio helpers exported from `wechat_mcp.db`:
- `decode_audio_to_wav(audio_bytes, output_wav, sample_rate=16000)` — decodes both SILK v3 (`pilk`) and `OPUS_RAW_V1` (`libopus`).
- `extract_document_text(path, max_chars=50000, page_start=1, page_limit=20)` — bounded `.txt`/`.docx`/`.xlsx`/`.pptx`/`.pdf` extraction.
- `EmoticonResolver` and `parse_rich_message(msg_type, content)` — XML/SysMsg classification without network fetches.

Always pass `--redact` when generating shareable evidence or summary reports.

## Privacy Policy Configuration

`Config`, `wechat-mcp timeline`, `doctor`, and the MCP server automatically load `excluded_contacts`, `excluded_groups`, and `excluded_tags` from `config.json` and `WECHAT_EXCLUDED_*`:

```json
{
  "excluded_contacts": ["wxid_bob", "Confidential Alias"],
  "excluded_groups": ["demo_team@chatroom", "Private Ops"],
  "excluded_tags": ["personal", "medical"],
  "live_sqlcipher_enabled": false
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
# Guided onboarding wizard, verification & safe localhost iLink outbound config
wechat-mcp setup --interactive
wechat-mcp setup --verify
wechat-mcp setup --outbound --outbound-mode ilink

# Print config snippet without modifying client files
wechat-mcp setup --client codex --core-only --print

# Safely merge into Claude Desktop config (writes .bak backup)
wechat-mcp setup --client claude-desktop --core-only --write

# Manage local + loopback bridge approvals and quarantined iLink senders
wechat-mcp send-queue review

# Run stdio MCP server (38 core tools with --core-only, 48 total by default)
wechat-mcp mcp --transport stdio --core-only
```

## Troubleshooting

- **Permission denied reading `xwechat_files`:** Grant Full Disk Access to the terminal or MCP host in macOS System Settings -> Privacy & Security -> Full Disk Access.
- **LLDB `task_for_pid` blocked by SIP:** Do not disable SIP unnecessarily; use `wechat-mcp demo`, `wechat-mcp keys --image-keys-only`, `wechat-mcp keys --shadow-bootstrap`, or `wechat-mcp keys --import`.
- **Database locked / stale snapshot:** Run `wechat-mcp sync --force` so 3-tier WAL checkpointing produces a clean read-only snapshot.
- **Key hygiene incident check:** Never paste raw keys or decrypted `.db` files into prompts or commits; verify `~/.config/wechat-mcp/keys.json` mode is `0600`.
