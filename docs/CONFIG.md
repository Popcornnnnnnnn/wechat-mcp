# Configuration, Client Setup & Troubleshooting

## Configuration Precedence

**Explicit CLI Flags > Environment Variables > JSON Config File > Auto-Discovery Defaults**

Copy [config.example.json](../config.example.json) to `~/.config/wechat-mcp/config.json` to customize defaults.

> **Config notes:** `sqlcipher_bin` is resolved via `SQLCIPHER_PATH` / `WECHAT_SQLCIPHER_PATH` or `PATH` (not loaded from `config.json`), and `mcp_transport` / `mcp_port` are controlled by `wechat-mcp mcp` and `wechat-mcp serve` CLI flags rather than `config.json`. `Config` defaults `summary_default_tone` / `summary_default_template` to `"analytical"` / `"quick_brief"` (while `SummaryPipeline` itself defaults to `"technical"` / `"default_card"` and accepts tones `"technical"`, `"executive"`, `"casual"`, `"bulletin"`), and `wechat-mcp recall` CLI `--interval` defaults to `2.0`s (vs `recall_interval_seconds: 3` in `Config`).

```json
{
  "wxid": "",
  "db_dir": "",
  "decrypted_dir": "~/.local/share/wechat-mcp/decrypted",
  "keys_file": "~/.config/wechat-mcp/keys.json",
  "decoded_image_dir": "~/.local/share/wechat-mcp/decoded_images",
  "media_export_dir": "~/.local/share/wechat-mcp/media_export",
  "audio_export_dir": "~/.local/share/wechat-mcp/decoded_audio",
  "runtime_dir": "~/.local/share/wechat-mcp/runtime",
  "sqlcipher_bin": null,
  "api_host": "127.0.0.1",
  "api_port": 8300,
  "mcp_transport": "stdio",
  "mcp_port": 8301,
  "sync_interval_seconds": 20,
  "log_level": "INFO",
  "debounce_interval_ms": 500,
  "max_watches": 50,
  "recall_interval_seconds": 3,
  "recall_archive_path": "~/.local/share/wechat-mcp/recall-archive.sqlite",
  "imported_archive_path": null,
  "summary_base_url": "https://api.openai.com/v1",
  "summary_api_key": null,
  "summary_model": "gpt-4o-mini",
  "summary_default_tone": "analytical",
  "summary_default_template": "quick_brief",
  "whisper_model_path": null,
  "transcribe_cmd": null,
  "summary_timeout_seconds": 30,
  "image_aes_key": null,
  "image_xor_key": null,
  "send_api_url": null,
  "send_api_token": null,
  "send_allowed_targets": [],
  "send_blocked_targets": [],
  "send_timeout_seconds": 15.0,
  "send_require_allowlist": true,
  "send_allow_groups": false,
  "send_min_target_interval_seconds": 10.0,
  "send_min_global_interval_seconds": 3.0,
  "send_max_per_minute": 3,
  "send_max_per_hour": 25,
  "send_max_per_day": 120,
  "send_max_body_length": 500,
  "send_block_xml_payloads": true,
  "send_dedupe_window_seconds": 300.0,
  "send_max_identical_targets_in_window": 2,
  "send_quiet_hours": null,
  "send_quiet_hours_exempt_self": true,
  "send_circuit_breaker_threshold": 2,
  "send_approval_mode": "off",
  "send_reply_jitter_min_seconds": 2.0,
  "send_reply_jitter_max_seconds": 6.0,
  "excluded_contacts": [],
  "excluded_groups": [],
  "excluded_tags": [],
  "live_sqlcipher_enabled": false
}
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `WECHAT_CONFIG_FILE` | `~/.config/wechat-mcp/config.json` | Path to JSON config file |
| `WECHAT_DB_DIR` | Auto-discovered | Path to WeChat `db_storage` folder |
| `WECHAT_KEYS_FILE` | `~/.config/wechat-mcp/keys.json` | Path to extracted encryption keys |
| `WECHAT_DECRYPTED_DIR` | `~/.local/share/wechat-mcp/decrypted` | Path for decrypted SQLite shards |
| `WECHAT_RUNTIME_DIR` | `~/.local/share/wechat-mcp/runtime` | Runtime directory containing the REST token file |
| `WECHAT_API_HOST` | `127.0.0.1` | REST API bind host (loopback only) |
| `WECHAT_API_PORT` | `8300` | REST API bind port |
| `WECHAT_SYNC_INTERVAL` | `20` | Interval in seconds between WAL checks |
| `WECHAT_LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `WECHAT_DEBOUNCE_INTERVAL_MS` | `500` | Kqueue file event debounce duration |
| `WECHAT_MAX_WATCHES` | `50` | Maximum file descriptors for kqueue |
| `WECHAT_RECALL_INTERVAL_SECONDS` | `3` | Anti-recall monitor polling interval |
| `WECHAT_RECALL_ARCHIVE_PATH` | `~/.local/share/wechat-mcp/recall-archive.sqlite` | SQLite file for preserved recalled messages |
| `WECHAT_IMPORTED_ARCHIVE_PATH` | `<runtime_dir>/imported/imported.sqlite` | Optional override path to the private SQLite archive for imported forward-ZIP chats |
| `WECHAT_SUMMARY_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible endpoint |
| `WECHAT_SUMMARY_API_KEY` | None | API key for summary pipeline |
| `WECHAT_SUMMARY_MODEL` | `gpt-4o-mini` | LLM model for link summaries |
| `WECHAT_DECODED_IMAGE_DIR` | `~/.local/share/wechat-mcp/decoded_images` | Private directory (`0700`) for decoded chat images |
| `WECHAT_MEDIA_EXPORT_DIR` | `~/.local/share/wechat-mcp/media_export` | Private directory (`0700`) for exported local media and Moments |
| `WECHAT_AUDIO_EXPORT_DIR` | `~/.local/share/wechat-mcp/decoded_audio` | Private directory (`0700`) for derived 16 kHz WAV audio |
| `WECHAT_IMAGE_AES_KEY` | Auto-derived offline (`kvcomm`) | Optional 16-byte / 32-hex AES-128 key override for WeChat 4.1+ V2 `.dat` images (when unset and absent from `keys.json`, performs a bounded read-only scan of `msg/attach` `.dat` samples and `kvcomm` `uin` metadata) |
| `WECHAT_IMAGE_XOR_KEY` | Auto-detected | Optional 1-byte XOR tail/legacy key override (e.g. `0xe5`) |
| `WECHAT_SEND_API` | None | Optional HTTP send adapter URL (e.g. `http://127.0.0.1:<port>/send_private_msg`) |
| `WECHAT_SEND_TOKEN` | None | Optional Bearer token for the outbound HTTP send adapter |
| `WECHAT_SEND_ALLOWED_TARGETS` | Empty (`filehelper` always allowed unless blocked) | Comma-separated session allowlist for outbound sending |
| `WECHAT_SEND_BLOCKED_TARGETS` | Empty | Comma-separated session blocklist for outbound sending |
| `WECHAT_SEND_TIMEOUT` | `15.0` | Timeout in seconds for outbound HTTP adapter calls |
| `WECHAT_SEND_LEDGER` | `<runtime_dir>/outbound.sqlite` | Path to the SQLite WAL outbound idempotency ledger |
| `WECHAT_SEND_REQUIRE_ALLOWLIST` | `1` (`true`) | Require target to be in allowlist (`filehelper` exempt unless blocked); set `0` to opt out |
| `WECHAT_SEND_ALLOW_GROUPS` | `0` (`false`) | Allow sending to `*@chatroom` group sessions when explicitly enabled |
| `WECHAT_SEND_MIN_TARGET_INTERVAL` | `10.0` | Minimum seconds between consecutive sends to the same target |
| `WECHAT_SEND_MIN_GLOBAL_INTERVAL` | `3.0` | Minimum seconds between any two outbound sends |
| `WECHAT_SEND_MAX_PER_MINUTE` | `3` | Sliding 60s outbound send limit |
| `WECHAT_SEND_MAX_PER_HOUR` | `25` | Sliding 1h outbound send quota |
| `WECHAT_SEND_MAX_PER_DAY` | `120` | Outbound send quota since local midnight |
| `WECHAT_SEND_MAX_BODY_LENGTH` | `500` | Maximum outbound text length in characters |
| `WECHAT_SEND_BLOCK_XML` | `1` (`true`) | Reject raw XML / `appmsg` / `sysmsg` outbound payloads |
| `WECHAT_SEND_DEDUPE_WINDOW_SECONDS` | `300.0` | Window in seconds for identical-body duplicate and broadcast dedupe |
| `WECHAT_SEND_MAX_IDENTICAL_TARGETS` | `2` | Maximum other distinct targets permitted for the same normalized body within dedupe window |
| `WECHAT_SEND_QUIET_HOURS` | None | Optional `"HH:MM-HH:MM"` quiet window (supports overnight spans like `"23:30-07:30"`) |
| `WECHAT_SEND_QUIET_HOURS_EXEMPT_SELF` | `1` (`true`) | Exempt `filehelper` from `WECHAT_SEND_QUIET_HOURS` |
| `WECHAT_SEND_CIRCUIT_BREAKER_THRESHOLD` | `2` | Auto-pause outbound queue after N consecutive delivery failures (`0` disables) |
| `WECHAT_SEND_APPROVAL_MODE` | `off` | Approval gating mode: `off`, `non_allowlist`, or `all` |
| `WECHAT_REPLY_JITTER_MIN_SECONDS` | `2.0` | Minimum human-like delay in seconds between `ReplyEngine` deliveries |
| `WECHAT_REPLY_JITTER_MAX_SECONDS` | `6.0` | Maximum human-like delay in seconds between `ReplyEngine` deliveries |
| `WECHAT_EXCLUDED_CONTACTS` | Empty | Comma-separated contact wxids, remarks, nicknames, or aliases hidden by `PrivacyPolicy` |
| `WECHAT_EXCLUDED_GROUPS` | Empty | Comma-separated `@chatroom` IDs or group display names hidden by `PrivacyPolicy` |
| `WECHAT_EXCLUDED_TAGS` | Empty | Comma-separated contact tags hidden by `PrivacyPolicy` |
| `WECHAT_MCP_CORE_ONLY` | `0` (`false`) | Expose only the 38 `wechat_core_*` MCP tools (omit the 10 legacy aliases) across `mcp`, `serve`, and default `create_mcp_server()` |
| `WECHAT_LIVE_SQLCIPHER` | `0` (`false`) | Opt-in toggle (`1`/`true`) for staged read-only `LiveSQLCipherPool` queries (`live_sqlcipher_enabled`) |
| `WECHAT_MCP_AUTO_SYNC` | `1` (`true`) | Automatically run core incremental sync (`sync_core_if_stale`) before MCP queries |
| `WECHAT_MCP_AUTO_SYNC_INTERVAL` | `1.0` | Throttle interval (seconds) between MCP pre-query `sync_core_if_stale` checks |
| `WECHAT_PASSPHRASE_FILE` | `<keys_dir>/passphrase.key` | Optional `0600` fallback file for saved SQLCipher 4 account passphrase when macOS Keychain is unavailable or disabled |
| `WECHAT_MCP_DISABLE_KEYCHAIN` | `0` (`false`) | Disable macOS Keychain lookups/writes for saved account passphrase (uses `WECHAT_PASSPHRASE_FILE` / `passphrase.key` instead) |

## REST authentication and private files

The first launch of `wechat-mcp api` or `wechat-mcp serve --mode all` creates
`api-token` in the runtime directory with owner-only permissions. Existing REST
clients should read that file and send its contents as a bearer token. For remote
clients, terminate HTTPS at a reverse proxy forwarding to the loopback listener.
Stdio MCP clients use their existing configuration.
When WeChat source discovery fails, stdio can serve existing history from an
explicitly configured `decrypted_dir` or `WECHAT_DECRYPTED_DIR`.

Key extraction writes owner-only key files, including when invoked via `sudo`.
On the next sync, the service tightens permissions on an existing key file and
up-to-date decrypted databases it owns. If older files belong to another account,
check their ownership and permissions before reusing them.

## MCP Client Configurations

### Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "wechat": {
      "command": "wechat-mcp",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "WECHAT_DB_DIR": "/Users/USERNAME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_xxxx/db_storage",
        "WECHAT_KEYS_FILE": "/Users/USERNAME/.config/wechat-mcp/keys.json",
        "WECHAT_DECRYPTED_DIR": "/Users/USERNAME/.local/share/wechat-mcp/decrypted"
      }
    }
  }
}
```

> **Quick onboarding (`wechat-mcp setup`):** Run `wechat-mcp setup --interactive` for a guided walkthrough, `wechat-mcp setup --verify` for a read-only query smoke check, `wechat-mcp setup --outbound --outbound-mode ilink` to configure a localhost send bridge safely (`0600` + allowlist enabled), or `wechat-mcp setup --client <client> --write` / `--print` (creating a `.bak` backup). Add `--demo` to connect an isolated synthetic sandbox first.

### Cursor (`~/.cursor/mcp.json`) & Antigravity (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "wechat": {
      "command": "wechat-mcp",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

### Claude Code
```bash
claude mcp add wechat -- wechat-mcp mcp --transport stdio
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.wechat]
command = "wechat-mcp"
args = ["mcp", "--transport", "stdio"]
```

### SSE Remote Companion
```json
{
  "mcpServers": {
    "wechat-sse": {
      "url": "http://127.0.0.1:8301/sse"
    }
  }
}
```

> **REST Token Note:** Starting the REST service via `wechat-mcp serve --mode api` (as well as `wechat-mcp api` and `wechat-mcp serve --mode all`) creates `<runtime_dir>/api-token` (`0600`) on first launch.

### Additional Environment Variables

| Variable | Default / Alias | Purpose |
| --- | --- | --- |
| `WECHAT_WXID` | Auto-discovered | Explicit WeChat account `wxid` override when `WECHAT_DB_DIR` is unset |
| `SQLCIPHER_PATH`, `WECHAT_SQLCIPHER_PATH` | Auto-discovered (`PATH` / Homebrew) | Explicit path to the `sqlcipher` CLI binary |
| `WECHAT_SYNC_INTERVAL_SECONDS` | `20` (alias of `WECHAT_SYNC_INTERVAL`) | Interval in seconds between WAL sync checks |
| `WECHAT_WATCHER_DEBOUNCE_MS` | `500` (alias of `WECHAT_DEBOUNCE_INTERVAL_MS`) | Kqueue file event debounce duration in milliseconds |
| `WECHAT_WATCHER_MAX_WATCHES` | `50` (alias of `WECHAT_MAX_WATCHES`) | Maximum file descriptors watched by `kqueue` |
| `WECHAT_RECALL_INTERVAL` | `3` (alias of `WECHAT_RECALL_INTERVAL_SECONDS`) | Config polling interval in seconds for anti-recall scanning |
| `WECHAT_SUMMARY_DEFAULT_TONE` | `analytical` (`Config`) / `technical` (`SummaryPipeline`) | Default editorial tone (`technical`, `executive`, `casual`, `bulletin`) |
| `WECHAT_SUMMARY_DEFAULT_TEMPLATE` | `quick_brief` (`Config`) / `default_card` (`SummaryPipeline`) | Default visual card template for group link summaries |
| `WECHAT_SUMMARY_TIMEOUT_SECONDS`, `WECHAT_SUMMARY_TIMEOUT` | `30` | Timeout in seconds for summary LLM HTTP calls |
| `WECHAT_MCP_NO_UPDATE_CHECK` | Unset (`0`) | Set to `1` / `true` to disable daily GitHub Release update checks |
| `WECHAT_MCP_CACHE_DIR` | `~/.config/wechat-mcp` | Directory where `update-check.json` is stored |
| `ONEBOT_SEND_API`, `ONEBOT_TOKEN`, `ONEBOT_SEND_TIMEOUT` | Fallback aliases | Legacy aliases for `WECHAT_SEND_API`, `WECHAT_SEND_TOKEN`, and `WECHAT_SEND_TIMEOUT` |

### Multimodal OCR & Voice Indexing Options

| Env Variable | JSON Key | Default | Description |
| --- | --- | --- | --- |
| `WECHAT_WHISPER_MODEL` | `whisper_model_path` | `null` | Optional path to local `ggml-*.bin` Whisper model for `whisper-cli` voice transcription |
| `WECHAT_TRANSCRIBE_CMD` | `transcribe_cmd` | `null` | Optional local speech-to-text command template receiving `{wav}` (e.g. `mlx_whisper {wav}`) |

- **OCR backend (`--ocr auto|vision|tesseract`):** On macOS, `auto` selects native Apple Vision OCR (`/usr/bin/swift`) for `zh-Hans`, `zh-Hant`, and `en-US`, falling back to `tesseract` (`chi_sim`/`eng`) if available.
- **Whisper model auto-discovery:** When `WECHAT_WHISPER_MODEL` / `whisper_model_path` is unset, `wechat-mcp index --voice` scans `~/.local/share/wechat-mcp/models`, `~/.cache/whisper`, `~/.local/share/whisper`, and `~/Library/Application Support/whisper` for `ggml-*.bin` (requires `whisper-cli` on `PATH`), or delegates to `WECHAT_TRANSCRIBE_CMD` / `transcribe_cmd`.
- **Chat history FTS5 indexing (`--chats`):** Opt in via `wechat-mcp index --chats [--session ID] [--limit N]` to cursor-index decrypted chat tables incrementally for `find --kind chat` and `wechat_core_search_all(..., include_index=True)`.

## Continuous Sync Daemon & Salt-Rotation Auto-Heal

- **Foreground incremental watch (`wechat-mcp sync --watch`):** Watches `db_storage` and its WeChat 4.x subdirectories with `kqueue`, debounces WAL bursts (`--debounce-ms`), runs periodic fallback sweeps (`--fallback-interval`, `--full-sync-interval`), and writes aggregate-only counts to `--status-file`. Pass `--core-only` to watch only `session.db`, `contact.db`, and `message_*.db`.
- **Background macOS LaunchAgent (`wechat-mcp daemon`):** Install and manage a `KeepAlive` background watcher cleanly:
  ```bash
  wechat-mcp daemon install [--core-only] [--debounce-ms 300] [--fallback-interval 15]
  wechat-mcp daemon status [--json]
  wechat-mcp daemon uninstall [--keep-plist]
  ```
- **Optional account passphrase auto-heal (`keys --save-passphrase`):** When extracting or importing keys via `wechat-mcp keys --save-passphrase` (supported across LLDB, `--shadow-bootstrap`, `--passphrase-file`, `--passphrase-hex`, and `wcdb-key-tool`/`greenbubbles` `--import`), `wechat-mcp` can store the 32-byte account passphrase in macOS Keychain (`wechat-mcp-passphrase`, via stdin pipe) or an owner-only `0600` file (`--passphrase-store file`). If WeChat later rotates a shard's SQLCipher salt (for example during `VACUUM`), `SyncManager` automatically derives and verifies the new shard key, updates `keys.json` (`0600`), and decrypts immediately without re-attaching LLDB. *Security note:* opting in allows background Keychain reads via `/usr/bin/security` (or from `0600` `passphrase.key`) without interactive prompts; remove anytime with `wechat-mcp keys --clear-passphrase`, and verify every shard's Page 1 HMAC health anytime with `wechat-mcp doctor`.

## Troubleshooting & FAQ

- **`PermissionError: task_for_pid failed with kern_return_t=5` (Hardened Runtime & SIP):** Stock signed macOS WeChat 4.1/4.2 builds use **Hardened Runtime** without `get-task-allow`, so macOS System Integrity Protection (SIP) blocks LLDB / `task_for_pid` attachment even when `sudo DevToolsSecurity -enable` is enabled. Extracting new SQLCipher keys requires relaxing SIP debugging restrictions or attaching to a debug-signed binary copy; meanwhile `wechat-mcp doctor`, `wechat-mcp demo`, `wechat-mcp keys --image-keys-only`, and reading existing `keys.json` / decrypted snapshots all work with stock SIP enabled.
- **`Operation not permitted` reading WeChat directory:** Grant **Full Disk Access** to your terminal, IDE, or Python runtime in **System Settings → Privacy & Security → Full Disk Access**.
- **`UnsafeLegacyCursor: Maximum server ID is not an incremental cursor`:** In WeChat 4.0+, `server_id` is not globally monotonic across shards. Legacy `since_id` is rejected; use cursor pagination (`wechat_core_messages`) or `wechat_core_events`.
- **`database is locked` during decryption:** `wechat-mcp` reads live WAL frames into memory snapshots; if contention persists, run `wechat-mcp sync --force`.
