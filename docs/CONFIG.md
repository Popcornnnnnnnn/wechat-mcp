# Configuration, Client Setup & Troubleshooting

> **Rename & compatibility (v0.8.0):** Primary CLI is `chatvault-mcp`, Python module is `chatvault_mcp`, and environment variables use the `CHATVAULT_*` prefix. Legacy API identifiers (`wechat_core_*` / `wechat_*` tools, `wechat-core://` URIs, `wechat.*` schemas, server IDs), CLI aliases (`wechat-mcp`, `popcornnn-wechat-mcp`), the `wechat_mcp` Python import shim, `WECHAT_*` environment variable fallbacks, and upstream Desktop Chat 4.x client paths remain unchanged for backward compatibility.

## Silent call routing

Speaker playback requires explicit `--route speaker` and is audible in the room. The default `--route silent` needs a separate driver that is not yet distributed with ChatVault. Set `--mic-device` to its input-only microphone and `--playback-device` to its matching output-only feed. The defaults are `ChatVault Mic` and `ChatVault Mic Feed`. Keep BlackHole 2ch as the capture device. The Mac can stay muted. The assistant keeps the capture loopback unmuted and restores its mute and volume after the call ends or on the next launch after a crash. End the call manually before recovering settings.

## Optional GPT-Live call assistant

`call-assistant` uses `local` by default. For full-duplex audio on macOS install `pip install 'popcornnn-chatvault-mcp[live]'`, or use `uv sync --extra live` from source. The Live engine needs CoreAudio process monitoring, ffmpeg and BlackHole 2ch. It does not need Whisper or a local speech model.

Set `OPENAI_API_KEY` through your environment's secret manager. If it is empty or unset, the assistant looks for a macOS Keychain generic password with service `chatvault-call-assistant` and account `openai`. Keep the key out of CLI arguments and policy files. Missing credentials, a missing extra or a failed connection stop the run. Only explicit `--engine openai-live` enables this service.

Follow local rules on notice and consent **before** streaming. Caller audio and any other sound routed to BlackHole go to OpenAI. The assistant sets `store:false` and saves no live audio locally. Abuse-monitoring data may still be retained for up to 30 days. Voice sessions cost approximately US$0.05 per minute (2026-12-27). The default 240-second budget is about US$0.20. Speaker replies are audible in the room.

The policy's `disclosure` supplies the requested greeting. The model may paraphrase or omit it. Verify the caller yourself. [See routing, time limits and shutdown](TOOLS.md#call-assistant-on-macos).

## Call agent

**从源码试用（macOS）**　v0.9.2 安装包不含通话 Agent。请在包含此功能的源码目录执行下面三行，确保使用当前项目的命令。按[语音服务设置](#optional-gpt-live-call-assistant)配置凭据，安装 ffmpeg 和 BlackHole 2ch。默认静音还需要[单独的驱动](#silent-call-routing)，请核对麦克风和回送设备是否配对。没有这个驱动时，只有在允许房间里听到回复时才加 `--route speaker`。暂停其他音频，先告知来电人并取得必要同意，再手动接听。

**Try from source on macOS.** The v0.9.2 release lacks this feature. Run these commands from the checkout containing the call agent. [Configure GPT-Live](#optional-gpt-live-call-assistant), install ffmpeg and BlackHole 2ch, and check for the [separate silent driver](#silent-call-routing) and its paired mic and feed. Without that driver, add `--route speaker` only if audible replies are appropriate. Pause other audio, obtain any necessary consent and answer manually.

```sh
uv sync --extra live
source .venv/bin/activate
chatvault-mcp call-assistant --list-devices
```

All three permissions are off unless you explicitly pass `--agent FILE` with `--engine openai-live`. Create your own UTF-8 JSON file. This example enables all three for a test call.

```json
{
  "public_facts": ["Parcels can be left at reception."],
  "steering": true,
  "follow_up": true
}
```

Pass only information suitable for **every caller**. The assistant cannot verify identity. The file must be owned by you, regular and at most 16 KiB. Reading the file restricts its permissions to the owner. Omit fields to leave them off. Unknown or duplicate fields and non-boolean switches are rejected.

- `public_facts` adds up to 12 single-line facts of 120 characters each to the OpenAI session. These are literal strings. The assistant cannot use them to open files or access calendars or chat history.
- `steering` requires `--view`. Type one direction of up to 120 characters while connected. It goes to OpenAI and the response may reveal it to the caller. Service acceptance confirms receipt only. Check the reply bubble. A lost acknowledgment leaves delivery unconfirmed. No automatic retries. Keep the private viewer URL to yourself.
- `follow_up` creates one local task after a call with caller speech. It stores an unverified excerpt of up to 200 characters from the last three caller turns plus urgency, time, ID and completion state in `call-tasks/` under the runtime directory. This is independent of transcript saving. A notification can show caller words unless you use `--no-notify`. Completing a task keeps its file and does not contact anyone. Use `--limit` to show fewer tasks. Chat history filters such as `--session` and `--since` are unavailable for tasks and transcripts.

```sh
chatvault-mcp call-assistant --engine openai-live --caller test --wait --view --agent ./agent.json
chatvault-mcp calls --tasks
chatvault-mcp calls --tasks --done ID
```

**中文示例**　把示例里的公开资料换成「快递可以放前台」，保存到自己的 `agent.json`。只写任何来电人都能知道的内容。接听后可在窗口输入「问他几点到」，看 AI 的实际回复。指示可能被来电人听到，送达状态不代表 AI 已经照说。启用待办后，即使没有保存逐字稿，每通有来电人发言的电话也会在本机保存一条待核实的留言摘录。上面的 `ID` 用列表里的待办编号替换，标记完成不会回复来电人。

## Local call transcripts

Saving is off by default. Set `CHATVAULT_SAVE_TRANSCRIPT=1` to keep text and timestamps from both speakers on this Mac. Use `--no-save-transcript` to override it for one call. The assistant appends JSONL to `call-transcripts/` under the configured runtime directory (directory mode `0700`, file mode `0600`). The files contain no audio or credentials. Delete the corresponding JSONL file to remove a saved conversation.

`--view` works independently of saving. It opens a temporary loopback page in the default browser. Keep its private URL to yourself. [View and reopen calls](TOOLS.md#view-and-reopen-calls).

## Outbound ledger upgrade

Use a separate `CHATVAULT_SEND_LEDGER` for each account. Stop older writers before opening a ledger with the new code. Missing account bindings are never inferred from the active profile. Use [the explicit migration workflow](REPLY.md#migrating-an-existing-ledger) for eligible queued work. No new send permission is enabled by migration.

## Separate local accounts

Use one [connection profile](COMPANION.md) per account for read-only access. For two legacy `--config` workers, choosing different `db_dir` values leaves other defaults shared. Set distinct `keys_file`, `decrypted_dir`, `runtime_dir`, `decoded_image_dir`, `media_export_dir` and `audio_export_dir` values. Keep optional archives and any explicit outbound ledger separate. Check both files with [maintenance isolation](MAINTENANCE.md#compare-two-storage-configurations) before starting either worker. The check is optional and cannot change your settings.

Media tools return the actual output path. Configured exports use private subdirectories based on local source paths, the configured account when available, media type and content. Do not construct the path from the original filename or assume an old file was updated in place. Embedders passing both a history reader and a configuration must use the same snapshot directory for both.

## Configuration Precedence

**Explicit CLI Flags > Environment Variables > JSON Config File > Auto-Discovery Defaults**

Copy [config.example.json](../config.example.json) to `~/.config/chatvault-mcp/config.json` to customize defaults.

> **Config notes:** `sqlcipher_bin` is resolved via `SQLCIPHER_PATH` / `CHATVAULT_SQLCIPHER_PATH` or `PATH` (not loaded from `config.json`), and `mcp_transport` / `mcp_port` are controlled by `chatvault-mcp mcp` and `chatvault-mcp serve` CLI flags rather than `config.json`. `Config` defaults `summary_default_tone` / `summary_default_template` to `"analytical"` / `"quick_brief"` (while `SummaryPipeline` itself defaults to `"technical"` / `"default_card"` and accepts tones `"technical"`, `"executive"`, `"casual"`, `"bulletin"`), and `chatvault-mcp recall` CLI `--interval` defaults to `2.0`s (vs `recall_interval_seconds: 3` in `Config`).

```json
{
  "wxid": "",
  "db_dir": "",
  "decrypted_dir": "~/.local/share/chatvault-mcp/decrypted",
  "keys_file": "~/.config/chatvault-mcp/keys.json",
  "decoded_image_dir": "~/.local/share/chatvault-mcp/decoded_images",
  "media_export_dir": "~/.local/share/chatvault-mcp/media_export",
  "audio_export_dir": "~/.local/share/chatvault-mcp/decoded_audio",
  "runtime_dir": "~/.local/share/chatvault-mcp/runtime",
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
  "recall_archive_path": "~/.local/share/chatvault-mcp/recall-archive.sqlite",
  "imported_archive_path": null,
  "summary_base_url": "https://api.openai.com/v1",
  "summary_api_key": null,
  "summary_model": "gpt-4o-mini",
  "summary_default_tone": "analytical",
  "summary_default_template": "quick_brief",
  "whisper_model_path": null,
  "transcribe_cmd": null,
  "embed_url": null,
  "embed_model": null,
  "embed_provider": "auto",
  "embed_timeout_seconds": 15.0,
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
  "send_toxic_flow_guard_enabled": true,
  "send_toxic_flow_ttl_seconds": 900.0,
  "send_toxic_flow_min_overlap_chars": 24,
  "excluded_contacts": [],
  "excluded_groups": [],
  "excluded_tags": [],
  "live_sqlcipher_enabled": false
}
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `CHATVAULT_CONFIG_FILE` | `~/.config/chatvault-mcp/config.json` | Path to JSON config file |
| `CHATVAULT_DB_DIR` | Auto-discovered | Path to Desktop Chat 4.x `db_storage` folder |
| `CHATVAULT_KEYS_FILE` | `~/.config/chatvault-mcp/keys.json` | Path to extracted encryption keys |
| `CHATVAULT_DECRYPTED_DIR` | `~/.local/share/chatvault-mcp/decrypted` | Path for decrypted SQLite shards |
| `CHATVAULT_SAVE_TRANSCRIPT` | `0` | Save call assistant transcripts on this Mac |
| `CHATVAULT_RUNTIME_DIR` | `~/.local/share/chatvault-mcp/runtime` | Runtime directory containing private token files (`api-token`, `mcp-http-token`) |
| `CHATVAULT_MCP_HTTP_TOKEN_FILE` | `<runtime_dir>/mcp-http-token` | Optional private (`0600`) Bearer token file for single-account/demo MCP Streamable HTTP (`/mcp`) and legacy SSE (`/sse`); ignored by `--connection-profile` |
| `CHATVAULT_API_HOST` | `127.0.0.1` | REST API bind host (loopback only) |
| `CHATVAULT_API_PORT` | `8300` | REST API bind port |
| `CHATVAULT_SYNC_INTERVAL` | `20` | Interval in seconds between WAL checks |
| `CHATVAULT_LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `CHATVAULT_DEBOUNCE_INTERVAL_MS` | `500` | Kqueue file event debounce duration |
| `CHATVAULT_MAX_WATCHES` | `50` | Maximum file descriptors for kqueue |
| `CHATVAULT_RECALL_INTERVAL_SECONDS` | `3` | Anti-recall monitor polling interval |
| `CHATVAULT_RECALL_ARCHIVE_PATH` | `~/.local/share/chatvault-mcp/recall-archive.sqlite` | SQLite file for preserved recalled messages |
| `CHATVAULT_IMPORTED_ARCHIVE_PATH` | `<runtime_dir>/imported/imported.sqlite` | Optional override path to the private SQLite archive for imported forward-ZIP chats |
| `CHATVAULT_SUMMARY_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible endpoint |
| `CHATVAULT_SUMMARY_API_KEY` | None | API key for summary pipeline |
| `CHATVAULT_SUMMARY_MODEL` | `gpt-4o-mini` | LLM model for link summaries |
| `CHATVAULT_DECODED_IMAGE_DIR` | `~/.local/share/chatvault-mcp/decoded_images` | Private directory (`0700`) for decoded chat images |
| `CHATVAULT_MEDIA_EXPORT_DIR` | `~/.local/share/chatvault-mcp/media_export` | Private directory (`0700`) for exported local media and Moments |
| `CHATVAULT_AUDIO_EXPORT_DIR` | `~/.local/share/chatvault-mcp/decoded_audio` | Private directory (`0700`) for derived 16 kHz WAV audio |
| `CHATVAULT_IMAGE_AES_KEY` | Auto-derived offline (`kvcomm`) | Optional 16-byte / 32-hex AES-128 key override for Desktop Chat 4.1+ V2 `.dat` images (when unset and absent from `keys.json`, performs a bounded read-only scan of `msg/attach` `.dat` samples and `kvcomm` `uin` metadata) |
| `CHATVAULT_IMAGE_XOR_KEY` | Auto-detected | Optional 1-byte XOR tail/legacy key override (e.g. `0xe5`) |
| `CHATVAULT_SEND_API` | None | Optional HTTP send adapter URL (e.g. `http://127.0.0.1:<port>/send_private_msg`) |
| `CHATVAULT_SEND_TOKEN` | None | Optional Bearer token for the outbound HTTP send adapter |
| `CHATVAULT_SEND_ALLOWED_TARGETS` | Empty (`filehelper` always allowed unless blocked) | Comma-separated session allowlist for outbound sending |
| `CHATVAULT_SEND_BLOCKED_TARGETS` | Empty | Comma-separated session blocklist for outbound sending |
| `CHATVAULT_SEND_TIMEOUT` | `15.0` | Timeout in seconds for outbound HTTP adapter calls |
| `CHATVAULT_SEND_LEDGER` | `<runtime_dir>/outbound.sqlite` | Private SQLite WAL operation ledger. Use a separate file per account and preserve it across upgrades. See [receipt recovery](REPLY.md#operation-receipts) |
| `CHATVAULT_SEND_REQUIRE_ALLOWLIST` | `1` (`true`) | Require target to be in allowlist (`filehelper` exempt unless blocked); set `0` to opt out |
| `CHATVAULT_SEND_ALLOW_GROUPS` | `0` (`false`) | Allow sending to `*@chatroom` group sessions when explicitly enabled |
| `CHATVAULT_SEND_MIN_TARGET_INTERVAL` | `10.0` | Minimum seconds between consecutive sends to the same target |
| `CHATVAULT_SEND_MIN_GLOBAL_INTERVAL` | `3.0` | Minimum seconds between any two outbound sends |
| `CHATVAULT_SEND_MAX_PER_MINUTE` | `3` | Sliding 60s outbound send limit |
| `CHATVAULT_SEND_MAX_PER_HOUR` | `25` | Sliding 1h outbound send quota |
| `CHATVAULT_SEND_MAX_PER_DAY` | `120` | Outbound send quota since local midnight |
| `CHATVAULT_SEND_MAX_BODY_LENGTH` | `500` | Maximum outbound text length in characters |
| `CHATVAULT_SEND_BLOCK_XML` | `1` (`true`) | Reject raw XML / `appmsg` / `sysmsg` outbound payloads |
| `CHATVAULT_SEND_DEDUPE_WINDOW_SECONDS` | `300.0` | Window in seconds for identical-body duplicate and broadcast dedupe |
| `CHATVAULT_SEND_MAX_IDENTICAL_TARGETS` | `2` | Maximum other distinct targets permitted for the same normalized body within dedupe window |
| `CHATVAULT_SEND_QUIET_HOURS` | None | Optional `"HH:MM-HH:MM"` quiet window (supports overnight spans like `"23:30-07:30"`) |
| `CHATVAULT_SEND_QUIET_HOURS_EXEMPT_SELF` | `1` (`true`) | Exempt `filehelper` from `CHATVAULT_SEND_QUIET_HOURS` |
| `CHATVAULT_SEND_CIRCUIT_BREAKER_THRESHOLD` | `2` | Auto-pause outbound queue after N consecutive delivery failures (`0` disables) |
| `CHATVAULT_SEND_APPROVAL_MODE` | `off` | Approval gating mode: `off`, `non_allowlist`, or `all` |
| `CHATVAULT_REPLY_JITTER_MIN_SECONDS` | `2.0` | Minimum human-like delay in seconds between `ReplyEngine` deliveries |
| `CHATVAULT_REPLY_JITTER_MAX_SECONDS` | `6.0` | Maximum human-like delay in seconds between `ReplyEngine` deliveries |
| `CHATVAULT_SEND_TOXIC_FLOW_GUARD` | `1` (`true`) | Downgrade suspected cross-session exfiltration payloads to `awaiting_approval` (`send_toxic_flow_guard_enabled`) |
| `CHATVAULT_SEND_TOXIC_FLOW_TTL_SECONDS` | `900.0` | Window in seconds for tracking untrusted read content in the toxic-flow guard (`send_toxic_flow_ttl_seconds`) |
| `CHATVAULT_SEND_TOXIC_FLOW_MIN_OVERLAP_CHARS` | `24` | Minimum character overlap before toxic-flow guard triggers (`send_toxic_flow_min_overlap_chars`) |
| `CHATVAULT_EXCLUDED_CONTACTS` | Empty | Comma-separated contact wxids, remarks, nicknames, or aliases hidden by `PrivacyPolicy` |
| `CHATVAULT_EXCLUDED_GROUPS` | Empty | Comma-separated `@chatroom` IDs or group display names hidden by `PrivacyPolicy` |
| `CHATVAULT_EXCLUDED_TAGS` | Empty | Comma-separated contact tags hidden by `PrivacyPolicy` |
| `CHATVAULT_MCP_CORE_ONLY` | `0` (`false`) | Expose only the 40 `wechat_core_*` MCP tools (omit the 10 legacy aliases) across `mcp`, `serve`, and default `create_mcp_server()` |
| `CHATVAULT_MCP_TOOLSETS` | Unset (all/core) | Comma-separated atomic toolsets (`read`, `search`, `favorites`, `moments`, `recalls`, `media`, `outbound`, `admin`, `legacy`) or presets (`minimal`, `triage`, `default`, `social`, `ops`, `core`, `all`) |
| `CHATVAULT_MCP_READ_ONLY` | `0` (`false`) | Same as `--read-only` (`34` full / `27` core). MCP tools may update only the local decrypted snapshot, sync state and recall archive (`recall-archive.sqlite`). Read-only demo tools write nothing. |
| `CHATVAULT_MCP_DEMO` | `0` (`false`) | Start `chatvault-mcp mcp` against an isolated synthetic demo sandbox |
| `CHATVAULT_MCP_SPOTLIGHTING` | `1` (`true`) | Frame untrusted chat content with Spotlighting metadata (`--spotlighting` / `--no-spotlighting`) |
| `CHATVAULT_MCP_SPOTLIGHTING_MODE` | `envelope` | Spotlighting mode: `envelope` or `delimited` |
| `CHATVAULT_EMBED_URL` | None | Loopback-only embedding endpoint URL (`embed_url`) for hybrid/semantic search |
| `CHATVAULT_EMBED_MODEL` | None | Embedding model name (`embed_model`) |
| `CHATVAULT_EMBED_PROVIDER` | `auto` | Embedding provider (`auto`, `ollama`, `openai`; `embed_provider`) |
| `CHATVAULT_EMBED_TIMEOUT_SECONDS` | `15.0` | Timeout in seconds for local embedding calls (`embed_timeout_seconds`) |
| `CHATVAULT_LIVE_SQLCIPHER` | `0` (`false`) | Opt-in toggle (`1`/`true`) for staged read-only `LiveSQLCipherPool` queries (`live_sqlcipher_enabled`) |
| `CHATVAULT_INCLUDE_BIZ_MESSAGES` | `0` (`false`) | Include service account messages in core sync, history, search, statistics, unread previews and the timeline. Set it for both the sync and reader processes |
| `CHATVAULT_MCP_AUTO_SYNC` | `1` (`true`) | Automatically run core incremental sync (`sync_core_if_stale`) before MCP queries |
| `CHATVAULT_MCP_AUTO_SYNC_INTERVAL` | `1.0` | Throttle interval (seconds) between MCP pre-query `sync_core_if_stale` checks |
| `CHATVAULT_PASSPHRASE_FILE` | `<keys_dir>/passphrase.key` | Optional `0600` fallback file for saved SQLCipher 4 account passphrase when macOS Keychain is unavailable or disabled |
| `CHATVAULT_MCP_DISABLE_KEYCHAIN` | `0` (`false`) | Disable macOS Keychain lookups/writes for saved account passphrase (uses `CHATVAULT_PASSPHRASE_FILE` / `passphrase.key` instead) |

## REST authentication and private files

The first launch of `chatvault-mcp api` or `chatvault-mcp serve --mode all` creates
`api-token` in the runtime directory with owner-only permissions. Existing REST
clients should read that file and send its contents as a bearer token. For remote
clients, terminate HTTPS at a reverse proxy forwarding to the loopback listener.
Stdio MCP clients use their existing configuration.
When Desktop Chat 4.x source discovery fails, stdio can serve existing history from an
explicitly configured `decrypted_dir` or `CHATVAULT_DECRYPTED_DIR`.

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
      "command": "chatvault-mcp",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "CHATVAULT_DB_DIR": "/Users/USERNAME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/wxid_xxxx/db_storage",
        "CHATVAULT_KEYS_FILE": "/Users/USERNAME/.config/chatvault-mcp/keys.json",
        "CHATVAULT_DECRYPTED_DIR": "/Users/USERNAME/.local/share/chatvault-mcp/decrypted"
      }
    }
  }
}
```

> **Quick onboarding (`chatvault-mcp setup`):** Run `chatvault-mcp setup --interactive` for a guided walkthrough, `chatvault-mcp setup --verify` for a read-only query smoke check, `chatvault-mcp setup --outbound --outbound-mode ilink` to configure a localhost send bridge safely (`0600` + allowlist enabled), or `chatvault-mcp setup --client <client> --write` (JSON clients only: `claude-desktop`, `cursor`, `antigravity`, `windsurf`, `openclaw`, with `.bak` backup) / `--print` (required for `codex` and `claude-code`). Add `--demo` to connect an isolated synthetic sandbox first.

### Cursor (`~/.cursor/mcp.json`) & Antigravity (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "wechat": {
      "command": "chatvault-mcp",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

### Claude Code
```bash
claude mcp add wechat -- chatvault-mcp mcp --transport stdio
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.wechat]
command = "chatvault-mcp"
args = ["mcp", "--transport", "stdio"]
```

### Read-only connections and Streamable HTTP

Streamable HTTP (`/mcp`) works in both single-account mode and isolated connection-profile mode. It binds strictly to loopback (`127.0.0.1` or `::1`), enforces exact `Host` (`421`) and `Origin` (`403`) DNS-rebinding checks, and requires `Authorization: Bearer <token>` (`401`) on every request.

```sh
# Single-account persistent local Streamable HTTP server (auto-creates 0600 <runtime_dir>/mcp-http-token)
chatvault-mcp mcp --transport streamable-http --port 8302

# Unified REST (:8300) + Streamable HTTP (:8302/mcp)
chatvault-mcp serve --mode all --mcp-transport streamable-http

# Isolated read-only connection profile
chatvault-mcp mcp --connection-profile DIR --companion /absolute/path/to/wechat-companion
chatvault-mcp mcp --connection-profile DIR --transport streamable-http --port 8302
```

In single-account or `--demo` mode, Streamable HTTP uses `--http-token-file`, `CHATVAULT_MCP_HTTP_TOKEN_FILE` (or legacy `WECHAT_MCP_HTTP_TOKEN_FILE`), or an auto-managed owner-only (`0600`) `<runtime_dir>/mcp-http-token` file created on first launch. The HTTP demo continues to restrict the standard catalog to local reads.

Use [the Companion guide](COMPANION.md) to create a private profile and generate a stdio or HTTP entry. A connection profile has a dedicated, read-only registry and never falls back to default account discovery. Keep one profile and one token per account. The profile is selected only by an explicit CLI option. The Swift helper is optional; without it, authorized local snapshot queries still work. Profile mode always uses the selected profile's private `http-token` file and refuses `--http-token-file`, `--config`, `--db-dir`, or `--demo`. Neither mode reuses the REST `api-token`.

```json
{
  "mcpServers": {
    "chatvault-http": {
      "url": "http://127.0.0.1:8302/mcp",
      "headers": {
        "Authorization": "Bearer ${CHATVAULT_MCP_HTTP_TOKEN}"
      }
    }
  }
}
```

### Legacy SSE (Deprecated)

> **Deprecated:** Legacy HTTP+SSE (`--transport sse` on `:8301/sse`) is deprecated and emits a startup deprecation warning. Migrate clients to `--transport streamable-http` (`/mcp`) or `--transport stdio`.

Legacy SSE still uses the standard tool catalog, binds strictly to loopback (`127.0.0.1` or `::1`), enforces `TransportSecuritySettings` with exact `Host` (`421`) and `Origin` (`403`) DNS-rebinding checks, restricts routes to `/sse` and `/messages/?session_id=...`, and requires `Authorization: Bearer <token>` (`401`) by default (using `--http-token-file`, `CHATVAULT_MCP_HTTP_TOKEN_FILE`, or `<runtime_dir>/mcp-http-token`). Use stdio or authenticated Streamable HTTP for a connection profile.

Existing legacy SSE client configs pointing at `http://localhost:8301/sse` must update `localhost` to `127.0.0.1` (to satisfy the exact loopback `Host` check) alongside adding `Authorization: Bearer <token>` (or migrating to `http://127.0.0.1:8302/mcp`).

For legacy SSE clients that cannot send Bearer headers yet, pass `--insecure-no-auth` (only supported with `--transport sse`, never with `--transport streamable-http` or `--connection-profile`). This emits a loud security warning while keeping loopback binding and `Host`/`Origin` DNS-rebinding checks enforced.

```json
{
  "mcpServers": {
    "wechat-sse": {
      "url": "http://127.0.0.1:8301/sse",
      "headers": {
        "Authorization": "Bearer ${CHATVAULT_MCP_HTTP_TOKEN}"
      }
    }
  }
}
```

> **Runtime Token Note:** Starting the REST service via `chatvault-mcp serve --mode api`, `chatvault-mcp api`, or `chatvault-mcp serve --mode all` creates `<runtime_dir>/api-token` (`0600`) on first launch. Starting single-account MCP over `--transport streamable-http`, `--transport sse`, or `chatvault-mcp serve --mode all` creates `<runtime_dir>/mcp-http-token` (`0600`) when `--http-token-file` / `CHATVAULT_MCP_HTTP_TOKEN_FILE` is not specified.

### Optional scoped reads and action rehearsal

`mcp --connection-profile DIR --message-tools` enables two more read-only tools. For stdio, `companion client-config` accepts the same flag. For HTTP, use it on the server.

For [contacts, groups, Moments and notes](SOCIAL.md), use `--social-tools` with a registered snapshot or a new demo created with `companion init-demo --with-social`. Both `mcp` and `companion client-config` require a profile, explicit `--companion` and stdio. `--social-sandbox` includes these reads and enables private rehearsals on that demo only. The owner CLI uses `companion social` and requires `--sandbox` for rehearsals and operation lookup. Demo data and receipts stay under `social/` inside the profile. Saving a ZIP uses `social-exports/`. No global setting activates either surface.

For the [desktop workspace](DESKTOP.md), use `companion init-demo --with-desktop` for a new synthetic profile or `companion init-desktop` with an explicit registered instance and generation. The private store lives under `desktop/` inside that profile. The owner invokes `companion desk` for JSON commands or `companion desktop` with a trusted `--app` and `--companion` for a local window. Specify `--profile` once per login. The optional `--desktop-tools` flag on `mcp` or `companion client-config` requires stdio and a trusted helper. It grants no authority to edit rules or record observations. Existing send and reply settings are independent.

For local media jobs, initialize a new demo with `companion init-demo --with-media` or add an empty job store to a registered snapshot profile with `companion init-media`. Both `mcp` and `companion client-config` accept `--media-tools` only with a profile, explicit Companion and stdio. Read and media grants are required. Only synthetic profiles have a fixture publisher. See [media jobs](MEDIA_JOBS.md) for owner-only rules, authorization, output storage and examples.

`companion init-demo --with-actions` creates a **new synthetic profile** with private exercise files. The separate `--action-sandbox` flag requires this profile, an explicit Swift Companion executable and stdio. It includes the additional read tools. No setting in a standard profile, environment variable or send adapter can activate the sandbox. See [the walkthrough](MESSAGE_ACTIONS.md).

### Read-only window observation

Run `chatvault-mcp companion window-status --app "$desk"` with the absolute path to the trusted project desktop program. Add `--stdio` for the separate [one-tool server](TOOLS.md#native-window-status). These options are local to this command. No profile, login, listening port, client configuration or default tool catalog is changed. See [how to interpret the counts](COMPANION.md#native-window-check).

### Project maintenance

[Owner commands](MAINTENANCE.md) need no new configuration file. `maintenance diagnose` accepts optional paths to trusted local programs and an initialized desktop profile. The desktop requires `--allow-update-check` and confirmation for each online check. CI and the disable switch take precedence. Offscreen verification reads no existing user cache.

### Additional Environment Variables

| Variable | Default / Alias | Purpose |
| --- | --- | --- |
| `CHATVAULT_WXID` | Auto-discovered | Explicit Desktop Chat 4.x account `wxid` override when `CHATVAULT_DB_DIR` is unset |
| `SQLCIPHER_PATH`, `CHATVAULT_SQLCIPHER_PATH` | Auto-discovered (`PATH` / Homebrew) | Explicit path to the `sqlcipher` CLI binary |
| `CHATVAULT_FFMPEG_PATH`, `FFMPEG_PATH` | Auto-discovered (`PATH` / common install paths) | Optional path to `ffmpeg` with HEVC decoding, used to read full-size WXGF images. An invalid `CHATVAULT_FFMPEG_PATH` disables decoding instead of using another binary. Without `ffmpeg`, the local thumbnail is used |
| `CHATVAULT_SYNC_INTERVAL_SECONDS` | `20` (alias of `CHATVAULT_SYNC_INTERVAL`) | Interval in seconds between WAL sync checks |
| `CHATVAULT_WATCHER_DEBOUNCE_MS` | `500` (alias of `CHATVAULT_DEBOUNCE_INTERVAL_MS`) | Kqueue file event debounce duration in milliseconds |
| `CHATVAULT_WATCHER_MAX_WATCHES` | `50` (alias of `CHATVAULT_MAX_WATCHES`) | Maximum file descriptors watched by `kqueue` |
| `CHATVAULT_RECALL_INTERVAL` | `3` (alias of `CHATVAULT_RECALL_INTERVAL_SECONDS`) | Config polling interval in seconds for anti-recall scanning |
| `CHATVAULT_SUMMARY_DEFAULT_TONE` | `analytical` (`Config`) / `technical` (`SummaryPipeline`) | Default editorial tone (`technical`, `executive`, `casual`, `bulletin`) |
| `CHATVAULT_SUMMARY_DEFAULT_TEMPLATE` | `quick_brief` (`Config`) / `default_card` (`SummaryPipeline`) | Default visual card template for group link summaries |
| `CHATVAULT_SUMMARY_TIMEOUT_SECONDS`, `CHATVAULT_SUMMARY_TIMEOUT` | `30` | Timeout in seconds for summary LLM HTTP calls |
| `CHATVAULT_MCP_NO_UPDATE_CHECK` | Unset (`0`) | Set to `1` / `true` to disable daily checks and explicit maintenance requests to GitHub |
| `CHATVAULT_MCP_CACHE_DIR` | `~/.config/chatvault-mcp` | Directory for `update-check.json`. Cleanup excludes custom locations |
| `ONEBOT_SEND_API`, `ONEBOT_TOKEN`, `ONEBOT_SEND_TIMEOUT` | Fallback aliases | Legacy aliases for `CHATVAULT_SEND_API`, `CHATVAULT_SEND_TOKEN`, and `CHATVAULT_SEND_TIMEOUT` |

### Multimodal OCR & Voice Indexing Options

| Env Variable | JSON Key | Default | Description |
| --- | --- | --- | --- |
| `CHATVAULT_WHISPER_MODEL` | `whisper_model_path` | `null` | Optional path to local `ggml-*.bin` Whisper model for `whisper-cli` voice transcription |
| `CHATVAULT_TRANSCRIBE_CMD` | `transcribe_cmd` | `null` | Optional local speech-to-text command template receiving `{wav}` (e.g. `mlx_whisper {wav}`) |

- **OCR backend (`--ocr auto|vision|tesseract`):** On macOS, `auto` selects native Apple Vision OCR (`/usr/bin/swift`) for `zh-Hans`, `zh-Hant`, and `en-US`, falling back to `tesseract` (`chi_sim`/`eng`) if available.
- **Whisper model auto-discovery:** When `CHATVAULT_WHISPER_MODEL` / `whisper_model_path` is unset, `chatvault-mcp index --voice` scans `~/.local/share/chatvault-mcp/models`, `~/.cache/whisper`, `~/.local/share/whisper`, and `~/Library/Application Support/whisper` for `ggml-*.bin` (requires `whisper-cli` on `PATH`), or delegates to `CHATVAULT_TRANSCRIBE_CMD` / `transcribe_cmd`.
- **Chat history FTS5 indexing (`--chats`):** Opt in via `chatvault-mcp index --chats [--session ID] [--limit N]` to cursor-index decrypted chat tables incrementally for `find --kind chat` and `wechat_core_search_all(..., include_index=True)`.

## Continuous Sync Daemon & Salt-Rotation Auto-Heal

- **Foreground incremental watch (`chatvault-mcp sync --watch`):** Watches `db_storage` and its Desktop Chat 4.x subdirectories with `kqueue`, debounces WAL bursts (`--debounce-ms`), runs periodic fallback sweeps (`--fallback-interval`, `--full-sync-interval`), and writes aggregate-only counts to `--status-file`. Pass `--core-only` to watch only `session.db`, `contact.db`, and `message_*.db`.
- **Background macOS LaunchAgent (`chatvault-mcp daemon`):** Install and manage a `KeepAlive` background watcher cleanly:
  ```bash
  chatvault-mcp daemon install [--core-only] [--debounce-ms 300] [--fallback-interval 15]
  chatvault-mcp daemon status [--json]
  chatvault-mcp daemon uninstall [--keep-plist]
  ```
- **Optional account passphrase auto-heal (`keys --save-passphrase`):** When extracting or importing keys via `chatvault-mcp keys --save-passphrase` (supported across LLDB, `--shadow-bootstrap`, `--passphrase-file`, `--passphrase-hex`, and `wcdb-key-tool`/`greenbubbles` `--import`), `chatvault-mcp` can store the 32-byte account passphrase in macOS Keychain (`wechat-mcp-passphrase`, via stdin pipe) or an owner-only `0600` file (`--passphrase-store file`). If the desktop chat client later rotates a shard's SQLCipher salt (for example during `VACUUM`), `SyncManager` automatically derives and verifies the new shard key, updates `keys.json` (`0600`), and decrypts immediately without re-attaching LLDB. *Security note:* opting in allows background Keychain reads via `/usr/bin/security` (or from `0600` `passphrase.key`) without interactive prompts; remove anytime with `chatvault-mcp keys --clear-passphrase`, and verify every shard's Page 1 HMAC health anytime with `chatvault-mcp doctor`.

## Troubleshooting & FAQ

- **`PermissionError: task_for_pid failed with kern_return_t=5` (Hardened Runtime & SIP):** Stock signed macOS Desktop Chat 4.1/4.2 builds use **Hardened Runtime** without `get-task-allow`, so macOS System Integrity Protection (SIP) blocks LLDB / `task_for_pid` attachment even when `sudo DevToolsSecurity -enable` is enabled. Extracting new SQLCipher keys requires relaxing SIP debugging restrictions or attaching to a debug-signed binary copy; meanwhile `chatvault-mcp doctor`, `chatvault-mcp demo`, `chatvault-mcp keys --image-keys-only`, and reading existing `keys.json` / decrypted snapshots all work with stock SIP enabled.
- **`Operation not permitted` reading client container directory:** Grant **Full Disk Access** to your terminal, IDE, or Python runtime in **System Settings → Privacy & Security → Full Disk Access**.
- **`UnsafeLegacyCursor: Maximum server ID is not an incremental cursor`:** In Desktop Chat 4.0+, `server_id` is not globally monotonic across shards. Legacy `since_id` is rejected; use cursor pagination (`wechat_core_messages`) or `wechat_core_events`.
- **Linux and Windows key acquisition (BYOK only, unverified on live desktop clients):** Neither Linux nor Windows has built-in live key extraction (`--method vm`, `--method lldb`, and `--shadow-bootstrap` target macOS). Signing into the desktop client does not create `keys.json`. Supply your own authorized, matching key file or 32-byte raw passphrase via `chatvault-mcp keys --import <file>` (`wxkey`, `wechat-cli`, `wcdb-key-tool`, `greenbubbles`, or standard `keys.json`), `chatvault-mcp keys --passphrase-file <file>`, or `chatvault-mcp keys --discover-external`; without keys, use `chatvault-mcp demo` or `chatvault-mcp import-zip`.
- **`window_sharing` warning on macOS Desktop Chat 4.2.2 (`kCGWindowSharingState=0` / `NSWindowSharingNone`):** The main window blocks screenshots, which only affects screenshot/GUI tooling (such as `wxsend`); local database decryption, sync, search, MCP, and REST reads are unaffected.
- **`database is locked` during decryption:** `chatvault-mcp` reads live WAL frames into memory snapshots; if contention persists, run `chatvault-mcp sync --force`.
