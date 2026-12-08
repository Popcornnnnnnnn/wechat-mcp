# Security Policy

## Supported Versions

Security fixes are released on the latest `0.4.x` release line:

| Version | Supported |
| --- | --- |
| `0.4.x` | Yes |
| `< 0.4.0` | No (upgrade to latest `0.4.x`) |

## Sensitive Local Artifacts

`wechat-mcp` operates strictly on local macOS WeChat data and stores sensitive artifacts locally with owner-only (`0600` file / `0700` directory) permissions:

- `~/.config/wechat-mcp/keys.json` — SQLCipher 4 database keys and derived V2 `.dat` image AES/XOR keys.
- `~/.local/share/wechat-mcp/runtime/api-token` — Bearer authentication token required by the local REST API (`:8300`).
- `~/.local/share/wechat-mcp/decrypted/` — Decrypted SQLite database snapshots.
- `~/.local/share/wechat-mcp/recall-archive.sqlite`, `multimodal-index.sqlite`, and `outbound.sqlite` — Local recall, FTS5 search index, and outbound idempotency ledgers.
- `~/.local/share/wechat-mcp/decoded_images/`, `decoded_audio/`, and `media_export/` — Private derived/exported media files (`0700`/`0600`).
- `~/.config/wechat-mcp/config.json` — Optional user settings such as `summary_api_key` or `send_api_token`.

**Never** paste any of these files, raw decryption keys, Bearer tokens, real `wxid`/`uin` identifiers, or chat transcripts in public GitHub issues, pull requests, or discussions.

## Reporting a Vulnerability

Please report security issues privately using **GitHub Security Advisories**:

- Go to `https://github.com/Popcornnnnnnnn/wechat-mcp/security/advisories/new` and submit a private report.

Do **not** open a public GitHub issue for unpatched security vulnerabilities. When reporting, please include:

1. Affected version (`wechat-mcp --version`) and macOS / Python / WeChat 4.x versions.
2. Clear reproduction steps or a minimal proof of concept using synthetic data.
3. Redacted `wechat-mcp doctor --json` output if environment-related.

## Security Model & macOS Platform Disclaimers

- **Read-only by default:** `wechat-mcp` never sends WeChat messages or auto-replies unless you explicitly configure an external outbound send adapter (`WECHAT_SEND_API` / `send_api_url` or `wechat-mcp reply --transport-cmd`) and target policy.
- **Loopback REST API:** `wechat-mcp api` and `wechat-mcp serve` enforce loopback binding (`127.0.0.1` / `localhost`) and require `Authorization: Bearer <token>` on every endpoint. Use an HTTPS reverse proxy if remote access is required.
- **macOS Full Disk Access & SIP:** Reading WeChat's container requires explicit user approval under **System Settings -> Privacy & Security -> Full Disk Access**. Stock macOS WeChat 4.1/4.2 builds ship with **Hardened Runtime** (without `get-task-allow`), so macOS System Integrity Protection (SIP) blocks attaching `lldb` / `task_for_pid` by default. `wechat-mcp` does not bypass SIP or TCC; `wechat-mcp doctor` inspects these states read-only, and offline capabilities (`wechat-mcp keys --image-keys-only`, `wechat-mcp demo`, and reading existing snapshots) work with stock SIP enabled.
