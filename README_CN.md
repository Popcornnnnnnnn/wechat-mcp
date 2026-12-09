# wechat-mcp

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python: >=3.10](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Platform: macOS | Windows (Phase 1)](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20(Phase%201)-lightgrey)](#windows-phase-1-支持与限制)
[![FastMCP Tools](https://img.shields.io/badge/FastMCP-48%20Tools-success)](https://modelcontextprotocol.io/)
[![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-1c1c1e)](https://linux.do/)

[English](README.md) | **简体中文**

面向微信 4.x 的统一 **Model Context Protocol (MCP)** 服务、纯 Python **SQLCipher 4** 解密器、多分片查询引擎、REST API（`:8300`）与防撤回监听器（`GPL-3.0-or-later`）。**macOS（微信 4.0 / 4.1 / 4.2）** 为主支持全功能平台，现已提供 **Windows Phase 1** 支持（`windows-latest` CI 验证），覆盖 BYOK 解密、查询引擎、MCP、REST、`demo` 与 iLink 外发桥接。

## 让 AI Agent 引导你安装配置

不用自己啃文档或猜命令行参数——直接把下面这一句话复制给 **Claude Code、Codex、Cursor、Antigravity 或任意 AI Agent**，它会先只读探测本机环境，再用清晰的选项引导你选安装方式、取钥路线、客户端与可选外发模式：

```text
请按 https://raw.githubusercontent.com/Popcornnnnnnnn/wechat-mcp/main/skills/wechat-mcp-setup/SKILL.md 的流程，先只读检查我的 Mac 环境，再用通俗清晰的选项一步步引导我完成 wechat-mcp 安装与配置，任何修改前先向我确认。
```

也可通过 `npx skills add Popcornnnnnnnn/wechat-mcp` 安装本仓库提供的 Skill（`wechat-mcp-setup` 引导向导与 `wechat-mcp` 日常工作流）。

## 系统架构

```mermaid
flowchart LR
    DB["微信 4.x 分片库 (WCDB SQLCipher 4 + WAL)"] -->|"Mach VM (4.0/4.1) · LLDB · Shadow · BYOK"| DEC["纯 Python SQLCipher 4 + 多分片引擎"]
    DEC -->|"TEMP VIEW UNION + zstd/zlib + privacy_scope"| SERV["CLI · FastMCP (38/48 工具 + SSE) · REST (:8300)"]
    DB -->|"kqueue (macOS) / 轮询"| WATCH["持续增量同步 (watch/daemon) + 查询前自同步 + 防撤回"]
    WATCH --> SERV
```

## 核心特性与版本兼容

- **持续增量同步与密钥自愈**：支持前台 `kqueue` 持续增量同步（`sync --watch` + 防抖 + 跨进程 `flock`）、内置 macOS LaunchAgent 守护管理（`daemon install|status|uninstall`）、MCP 查询前默认增量保鲜（`WECHAT_MCP_AUTO_SYNC`）、`doctor` 逐库 Page 1 HMAC 体检，以及可选 Keychain/`0600` 口令盐轮换自愈（`keys --save-passphrase`）。
- **纯 Python 解密**：内置 AES-256-CBC + PBKDF2-HMAC-SHA512，无需原生 C 扩展；三级 WAL 快照不锁死微信主进程。
- **多分片查询与媒体解码**：跨分片 `ATTACH`/`TEMP VIEW` 联合查询、`Name2Id` 映射、WCDB zstd/zlib 解压、SILK v3 与 `OPUS_RAW_V1` → WAV 音频、XOR/V1/V2 DAT 图片与文档/表情解析。
- **48 个 FastMCP 工具（支持 `--core-only` 精简 38 工具）与 REST API**：38 个标准化核心工具（`wechat_core_*`，含 `wechat_core_resolve_session`、`wechat_core_context`、`wechat_core_unread`、`wechat_core_dossier`、`wechat_core_favorites`、`wechat_core_timeline`、`wechat_core_import_zip`、`wechat_core_imported_search`、文档正文提取 `wechat_core_media_export(extract_text=True)`、原生 MCP 图片直出 `wechat_core_image_derive(return_image=True)` 及按需 OCR/STT）、10 个兼容别名、`wechat-core://events/{group}` 推送与 `:8300` HTTP 接口（含 `/api/open-loops`、`/api/unread`、`/api/recalls`、`/api/index/search?mode=hybrid`，全端点统一执行故障关闭 `privacy_scope`，隐私元数据不可读时返回 HTTP `503`）。
- **未闭环追踪、只读触发器与本地混合语义检索**：跨会话扫描未回复提问、群内 `@我` 与承诺闭环（`open-loops`、`wechat-core://open-loops`、`open_loops_triage` 提示词）；支持 `sync --watch --triggers` / `triggers check` 只读条件通知与回环 Webhook；集成纯离线回环 Ollama/OpenAI 向量与 FTS5 RRF 混合检索（`index --files --embed` / `find --semantic` / `wechat_core_search_all(semantic=True)`）。
- **免关 SIP 转发 ZIP 导入、交互式报表与私有导出**：支持微信 4.1.13+ 合并转发 ZIP 归档入库（`import-zip` / `wechat_core_import_zip`）、零外部依赖交互式 HTML 报表（`report daily|favorites|portrait|style`，支持 `EvidenceValidator` 引文核验）以及 `0600`/`0700` 私有导出（`export obsidian|html|csv|jsonl`），全链路执行 `PrivacyPolicy` 与 `--redact`。
- **跨会话时间线、故障关闭隐私范围与 Agent Skill**：内置 `timeline` CLI 与 `wechat_core_timeline` MCP 工具；统一执行故障关闭（fail-closed）的 `privacy_scope` 规则（`excluded_contacts` / `excluded_groups` / `excluded_tags`、`WECHAT_EXCLUDED_*`），覆盖 MCP、REST（隐私元数据不可读时返回 HTTP `503`）、`open-loops` 与 CLI `find`；支持 `--redact` 敏感信息脱敏、免关 SIP 的 `--shadow-bootstrap`、BYOK 密钥探测/导入（`--discover-external` / `--import` / `--passphrase-hex`），并可通过 `npx skills add Popcornnnnnnnn/wechat-mcp` 安装 Agent Skill。
- **会前人物简报、收藏解析与多模态 FTS5 检索**：本地离线整合私聊、共群、朋友圈、共享文件、撤回记录与未闭环事项（`dossier`）；安全解析 `favorite.db` 收藏（`favorites`）；支持聊天增量全文索引、Apple Vision 图片 OCR、PDFKit/Office 文档正文解析与 Whisper/自定义本地语音转写索引（`index --chats --images --voice --files` / `find`）。
- **原生 MCP 资源与提示词模板**：在保持 48 工具精简 Schema 的同时，提供 `wechat-core://dossier/{contact}`、`wechat-core://open-loops`、`wechat-core://open-loops/{days}`、`wechat-core://favorites`、`wechat-core://index/stats` 等只读资源，以及 `pre_meeting_brief`、`open_loops_triage`、`search_multimodal_recall`、`group_digest` 等提示词模板。
- **双信号防撤回与链接摘要**：结合 `sysmsg` 与消息消失对比留存撤回内容，并提供群聊链接 4 阶段摘要管线。
- **开源发送配套桥接**：受控外发（`send` / `send --stage` 草稿暂存 / `reply` / `send-queue`，支持 `draft_only=True`）可搭配独立开源发送桥 [Popcornnnnnnnn/wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge)（`v0.3.0+`），支持 4.0/4.1 桌面端 OCR 校验投递（`wxsend`）与 4.2+ 官方 1:1 `iLink / ClawBot` 手机主人助手（`/unread`、`/open-loops`、`/summary`、`/find`、`/dossier`、`/recalls`）。

### 功能兼容性与使用前提（macOS 微信 4.0 / 4.1 / 4.2）

| 功能模块 | 4.0 | 4.1 | 4.2 | 依赖条件与实际限制 |
| --- | --- | --- | --- | --- |
| **聊天记录、通讯录、群成员、收藏、人物简报、防撤回** | 支持 | 支持 | 支持 | 需授予终端/IDE **完全磁盘访问权限**，并先通过 `keys.json` 提供 SQLCipher 4 数据库密钥（`wechat_mcp.crypto.decrypt`）。 |
| **数据库密钥提取（`keys`）** | Mach VM / LLDB / Shadow / BYOK | Mach VM / LLDB / Shadow / BYOK | LLDB / Shadow / BYOK | 官方签名版微信启用了 **Hardened Runtime**（无 `get-task-allow`），在默认开启 SIP 的系统上无法直接挂载 LLDB；放宽 SIP 调试限制后，微信 4.1 现已支持 `keys --method vm` 直接从已登录进程活体扫描 WCDB 2.x 32 字节 XOR 掩码 `codec_ctx` 密钥，**无需重启或重登**。在开启 SIP 的机器上，可使用 `keys --shadow-bootstrap`（APFS 影子副本取钥，注：锁定旧版 4.1 在冷启动新登录时可能遇到服务端旧版本弹窗拦截）、`keys --passphrase-hex` 或 `keys --discover-external` / `keys --import`（兼容 `wxkey`、`wechat-cli`、`wcdb-key-tool`、`greenbubbles`）验证并导入密钥。 |
| **朋友圈（`sns.db` 读取与 ISAAC-64 解密）** | 若存在 `sns.db` | 已实测（4.1.12） | 表结构兼容 | `sync --refresh` 通过 macOS 辅助功能发送 **`Cmd+4`** 刷新时间线；`moments_cache_export` 使用的本地缓存路径（`business/sns/bkg`、`cache/.../Sns/Video`）已在 4.1.12 验证，新版 4.2.x 若调整缓存目录可能需适配。 |
| **聊天图片（`image_derive` 与 Apple Vision OCR）** | 自动（`V1` 固定密钥） | 自动（`V2` 离线推导） | 自动（`V2` 离线推导） | 仅处理本地已缓存文件（不从腾讯服务器拉取）。明文 / V1 / XOR 自动解码；4.1/4.2 **V2 `.dat`** 可直接依据本地 `kvcomm` 元数据离线推导并校验 AES/XOR 密钥（`wechat-mcp keys --image-keys-only`），也支持通过 `WECHAT_IMAGE_AES_KEY` 手动覆盖。 |
| **聊天语音（`audio_derive` 与本地转文字）** | 支持 | 支持 | 支持 | SILK v3→WAV 解码依赖可选扩展 `popcornnn-wechat-mcp[media]`（`pilk`，**自 `v0.2.1` 起已随 Homebrew Bottle 内置**；Windows 默认无预编译 wheel）；`OPUS_RAW_V1` 语音流可通过系统 `libopus` 解码为 WAV；语音索引需配置本地 Whisper `ggml-*.bin` 模型（`WECHAT_WHISPER_MODEL`）或自定义 `WECHAT_TRANSCRIBE_CMD`。 |
| **聊天视频（`media_export`）** | 支持 | 支持 | 支持 | 将本地 `msg/video/` 中已下载的 `.mp4` 原样导出为私有文件（`0600`）供 Agent 读取。需先在微信中打开/缓存视频；`wechat-mcp index` 暂不自动抽取视频帧或音轨建索引。 |
| **发消息与自动回复（`send` / `reply` / `send-queue`）** | 外置适配器 | 外置适配器 | 外置适配器 | **默认严格只读；启用后默认开启发送护栏。** 外发必须显式配置外部适配器（可配合开源发送桥 [wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge)），并默认启用白名单限制（仅允许 `filehelper` 与显式配置的 `WECHAT_SEND_ALLOWED_TARGETS`）、禁止群聊与 XML 载荷、正文 ≤500 字、SQLite 原子限流配额（单会话 `10s`、全局 `3s`、`3/分钟`、`25/小时`、`120/天`）、重复/群发去重、可选静默时段与人工审批队列（`send-queue`）及连续 2 次失败自动熔断暂停。护栏旨在降低误发、突发流量与失控循环风险，**并不承诺完全规避平台风控**；详见 [docs/REPLY.md](docs/REPLY.md)。 |

### Windows Phase 1 支持与限制

macOS（微信 4.0 / 4.1 / 4.2）仍是主支持的全功能平台。**Windows Phase 1** 已通过 `windows-latest` CI 验证，当前支持边界明确如下：

- **现已支持**：纯 Python SQLCipher 4 解密、BYOK 密钥导入（`keys --passphrase-hex` / `--import` / `--discover-external`）、`Documents\xwechat_files` 与 Windows 注册表路径自动发现、多分片查询引擎、REST API（`:8300`）、FastMCP 服务、`demo` 沙盒，以及通过 [wechat-send-bridge](https://github.com/Popcornnnnnnnn/wechat-send-bridge) 进行 iLink 外发。
- **Phase 1 限制说明**：
  - **活体取钥**：Windows 原生活体密钥提取（对应 macOS 的 Mach VM / LLDB / Shadow Bootstrap）规划在 **Phase 2**；当前在 Windows 上请使用 BYOK 导入（`keys --import` / `--passphrase-hex`）。
  - **macOS 专属能力与可选解码器**：`daemon install`（LaunchAgent）、`kqueue` 事件驱动监听（Windows 上自动回退为可中断轮询）与 Apple Vision OCR 仅支持 macOS；`pilk` SILK 解码（`popcornnn-wechat-mcp[media]`）默认无 Windows 预编译 wheel。

<details>
<summary><strong>手动安装步骤、CLI 命令与 MCP 客户端配置（供 Agent 或手动排查参考）</strong></summary>

## 前置权限与安装

1. 在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中添加运行 `wechat-mcp` 的终端或 IDE，以读取 `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/`。
2. 启用 LLDB 调试授权（用于 `wechat-mcp keys`；注意官方 Hardened Runtime 版微信在默认 SIP 下仍无法直接挂载，通常还需放宽 SIP 调试限制或对重签名副本取钥）：
   ```bash
   sudo DevToolsSecurity -enable
   sudo dscl . append /Groups/_developer GroupMembership "$(whoami)"
   ```
3. 通过 [Homebrew](https://brew.sh/) 安装（推荐）：
   ```bash
   brew install Popcornnnnnnnn/tap/wechat-mcp
   ```
   Homebrew 7+ 首次安装如提示信任 tap，运行一次 `brew trust --formula popcornnnnnnnn/tap/wechat-mcp` 即可。如当前网络拉取 `ghcr.io` 较慢，改用下方 ~250 KB 的 `uv tool install` wheel 安装会快得多。
   随时检查并升级：
   ```bash
   wechat-mcp upgrade
   ```
   或使用 `uv` / `pip` 从 PyPI（`popcornnn-wechat-mcp`）、GitHub Release wheel 或源码安装：
   ```bash
   uv tool install popcornnn-wechat-mcp   # 或直接沙盒试用：uvx popcornnn-wechat-mcp mcp --demo
   pip install popcornnn-wechat-mcp
   # 或直接从 GitHub Release wheel 安装：
   uv tool install https://github.com/Popcornnnnnnnn/wechat-mcp/releases/download/v0.6.0/popcornnn_wechat_mcp-0.6.0-py3-none-any.whl
   # 或源码安装：
   git clone https://github.com/Popcornnnnnnnn/wechat-mcp.git && cd wechat-mcp
   pip install .                # 或使用 uv: uv pip install -e ".[dev]"
   ```
   安装包同时提供 `wechat-mcp` 与 `popcornnn-wechat-mcp` 两个命令入口。交互式 CLI 命令每 24 小时最多在后台检查一次更新（不会向 `mcp`/`serve` stdio 或非 TTY 输出任何提示）；设置 `WECHAT_MCP_NO_UPDATE_CHECK=1` 可关闭。

## 快速开始

```bash
wechat-mcp doctor                                        # 一键检查完全磁盘访问权限、SIP/LLDB、逐库 Page 1 HMAC、4.2+ 与桥接健康
wechat-mcp setup --interactive                           # 交互式冷启动向导（密钥/沙盒/客户端 + 可选 iLink 桥接）
wechat-mcp setup --verify                                # 只读数据可读性冒烟校验
wechat-mcp setup --outbound --outbound-mode ilink        # 配置本地回环外发桥与白名单（WeChat 4.2+ 推荐 iLink Bot）
wechat-mcp setup --client claude-desktop --demo --write  # 可选：30 秒免 SIP / 免真实数据试用内置沙盒
wechat-mcp setup --client claude-desktop --write         # 自动写入 Claude Desktop / Cursor / Antigravity 配置
wechat-mcp info                                          # 识别当前微信账号与存储路径
wechat-mcp keys --output ~/.config/wechat-mcp/keys.json  # 提取数据库与 V2 图片密钥（可选加 --save-passphrase 开启自动自愈）
wechat-mcp keys --method vm                              # 活体 Mach VM 取钥（支持 4.1 XOR 掩码 codec_ctx，无需重启微信）
wechat-mcp keys --shadow-bootstrap                       # 免关 SIP：通过 APFS 影子副本捕获密钥
wechat-mcp keys --discover-external                      # 探测外部 BYOK 密钥/口令文件
wechat-mcp keys --import ./keys.json                     # 校验并合并外部 BYOK 密钥或口令
wechat-mcp keys --image-keys-only                        # 无需挂载微信进程，离线推导 V2 图片密钥
wechat-mcp sync                                          # 同步 WAL 并解密全部分片
wechat-mcp sync --watch --core-only                      # 通过 kqueue 持续增量同步核心库
wechat-mcp daemon install                                # 安装 KeepAlive macOS LaunchAgent 后台持续增量同步
wechat-mcp daemon status                                 # 查看后台守护进程状态与最近汇总计数
wechat-mcp timeline --limit 50 --redact                  # 跨会话统一时间线检索与脱敏
wechat-mcp import-zip ./wechat-export.zip --json         # 导入合并转发 ZIP 到私有 SQLite + FTS5
wechat-mcp report daily --days 7 --redact -o digest.html # 生成零依赖交互式 HTML 日报
wechat-mcp export obsidian --session wxid_alice -o vault # 私有导出 Obsidian Markdown (0600/0700)
wechat-mcp send filehelper "草稿预览" --stage            # 仅暂存草稿或进入审批队列，不直接发出
wechat-mcp mcp --transport stdio                         # 启动 FastMCP stdio 服务（可加 --demo / --core-only）
wechat-mcp api                                           # 启动 REST API (127.0.0.1:8300)
wechat-mcp recall --interval 2.0                         # 持续防撤回监控
wechat-mcp dossier "Alice"                               # 生成离线会前联系人简报
wechat-mcp favorites -q "路线图"                         # 检索已解析的微信收藏
wechat-mcp index --chats --images --files --embed     # 构建 FTS5 + 回环向量索引（含文档与苹果 Vision OCR）
wechat-mcp find "报销" --semantic                        # 纯离线 RRF 混合语义检索
wechat-mcp find "预算" --kind chat --index-only          # 仅筛选 FTS5 中已建索引的聊天记录
wechat-mcp open-loops --days 14                          # 查看待回复提问、群聊 @我 与未闭环承诺
wechat-mcp triggers check --dry-run                      # 只读空跑检查监听触发规则（不写入状态文件）
wechat-mcp serve --mode all --port 8300 --mcp-port 8301  # 同时启动 REST (:8300) 与 SSE (:8301)
```

REST 客户端需要 Bearer Token，见 [REST 认证配置](docs/CONFIG.md#rest-authentication-and-private-files)。

MCP 客户端最简配置（完整环境变量与客户端示例见 [docs/CONFIG.md](docs/CONFIG.md)）：

```json
{
  "mcpServers": {
    "wechat": { "command": "wechat-mcp", "args": ["mcp", "--transport", "stdio"] }
  }
}
```

</details>

## 文档索引与协议

- [FastMCP 与 REST 接口全览](docs/TOOLS.md) — 48 个 MCP 工具参数、Resources 与 Prompts、SSE 推送与 REST 接口
- [配置、客户端接入与排查](docs/CONFIG.md) — `config.example.json`、环境变量（含 `WECHAT_MCP_AUTO_SYNC`、`WECHAT_MCP_AUTO_SYNC_INTERVAL`、`WECHAT_EXCLUDED_*`、`WECHAT_LIVE_SQLCIPHER`、Whisper/STT 与外发护栏）、客户端配置与 FAQ
- 持续增量同步：`wechat-mcp sync --watch`（支持 `--core-only`、`--debounce-ms`、`--fallback-interval`、`--full-sync-interval`、`--status-file`）、内置 macOS LaunchAgent 守护进程（`wechat-mcp daemon install|status|uninstall`）、可选 Keychain/0600 口令盐轮换自愈（`keys --save-passphrase` / `--clear-passphrase`）、`doctor` 逐库 Page 1 HMAC 体检，以及 MCP 查询前默认增量自同步（`WECHAT_MCP_AUTO_SYNC`、`WECHAT_MCP_AUTO_SYNC_INTERVAL`）
- Agent Skill 安装：`npx skills add Popcornnnnnnnn/wechat-mcp`（[SKILL.md](skills/wechat-mcp/SKILL.md)）
- [自动回复与外发安全护栏](docs/REPLY.md) — 规则管线、`SendSafetyPolicy` 限流配额、熔断器与 `send-queue` 审批 CLI
- 基于 [GPL-3.0-or-later](LICENSE) 开源协议发布
- 社区支持：[LINUX DO](https://linux.do/)
