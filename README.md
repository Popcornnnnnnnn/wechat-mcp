<!-- mcp-name: io.github.Popcornnnnnnnn/chatvault-mcp -->
# ChatVault MCP

**简体中文** | [English](README_EN.md)

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python: >=3.10](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%2F%20Linux%20%E6%B5%8B%E8%AF%95%E4%B8%AD-lightgrey)](#平台与版本支持)
[![MCP 工具 50/40](https://img.shields.io/badge/MCP%20%E5%B7%A5%E5%85%B7-50%20%2F%2040-success)](docs/TOOLS.md)
[![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-1c1c1e)](https://linux.do/)

**让 AI 帮你查、整理和总结自己的聊天记录。** ChatVault 在你自己的电脑上读取桌面聊天客户端 4.x 的本地数据，再交给 Claude、Codex、Cursor 等 AI 工具使用。

- **数据留在本机**：解密、索引和搜索都在本地完成，没有遥测。你接入的 AI 会看到它查到的内容，是否联网取决于你用的模型。
- **默认只读**：不修改聊天客户端，不改原始数据。发送消息要你自己开启。
- **主要支持 macOS**（客户端 4.0 / 4.1 / 4.2）。Windows 和 Linux 在测试阶段：目前只用模拟数据测过，需要自备数据库密钥。

装好后，可以直接这样问：

> - 今天有哪些消息我还没回？按重要程度排一下。
> - 上个月谁跟我提过报销？把原话和前后文找出来。
> - 明天要见 Alice，帮我整理最近三个月聊过什么、还有哪些事没办完。
> - 这个群今天聊了 300 条，总结一下结论和要我做的事。
> - 他刚才撤回了什么？（需提前开启防撤回监听）

## 支持哪些功能

标着「需开启」的功能默认关闭，其余功能装好并完成同步后即可使用。

### 查聊天记录

| 功能 | 能做什么 |
| --- | --- |
| **全局搜索** | 跨所有私聊和群聊搜索，可按会话、时间、发送人和消息类型筛选 |
| **语义搜索**（需开启） | 不记得原话也能按意思找，向量由本机的 Ollama 或兼容服务生成 |
| **上下文与回复串** | 查看某条消息的前后文，把群里的引用回复串成完整讨论 |
| **未读整理** | 汇总未读会话，附最近几条消息预览 |
| **时间线** | 把所有会话按时间排在一起，回顾某一天发生了什么 |
| **防撤回**（需开启） | 提前运行监听后，撤回的消息会保存在本地，并按原位置显示在查询和导出结果里 |
| **卡片消息详情** | 读取转账、红包、小程序、链接、群公告、拍一拍和合并转发里的内容 |
| **服务号消息**（需开启） | 读取和搜索付款通知、物流提醒等模板卡片，以及图文推送 |
| **导入聊天压缩包** | 导入客户端导出的合并转发 ZIP，不需要数据库密钥也能搜索 |

### 图片、语音和文件

| 功能 | 能做什么 |
| --- | --- |
| **看图** | 解开本地加密图片，让支持看图的 AI 直接查看 |
| **图片文字识别** | 提取截图和照片里的文字，可建立索引后搜索 |
| **语音转文字** | 直接使用客户端已经转好的文字，也可以用本机 Whisper 转写 |
| **文件正文** | 提取 PDF、Office 和文本文件的内容 |
| **媒体导出** | 导出已缓存在本机的图片、语音、视频和文件 |

### 朋友圈、收藏和群

| 功能 | 能做什么 |
| --- | --- |
| **朋友圈** | 浏览和搜索已缓存的动态，包括分享链接、视频号卡片和地点，并导出图片与视频 |
| **朋友圈互动**（需开启） | 查看互动通知里的点赞和评论 |
| **收藏** | 搜索收藏的消息、链接、笔记和聊天记录 |
| **群成员** | 查看群主和成员名单 |
| **群接龙**（需开启） | 查询接龙内容和参与人 |
| **好友申请**（需开启） | 查询收到和发出的好友申请 |
| **通话记录** | 列出语音和视频通话，可只看未接 |

### 人和待办

| 功能 | 能做什么 |
| --- | --- |
| **联系人** | 按昵称、备注或标识查找，重名时列出候选让你确认 |
| **见面前简报** | 汇总与某人的私聊、共同群、朋友圈和收藏 |
| **关系分析** | 看联系频率、多久没联系、共同群，或比较两位联系人 |
| **未完成事项** | 找出没回的私聊、群里 @你 的消息和答应过还没做的事 |

### 自动化和导出

| 功能 | 能做什么 |
| --- | --- |
| **持续同步** | 后台增量更新，可设为登录后自动运行 |
| **关键词提醒**（需开启） | 新消息符合规则时弹出通知、存档，或调用本机 Webhook |
| **报告** | 生成可离线打开的 HTML 日报、收藏报告、人物画像和聊天风格报告 |
| **导出** | 导出为 Obsidian、HTML、CSV 或 JSONL |
| **发送消息**（需开启） | 先存草稿再由你确认，或通过官方 iLink Bot 发给白名单里的一对一会话 |
| **自动回复**（需开启） | 按你写的规则回复，带白名单、频率限制和人工审核队列 |
| **通话助手**（实验） | macOS 手动接听，默认本地处理、静音接听，需要另装尚未随包发布的驱动。可显式选择 `--route speaker` 外放。用 `--view` 实时查看双方对话，逐字稿默认不保存，启用 `--save-transcript` 后文本只保存在本机。可选 GPT-Live 会把通话音频发给 OpenAI，约 0.05 美元/分钟。即使 `store:false`，滥用监测数据仍可能保留最多 30 天。请按当地规定告知来电人并取得必要同意。[设置](docs/TOOLS.md#call-assistant-on-macos) |
| **通话 Agent**（需开启） | v0.9.2 不含此功能，请按[源码试用步骤](docs/CONFIG.md#call-agent)安装。使用 GPT-Live 时，可分别开启公开资料、通话中打字指导 AI 和本机待办。比如你打「问他几点到」，看 AI 怎么接话。公开资料和指示会发给 OpenAI，任何来电人都可能听到。即使逐字稿关闭，开启待办也会保存留言摘录。 |

### 隐私和接入

| 功能 | 能做什么 |
| --- | --- |
| **隐藏名单** | 按联系人、群或标签隐藏内容，查询、统计和导出都会遵守。设置读不出来时会拒绝读取 |
| **脱敏** | 在支持的命令和工具里遮盖手机号、邮箱、证件号和链接 |
| **只读模式** | 用 `--read-only` 只开放读取类工具 |
| **防提示词注入** | 把聊天内容标记为不可信数据，拦下可疑的跨会话外发 |
| **多账号** | 每个账号使用独立的配置、密钥、同步和 MCP 服务 |
| **MCP** | 默认 50 个工具，精简模式 40 个，另有 8 个资源和 4 个提示词。支持 stdio、HTTP 和 SSE |
| **REST API** | 供脚本和其他程序调用，带令牌认证 |
| **桌面工作台**（可选） | 独立的中英文 macOS 应用，用来试算回复规则和查看提醒 |

每个工具的参数和开启方法见 [工具文档](docs/TOOLS.md) 和 [配置文档](docs/CONFIG.md)。

## 安装

### 让 AI 帮你装（推荐）

把这句话发给 Claude Code、Codex、Cursor 或 Antigravity。它会先只读检查环境，修改前再问你：

```text
请按 https://raw.githubusercontent.com/Popcornnnnnnnn/chatvault-mcp/main/skills/chatvault-mcp-setup/SKILL.md 的流程，先只读检查我的 Mac 环境，再用通俗清晰的选项一步步引导我完成 ChatVault MCP 安装与配置，任何修改前先向我确认。
```

### 先用演示数据试试

不需要聊天数据，也不需要密钥：

```bash
uvx --from popcornnn-chatvault-mcp chatvault-mcp mcp --demo
```

### 自己安装

```bash
brew install Popcornnnnnnnn/tap/chatvault-mcp
chatvault-mcp setup --interactive
```

也可以用 `uv tool install popcornnn-chatvault-mcp`。权限设置、常用命令和客户端配置见下方折叠内容。

### Agent Skill 和插件

- Skill：`npx skills add Popcornnnnnnnn/chatvault-mcp`
- Claude Code 插件：`claude plugin install chatvault-mcp --marketplace Popcornnnnnnnn/chatvault-mcp`
- Antigravity 插件（本地克隆目录）：`agy plugin install ./plugins/chatvault-mcp`

<details>
<summary><strong>手动安装、常用 CLI 命令与最简 MCP 配置</strong></summary>

### 前置权限与安装

1. 在 **系统设置 → 隐私与安全性 → 完全磁盘访问权限** 中授权你的终端或 IDE 读取本地桌面聊天客户端 4.x 容器目录（完整路径见 [docs/CONFIG.md](docs/CONFIG.md)）。
2. 如需活体取钥，启用 LLDB 调试授权：
   ```bash
   sudo DevToolsSecurity -enable
   sudo dscl . append /Groups/_developer GroupMembership "$(whoami)"
   ```
3. 通过 Homebrew（macOS 推荐）、`uv` 或 `pip` 安装：
   ```bash
   brew install Popcornnnnnnnn/tap/chatvault-mcp
   # 或使用轻量 wheel 快速安装：
   uv tool install popcornnn-chatvault-mcp
   pip install popcornnn-chatvault-mcp
   # 或免数据 30 秒体验内置沙盒：
   uvx --from popcornnn-chatvault-mcp chatvault-mcp mcp --demo
   ```
   如果 Homebrew 6.0+ 提示该 formula 未受信任，运行 `brew trust --formula popcornnnnnnnn/tap/chatvault-mcp` 后重试。
   升级运行 `chatvault-mcp upgrade`；设置 `CHATVAULT_MCP_NO_UPDATE_CHECK=1` 可关闭每日交互式更新提示。

### 常用 CLI 命令

```bash
chatvault-mcp doctor                                            # 一键检查权限、SIP/LLDB、Page 1 HMAC 与桥接健康
chatvault-mcp setup --interactive                               # 交互式向导 + --verify + 可选 iLink 桥接
chatvault-mcp setup --client claude-desktop --write             # 写入 JSON 客户端配置（Claude Desktop / Cursor / Antigravity / Windsurf / OpenClaw；Codex / Claude Code 仅支持 --print）
chatvault-mcp keys -m lldb -o ~/.config/chatvault-mcp/keys.json # 4.2+ 免 sudo LLDB 活体取钥（4.1 可用 -m vm，或 --shadow-bootstrap / --import）
chatvault-mcp keys --image-keys-only                            # 离线推导 V2 .dat 图片密钥
chatvault-mcp sync --watch --core-only                          # kqueue 持续增量同步核心库
chatvault-mcp recall --interval 2.0                             # 双信号防撤回实时监听与本地归档
chatvault-mcp daemon install                                    # 安装 KeepAlive macOS LaunchAgent
chatvault-mcp index --chats --images --files --embed            # 构建 FTS5 + 本地回环向量索引
chatvault-mcp find "报销" --semantic                            # 纯离线 RRF 混合语义检索
chatvault-mcp dossier "Alice"                                   # 生成离线会前人物简报
chatvault-mcp open-loops --days 14                              # 查看未回复私聊、群内 @我 与未闭环承诺
chatvault-mcp timeline --limit 50 --redact                      # 跨会话时间线检索与敏感信息脱敏
chatvault-mcp import-zip ./chat-export.zip --json               # 免关 SIP 导入合并转发 ZIP
chatvault-mcp report daily --days 7 --redact -o digest.html     # 生成零依赖交互式 HTML 日报
chatvault-mcp export obsidian --session wxid_alice -o vault     # 私有导出 Obsidian Markdown (0600/0700)
chatvault-mcp send filehelper "草稿预览" --stage                # 4.2+ 默认外发：只暂存草稿，不代按发送
chatvault-mcp companion session-counts --config source.json     # inode 强绑定单账号只读会话统计
chatvault-mcp maintenance diagnose                              # 免登录启动与包完整性自检
chatvault-mcp maintenance isolation a.json b.json --strict      # 校验多账号存储配置完全隔离
chatvault-mcp mcp --transport stdio --core-only                 # 启动 FastMCP stdio 服务（40 核心工具；去掉 --core-only 为 50 工具）
chatvault-mcp serve --mode all --port 8300 --mcp-port 8301      # 同时启动 REST API (:8300) 与 FastMCP SSE (:8301)
```

### 最简 MCP 客户端配置

```json
{
  "mcpServers": {
    "chatvault": { "command": "chatvault-mcp", "args": ["mcp", "--transport", "stdio", "--core-only"] }
  }
}
```

REST Bearer Token、完整环境变量（`CHATVAULT_*`，兼容旧环境变量）、MCP API 兼容说明与多客户端配置示例见 [docs/CONFIG.md](docs/CONFIG.md)。

</details>

## 平台与版本支持

**macOS 客户端 4.2.2（270861）**：已有配置可以继续读库。全新配置能否首次访问本地库仍[待验证](CONTRIBUTING.md#client-update-checks)。该版本主窗口禁止截图，不影响已有配置读库。

**Linux 与 Windows 均尚未在真实桌面聊天客户端上验证，且均无内置活体取钥能力。** 两个平台都在测试阶段，自动测试只使用模拟数据库。在 Linux 或 Windows 登录桌面客户端不会自动生成密钥文件，ChatVault 也无法自行读取数据库密钥；用户必须自备授权且与本机库匹配的密钥文件或 32 字节原始口令（`keys --import` / `keys --passphrase-file` / `keys --discover-external`），否则仅可使用 `demo` 或 `import-zip`。

| 能力 | macOS 4.0 | macOS 4.1 | macOS 4.2 | Windows（测试中，仅模拟数据） | Linux（测试中，仅模拟数据） |
| --- | --- | --- | --- | --- | --- |
| 解密、查询、MCP、REST、`demo` | 支持 | 支持 | 支持（4.2.2 仅验证已有配置读库） | 支持 | 支持 |
| 活体取钥（`vm` / `lldb` / `shadow`） | 支持 | 支持 | 4.2.2 待验证 | 自备密钥导入 | 自备密钥导入 |
| V2 `.dat` 图片离线推导密钥（`kvcomm`） | V1 固定密钥 | 支持 | 支持 | 自备或手动指定 | 自备或手动指定 |
| 朋友圈（`sns.db` + 缓存导出） | 有库则支持 | 已实测（4.1.12） | 已实测（4.2.1） | 有 `sns.db` 可读 | 有 `sns.db` 可读 |
| 实时增量同步（`kqueue` / LaunchAgent） | 支持 | 支持 | 支持 | 轮询，可选计划任务登录自启 | 轮询，暂无自启 |
| Apple Vision OCR / `pilk` 语音扩展 | 支持 | 支持 | 支持 | 无 Vision OCR；默认无 `pilk` wheel | 可用 Tesseract；`pilk` 可选 |
| 外发消息 | `wxsend` / iLink | `wxsend` / iLink | iLink + `--stage` | iLink 桥接 | 未验证 |

### Windows 后台同步

仅通过合成数据测试，尚未验证 Windows 真实桌面聊天客户端。配置中的 `db_dir`、`keys_file`、`decrypted_dir` 和 `runtime_dir` 需使用绝对路径。

使用包含 `pythonw.exe` 的固定 Python 环境。普通用户运行
`chatvault-mcp daemon task install --config "C:\ChatVault\config.json"` 即可立即启动，并在登录时自动启动。
任务计划程序每分钟检查一次，进程退出后自动重新启动，运行中不会重复启动。
用 `daemon task status --json` 查看进程状态，`daemon task stop` 停止并禁用自动启动，重新执行安装命令即可恢复。
更换配置路径或删除 Python 前先运行 `daemon task uninstall`。多账号分别指定不同的 `--label`，同一账号的各命令使用相同标签。

## 不支持什么

- **不修改聊天客户端**：不注入、不破解，也不帮你多开。因此撤回的消息只会显示在 ChatVault 的结果里，不会出现在客户端窗口中。
- **不能在后台给普通好友或群发消息**：官方 iLink Bot 只支持一对一的 Bot 对话。
- **不能发送引用回复，也不能从服务器补下载原图**：只处理已经缓存在本机的文件。
- **不绕过系统保护**：如果系统或客户端不允许读取密钥，请保留这些保护。你仍然可以导入 ZIP 或使用演示数据。

## 多账号隔离

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/multi-account-zh-dark.svg">
  <img alt="ChatVault MCP 多实例与多账号隔离架构" src="docs/assets/multi-account-zh-light.svg">
</picture>

- **全链路账号隔离**：每个运行中的桌面聊天客户端 4.x 账号使用独立配置、`keys.json`、解密快照目录、LaunchAgent 同步守护、命名 MCP 服务实例（如 `chatvault` 与 `chatvault-b`）以及可选的独立 iLink 桥接。
- **故障关闭防串号**：`chatvault-mcp maintenance isolation` 校验两套存储路径无重叠；`chatvault-mcp companion session-counts` 强绑定源文件设备号与 inode，跨号读取直接返回 `snapshot_mismatch`。
- **全程不抢桌面焦点**：实时同步走 `kqueue`，4.2+ 取钥走免 sudo LLDB 活体内存扫描，双号收发走官方 iLink 后台通道，零模拟点击。

## 系统架构

ChatVault 先把客户端的加密数据库同步成本机的解密副本，再在副本上搜索和建立索引，最后通过 MCP、REST 或命令行提供给你。解密由内置的纯 Python SQLCipher 4 实现完成。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-zh-dark.svg">
  <img alt="ChatVault MCP 系统架构" src="docs/assets/architecture-zh-light.svg">
</picture>

## 文档

| 需要什么 | 对应文档 |
| --- | --- |
| 全部 50/40 个 FastMCP 工具参数、Resources、Prompts、Streamable HTTP、SSE 与 REST 接口 | [docs/TOOLS.md](docs/TOOLS.md) |
| 配置文件、环境变量、隐私范围、REST 认证、客户端接入与 FAQ | [docs/CONFIG.md](docs/CONFIG.md) |
| 外发消息、iLink 桥接、安全护栏、`send-queue`、P1 操作回执与旧队列迁移 | [docs/REPLY.md](docs/REPLY.md) |
| 多账号连接配置、Swift Companion、`session-counts` 与 Streamable HTTP | [docs/COMPANION.md](docs/COMPANION.md) |
| 可选双语 macOS 独立桌面工作台 | [docs/DESKTOP.md](docs/DESKTOP.md) |
| 通讯录、群聊、朋友圈 ZIP 导出与合成社交预演 | [docs/SOCIAL.md](docs/SOCIAL.md) |
| 私有媒体检索、断点续传导出任务与获取限制 | [docs/MEDIA_JOBS.md](docs/MEDIA_JOBS.md) |
| 精确消息查询与离线动作预演 | [docs/MESSAGE_ACTIONS.md](docs/MESSAGE_ACTIONS.md) |
| 维护命令、多账号存储隔离校验、缓存清理与离线构建验证 | [docs/MAINTENANCE.md](docs/MAINTENANCE.md) |
| 独立能力路线图（P0–P7）、双号边界与实测验收记录 | [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PROGRESS.md](docs/PROGRESS.md) |
| Agent Skill 工作流（`npx skills add Popcornnnnnnnn/chatvault-mcp`） | [skills/chatvault-mcp/SKILL.md](skills/chatvault-mcp/SKILL.md) |

基于 [GPL-3.0-or-later](LICENSE) 开源协议发布。社区讨论：[LINUX DO](https://linux.do/)。
