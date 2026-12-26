# 微信版本 × 取钥方法兼容性

每次微信桌面端版本或 build 变化，先确认「取钥是否仍可用」。维护者只运行检查脚本并读取 JSON，不需要做逆向；矩阵文件是 [`docs/key-compatibility.json`](key-compatibility.json)，schema 为 `chatvault.key-compatibility.v1`。

## 快速检查：`status`

`status` 只读检测当前系统版本、`/Applications/WeChat.app` 的版本与 build、仓库内 chatvault-mcp 版本，并在矩阵中按 `(platform, platform_version, wechat_version, wechat_build)` 查询已验证的方法：系统版本精确匹配优先；历史记录中 `platform_version` 为 `null` 时可作为兼容回退；其他系统版本不会误报为 `verified`。它不会附加进程或真正取钥，也不读取聊天内容。

```bash
python tools/key_compat.py status
python tools/key_compat.py status --json
python tools/key_compat.py status --wechat-app /path/to/WeChat.app --json
```

退出码：`0` 表示当前 build 至少有一个 `pass` 方法；`2` 表示未验证，输出会明确提示「取钥待重新验证」，适合作为 CI gate。非 macOS 或缺少 `WeChat.app` 时会返回未验证结果而不崩溃。

## 真机验证：`check`

`check` 会真正尝试取钥。它使用临时目录中的 keys 文件，不会覆盖用户配置的 `keys.json`，也不会写入用户的 decrypted 目录；输出的 JSON 摘要包含平台/系统版本、微信版本与 build、`wechat_app` 路径、数量、耗时、错误码与脱敏说明，不打印密钥或密钥哈希。在真机运行前需取得用户授权，尤其是 `shadow` 可能启动 shadow WeChat。

```bash
python tools/key_compat.py check --method lldb --timeout 60 --json
python tools/key_compat.py check --method lldb --db-dir /path/to/db_storage --wechat-app /path/to/WeChat.app --json
python tools/key_compat.py check --method lldb --notes "隔离配置实测" --write --json
```

判定 `pass` 需要：目标库中所有核心库（`contact/contact.db`、`session/session.db`，以及非空的 `message/message_<数字>.db` 分片）的密钥都通过 Page 1 HMAC，且本次返回的数据库密钥条目全部通过 HMAC。单页且无非空 `-wal` 的 `message_<数字>.db` 视为未打开空库，不要求密钥；`favorite_fts`、`unspportmsg`、`third_app_icon`，以及 `message_fts.db`、`message_resource.db` 等辅助/非核心库缺少密钥不会阻止 `pass`。目标库中没有任何核心库时返回 `no_core_db_key`；存在核心库但缺少其密钥时返回 `core_db_keys_missing`。`--write` 仅在 `pass` 时原子更新矩阵，按 `(platform, platform_version, wechat_version, wechat_build)` 合并当前记录并保留其他 method、其他版本与其他系统历史。成功退出码 `0`，失败退出码 `1`。

## 更新工作流

1. 微信更新后运行 `python tools/key_compat.py status --json`。
2. 若为 `unverified`（矩阵中当前版本/build 没有 `pass` 方法），经用户允许后在真机运行 `python tools/key_compat.py check --method lldb --write`（可按需加 `--notes`）。
3. 检查并提交更新后的 `docs/key-compatibility.json`，并同步 `docs/KEY_COMPATIBILITY.md` 的当前矩阵表（测试会校验两者一致）。
4. 若 `check` 失败，保留失败错误码并把问题交给逆向负责人，不要只改状态为通过。

## 方法说明

| 方法 | 做什么 | SIP / root 情况 |
| --- | --- | --- |
| `lldb` | 通过 LLDB 附加微信进程，利用断点钩子或初始内存扫描捕获密钥，并用数据库 Page 1 HMAC 验证。 | 取决于签名、Hardened Runtime 与系统调试权限；SIP 可能阻止附加，是否可用以矩阵实测为准。 |
| `vm` | 用纯 Python Mach VM API 扫描微信进程内存中的密钥候选并与数据库匹配。 | `task_for_pid` 通常需要 root 或相应调试权限；非 root 可能返回 `kern_return_t=5`。 |
| `shadow` | 复制并临时启动 shadow WeChat，通过 LLDB 捕获 passphrase 后离线派生并验证各库密钥。 | 不需要放宽 SIP，但会启动 shadow 客户端且步骤较重。 |

## 当前矩阵

以下内容与 [`key-compatibility.json`](key-compatibility.json) 一致（由测试校验）；`checked_at` 使用本地日期，`checked_at`、`chatvault_version` 或计数为 `-` 表示历史记录中未记录，不作补造。

| 平台 / 系统版本 | 微信版本 (build) | 方法 | 状态 | checked_at | chatvault | verified/total | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| macOS 27.3.1 | 4.2.2 (270861) | `lldb` | pass | 2026-12-27 | 0.9.2 | 22/25 | 隔离全新配置 HMAC 22/22、核心库同步 7/7；另外 3 个未打开库无密钥。 |
| macOS 27.3.1 | 4.2.2 (270861) | `vm` | unverified | - | - | - | 非 root 运行 task_for_pid 返回 kern_return_t=5；待以 root 权限验证。 |
| macOS 27.3.1 | 4.2.2 (270861) | `shadow` | unverified | - | - | - | 尚未在本机实测。 |
| macOS（版本未记录） | 4.2.1 (270604) | `lldb` | pass | 2026-12-13 | - | 19/19 | 历史记录：lldb 已成功；docs/PROGRESS.md 记录 2026-12-13 在 4.2.1 (270604) 上提取并 HMAC 验证全部 19 个 SQLCipher 数据库；chatvault 版本未记录。 |
| macOS（版本未记录） | 4.2.1 (270604) | `vm` | unverified | - | - | - | 历史未记录。 |
| macOS（版本未记录） | 4.2.1 (270604) | `shadow` | unverified | - | - | - | 历史未记录。 |

## 结果边界

一次真机 `pass` 只代表该次测试的机器、系统版本、微信版本/build 与账号数据状态，不代表所有机器或未来版本；`unverified` 也不等于方法不兼容。矩阵只记录版本、方法、日期、chatvault 版本、脱敏后的数量与简短说明，不记录账号、wxid、密钥或密钥哈希。
