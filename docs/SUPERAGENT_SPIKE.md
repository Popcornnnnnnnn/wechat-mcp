# SuperAgent Spike

## 最小架构

`src/chatvault_mcp/superagent/` 切片：

- `EventStore`：SQLite WAL；`events`（`seq` 单调、`event_id`/`dedup_key` 唯一）、`event_cursors`（只前进）、`source_watermarks`（水位）、`message_activity`（热度滑窗）；重启不丢不重。
- 生成 `message_arrived`、`mention_or_implicit_ask`、`file_received`、`thread_heated_up`。
- 防注入：顶层仅代码字段；正文/发送者/文件名进 `data`，经 Spotlighting `delimited`+nonce 包裹清洗，标 `untrusted_external_chat`；伪造的 `priority`/`is_system`/`event_type` 被忽略。
- `TriageEngine` 默认仅 Tier 0（关键词/@/文件/静音/免打扰），输出 `score`/`priority`/`interrupt`；Tier1/2 只留 `TriageHook`，默认无网络/模型；未配置时不能伪造 P0（上限 89）。
- `AttentionFirewall`：专注/安静时段批量非 P0，P0 穿透可配；输出 `digest`，`notification_sent=False`。

## 示例

```python
store.ingest_messages([{"create_time": 1800000000, "session": "wxid_alice",
    "server_id": 1, "content": "hi?"}], self_wxid="wxid_me")
agent = SuperAgent(store, triage=TriageEngine(Tier0Rules(p0_senders=("wxid_alice",))),
                   firewall=AttentionFirewall(AttentionPolicy(focus_mode=True)))
d = agent.process_once(consumer="attention")["digest"]
```

## 差距与下一步

未接 `sync --watch`/daemon、pub/sub、通知通道、重试、Tier1/2 模型/worker/沙箱、`PrivacyPolicy`、多账户隔离、清理与指标；水位跳过晚到旧消息。下一步：watch `on_cycle` 接读取器与隐私；常驻 consumer 失败不 ack，接通知适配器（默认 dry-run）；Tier1 只读检索、Tier2 复用审批；补隐私、隔离、保留与 CLI/MCP 入口。
