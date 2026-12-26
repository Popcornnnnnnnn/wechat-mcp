# 记忆图谱 Spike（#63）

现有 reader/dossier/open_loops 支持隐私过滤的消息读取与瞬态承诺识别，reports/evidence 有引用校验，multimodal_index 提供私有 SQLite 范式；缺口是持久 typed 图谱、bi-temporal 取代、精确证据、增量水位。本切片：规则抽取 + SQLite 图存储 + 证据/隐私过滤 + 查询，无网络/模型依赖。

## 已实现
- 表：graph_nodes（8 类节点）、graph_edges（valid_from/valid_to/superseded_by/recorded_at）、graph_evidence（session_id/server_id/local_id/snippet）、memory_batches/processed_messages/watermarks。
- 抽取（memory/extract.py）：中英文 Commitment/Decision/Preference，解析数量/日期/偏好/SKU/项目；更正句（change qty from 500 to 300、更正：数量从 100 改为 80）产出替代事实。
- 合并（memory/store.py）：按 (extractor,session,server_id) 增量幂等；乱序按时间；旧事实写 valid_to/superseded_by；about 边同步版本化；每条边有证据。
- 查询：query_facts(contact/topic/kind/at)、history、search、evidence、stats、watermarks。
- 隐私：复用 PrivacyPolicy/privacy_scope；被排除联系人/群/标签的证据、事实与搜索片段不返回。
- Hook：FactExtractor 协议+FactCandidate，可插自定义/LLM。

## 最小示例
```python
store = MemoryGraphStore("memory.sqlite")
store.ingest([...])  # session/server_id/create_time/content/sender
store.query_facts(contact="wxid_alice", topic="SKU-42")  # 300
store.history(contact="wxid_alice")  # 500->300
```

## 差距与未做
无 LLM/向量/混合检索；Org/Quote 仅建模未抽取；未接 MCP/REST/CLI 与 reader 自动同步；无隐式矛盾检测、仲裁、重建、置信度校准；隐私仅查询时过滤，未额外加密/分片。

## 下一步
以 FactExtractor 接可选 LLM（失败回退规则）；接 MultimodalIndex 与 MCP/REST；接 reader 水位同步并加矛盾检测；扩展隐私/索引测试。

文件：src/chatvault_mcp/memory/{__init__,extract,store}.py、tests/test_memory_graph.py。测试：相关 pytest 48 passed；ruff 全量通过。
