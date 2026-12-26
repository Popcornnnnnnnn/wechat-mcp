# 业务工作流运行时 Spike（#65）

本 spike 验证“消息 → 结构化变更提案 → 人工确认 → 幂等执行/回滚 → 审计”的最小闭环；不连接真实 ERP/日历，全部使用合成数据与内存适配器。

## 模型

- [model.py](../src/chatvault_mcp/workflow/model.py)：ActionProposal 包含 intent、adapter、target、preconditions（expected_revision / expected_fields）、精确 pre_state/post_state/diff、evidence（消息/文件引用，消息只存摘要不存正文）、requires_confirmation、confidence、missing_fields 及 supersedes/superseded_by。状态：preview、needs_clarification、superseded、cancelled。
- [parser.py](../src/chatvault_mcp/workflow/parser.py)：确定性规则解析多轮消息；缺字段、歧义、前置不符时返回 needs_clarification，不猜测；修正/取消生成新提案并把旧提案标为 superseded。
- [policy.py](../src/chatvault_mcp/workflow/policy.py)：白名单 adapter/intent/审批人、字段白名单与数值/枚举/长度范围、最低置信度；输出统一脱敏。
- [ledger.py](../src/chatvault_mcp/workflow/ledger.py) 与 [adapters.py](../src/chatvault_mcp/workflow/adapters.py)：preview → approved → applied/failed/rolled_back（另含 uncertain）。幂等键绑定请求摘要，重放已应用不重复调用 adapter；失败/冲突不可自动重放；不确定状态需显式回滚并回读校验 pre_state。审计仅存哈希与脱敏细节。

## 示例

合成订单 ORD-1001（数量 300、蓝色、已报价 v3），昨日数量 500。消息“还是昨天的数量，蓝色换黑色，重新报价”解析为 UpdateOrderRow 提案：quantity 300→500、color 蓝色→黑色、quote_status quoted→pending_requote、quote_version 3→4，前置 revision=1 及变更字段旧值。缺少昨日数量、两个不同数量、颜色前置不符或无法识别指令时均返回追问。修正“数量改成600”继承未提交的颜色变更并替代旧提案；取消“取消刚才的修改”使旧提案失效。

## 与 #65 的差距

- 仅实现 UpdateOrderRow 一类意图；GenerateQuotePDF、CompareSupplierPrices、ScheduleMeeting 仅预留策略名称。
- 规则解析覆盖数量/颜色/重新报价；截图、语音、文件正文解析尚未接入。
- 单进程内存账本与 fake adapter，未持久化 SQLite、无并发租约、无外部系统真实重试/对账；未接入 MCP/CLI/REST 与现有 send 队列。
- 回滚基于记录快照；真实系统可能需要补偿事务与更细粒度权限/双人复核。

## 需要提供的信息

1. 优先接入的外部系统与版本（ERP/Excel/Calendar）及可用 API/导出格式。
2. 首选的 3–5 个真实业务场景与字段范围、必填项、审批人/权限规则。
3. 真实消息样例（脱敏）与期望追问条件、失败回滚策略。

## 下一步

1. 选定一个真实场景与 adapter 契约，补齐持久化 ledger 与幂等键治理。
2. 接入文件/表格/语音的结构化抽取，并保留证据链与置信度。
3. 与现有 operation receipts/approval 模型对齐，再开放 MCP 工具与 preview/confirm 界面。
