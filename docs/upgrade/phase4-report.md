# Phase 4 AI 自动参谋报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。

作者：火柴(huocai250)；参考项目：ARTEX-Pro（原型）、ARTEX（基线）；许可证 AGPL-3.0
结论：PARTIAL（后端完整链完成并测试通过；前端参谋页属 Phase 8、工具真实接线属 Phase 7、真实 LLM 联调需 Key，未做）

## 已实现（work/next/）
- advisor.go：消费攻击面条目/findings/历史→授权检查(空Scope全拒、无输入拒绝无据规划)→配额落库接口→LLM结构化参谋输出(plan/risk/tool/schedule/hypothesis 五类)→每条建议证据锚定校验(锚定条目ID/证据或finding，无据/越界目标/未注册工具拒绝并记录)→排序→落库接口；PlanTask 按 V4.0 §4.2 全字段 Schema，状态含 WAITING_APPROVAL 等9态；参谋只建议不执行，高风险工具建议强制 RequiresApproval+WAITING_APPROVAL，执行仍走 Tool Registry 范围校验+审批；LLM失败规则降级(按严重度复核计划+finding假设，confidence=insufficient，不编造)；Coordinator Handler 挂 advisor（汇总 note）
- advisor_api.go：POST /api/next/advisor、GET health；越界403、配额429、任务未运行409
- migrations/0003_advisor.sql：next_advisor_records / next_advisor_hypotheses / next_agent_quota(复用0002兜底)
- advisor_test.go：正常链(含CRITICAL工具风险纠正)/证据与范围拒绝/配额超限/降级/Coordinator/API

## 测试
go vet 通过；go test ./next/ 17/17 PASS（Phase2/3 的13个+新增4个）。

## 与 Pro 原型区别
Pro：同模型无工具 Complete 生成≤4条纯文本假设注入 Planner、每任务≤2次+260秒间隔、配额内存、不落库、无独立API、无证据锚定。NEXT：五类结构化建议+全字段计划Schema、证据强制锚定、工具建议对注册表校验且风险以注册表为准、配额落库接口、记录/假设落库接口、独立API、降级不编造、只建议不执行。

## 优化点（方向不变，逐条）
1. 工具风险以 Tool Registry 为准纠正 LLM 自报：防 LLM 把 CRITICAL 说成 LOW 绕审批。
2. 无攻击面/findings 输入直接拒绝：防无据规划，提示词未明确，取严。
3. Coordinator 事件 Type 带建议 ID：防同证据去重吞掉不同建议。
4. 前端按提示词 Phase 8 交付，本阶段只交 API，不跳阶段。

## 未实现/阻塞
前端参谋页(Phase 8)；工具真实接线(Phase 7)；Store/Quota 的 PG 实现待旧系统接线(接口+表已备)；真实 LLM 联调需 Key；Docker/PG 本机无。未推送，未改 repos/。
