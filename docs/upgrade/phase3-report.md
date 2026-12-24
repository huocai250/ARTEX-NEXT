# Phase 3 AI 自动攻击面报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。

作者：火柴(huocai250)；参考项目：ARTEX-Pro（原型）、ARTEX（基线）；许可证 AGPL-3.0
结论：PARTIAL（后端完整链完成并测试通过；前端攻击面页属 Phase 8、真实资产发现工具接线属 Phase 7、真实 LLM 联调需 Key，未做）

## 已实现（work/next/）
- attack_surface.go：资产输入→范围校验(空Scope全拒/越界整轮拒)→配额落库接口→去重→可注入探测Probe(默认不探测)→上下文构建→LLM结构化分析→证据锚定校验(无据条目拒绝)→风险排序→资产回写+历史接口；LLM失败规则降级(confidence=insufficient，不冒充漏洞)；区分 confirmed/suspected/insufficient/false-positive；Coordinator Handler（汇总 note 反馈参谋）
- attack_surface_api.go：POST /api/next/attack-surface、GET health；越界403、任务未运行409
- migrations/0002_attack_surface.sql：next_surface_entries / next_asset_history / next_agent_quota
- attack_surface_test.go：正常链/证据拒绝/配额超限/范围外拒绝/空Scope/降级/Coordinator/API

## 测试
go vet 通过；go test ./next/ 13/13 PASS（Phase2 的9个+新增4个）。

## 与 Pro 原型区别
Pro：前5资产真发GET、≤2轮、不回写、配额内存、无独立API。NEXT：全资产去重、默认不发任何网络请求(探测可注入)、证据强制锚定、回写+历史、配额落库接口、独立API、降级不编造。

## 优化点（方向不变，逐条）
1. 越界资产整轮拒绝而非部分分析：防范围漂移，提示词未明确，取严。
2. 证据缺失只拒条目不拒整轮：保留有效产出，拒绝原因入 Result.Rejected。
3. 降级条目 confidence 强制 insufficient：落实提示词"区分真实/疑似/信息不足/误报"。
4. 前端按提示词 Phase 8 交付，本阶段只交 API，不跳阶段。

## 未实现/阻塞
前端攻击面页(Phase 8)；资产发现工具真实接线(Phase 7 工具系统)；Store/Quota 的 PG 实现待旧系统接线(接口+表已备)；真实 LLM 联调需 Key；Docker/PG 本机无。
