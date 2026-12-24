# Phase 5 报告：AI 自动续跳

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX-Pro（原型）、ARTEX（基线） · AGPL-3.0
日期：2026-12-24 · 结论：**PARTIAL**（后端完整链完成；前端续跳页 Phase 8、工具真实接线 Phase 7、真实 LLM 联调需 Key）

## 已实现

- `work/next/followup.go`：结果驱动后续任务生成完整链——开关检查（默认关闭，显式开启）→授权检查（空 Scope 全拒、结果/finding 目标越界整轮拒）→证据集构建（任务结果 ID/证据、finding ID/证据、参谋建议 ID）→深度上限（默认 3，达到给停止原因不报错）→配额落库接口（kind=followup）→LLM 结构化生成/规则降级→证据锚定校验（无据/越界目标/未注册工具拒绝并记录）→指纹去重防循环（进程内 + 输入回填指纹跨进程）→生成待审批任务（WAITING_APPROVAL，不直接执行）→落库接口。工具风险以注册表为准，CRITICAL 明示默认关闭须显式开启并审批。降级围绕 findings/参谋计划/结果生成复核任务，confidence=insufficient 不编造。挂 Coordinator `followup`，事件 Type 带任务 ID 防去重吞任务。`Resume` 中断恢复接口读回链与指纹集。
- `work/next/followup_api.go`：`POST /api/next/followup`、`GET /api/next/followup/chain?task_id=`（中断恢复）、`GET /api/next/followup/health`（含 enabled 状态）；未开启 409、越界 403、配额 429、未运行 409。
- `work/next/migrations/0004_followup.sql`：`next_followup_chain`（含 UNIQUE(task_id,fingerprint) 数据库层防循环）+ 配额表兜底，幂等。

## 测试

`go vet ./next/` 通过；`go test ./next/` **21/21 PASS**（原 17 + 新增 4：正常链含 CRITICAL 纠正/待审批/落库/中断恢复、默认关闭+证据/范围拒绝、配额/深度/去重防循环+指纹回填、降级+Coordinator+API 含 409）。

## 与 Pro 原型区别

Pro：固定模板 AddIntent 落库、不锚定 finding、配额内存、默认关、无独立 API、无深度/去重控制。
NEXT：结果/findings/参谋三源驱动、证据强制锚定、配额落库接口、指纹去重+深度上限+单轮上限三重循环控制、中断恢复接口、独立 API、降级不编造、生成任务一律待审批。

## 优化点（方向不变）

- 深度达限返回停止原因而非错误（前端 Phase 8 可直接展示停止原因，符合提示词 §16.4 显示要求）。
- 指纹 = 目标+动作+工具+证据集哈希，DB 唯一约束兜底，进程内与落库回填双层去重。
- 生成任务无条件 WAITING_APPROVAL（不分风险等级），比提示词"执行或等待审批"更保守，审批通过后仍走 Tool Registry 执行层校验。

## 未实现 / 阻塞

- Store/Quota 的 PostgreSQL 实现待旧系统接线（接口+表已备）。
- 无 LLM Key，未真实联调；Docker/PG 本机无。
- 前端执行链/续跳页 Phase 8；工具真实接线 Phase 7。
- 未推送 GitHub，未改 repos/ 源仓库，未发真实网络请求。

## 下一步 Phase 6 建议

内网安全评估：资产发现/拓扑/域识别/权限关系/凭据安全审计/横向移动路径分析，低耦合包先行（参考内网扩展版 honeydetect/recon），session/tunnel 后置授权门控；全部只分析不执行，凭据只做暴露检测不收集明文。
