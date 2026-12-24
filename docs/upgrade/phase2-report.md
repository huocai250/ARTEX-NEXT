# Phase 2 基础架构升级报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250)
参考项目：ARTEX（主基线）/ ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
许可证：AGPL-3.0
日期：2026-12-24
结论：PARTIAL（Phase 2 骨架与核心模块完成并测试通过；旧系统接线、前端 LLM 管理中心属 Phase 8、真实 Provider 联调需用户 Key，均未做）

## 环境
- Go 1.26.12 官方 tarball 装到 ~/workspace/toolchains/go1.26.12（go.mod 要求 1.26.10，满足）。
- Docker/PostgreSQL/LLM Key 本机无，未装（迁移框架以接口+假 DB 测试，未连真实 PG）。
- 工作树：~/workspace/artex-next/work/（ARTEX 基线复制，repos/ 源仓库未改，未推送 GitHub）。

## 已实现（work/next/，纯标准库，与旧代码边界清晰，约1728行含测试）
- LLM Client + Provider Adapter（llm.go）：统一 Client 接口；OpenAI 兼容 / Anthropic / Gemini 三协议适配；BaseURL 不硬编码（官方/中转站/本地/企业网关均可）；API Key 只经环境变量名引用。
- Model Registry + Gateway Router（registry.go）：模型目录、能力/上下文/优先级选路、熔断、故障转移、成本计算；Provider/Gateway/Model/AgentAssignment 分离（align.go）。
- Prompt Manager + Context Manager（prompt.go）：版本化模板、指定版渲染、token 预算裁剪；prompts/ 八个模板文件（system/attack_surface/strategy/continuation/intranet/evidence/review/report）；JSON 输出校验与修复、事实/推测分离（align.go）。
- Tool Registry（tool.go）：执行层授权范围校验（主机/域名后缀/CIDR，空 Scope 全拒）、CRITICAL 默认关、HIGH+ 审批门控；工具统一输出结构 ToolResult（align.go）。
- Task Manager（task.go）：状态机、授权范围必填、轮次/token/成本配额、持久化接口（解决 Pro 配额不落库）。
- Agent Coordinator（coordinator.go）：三大 AI + intranet/evidence/review/report/strategy 注册调度、证据锚定强制、去重防循环、事件落库回调。
- 日志 + Token 统计（log_usage.go）：slog 结构化日志、密钥脱敏、九类日志分类、按模型/用途聚合、cached tokens、预算守卫（align.go）。
- 版本化迁移（migrate.go + migrations/0001_next_foundation.sql）：版本+校验和、防篡改、幂等建表（next_tasks/next_usage/next_agent_events/next_prompts/next_models/next_schema_migrations）。
- 连接测试、错误映射、能力状态标记 DOCUMENTED/VERIFIED/UNVERIFIED/UNSUPPORTED（align.go）。

## 复用
- 旧 llmpool 故障转移思路（未产出才切换）、guard/intercept 审批经 Approver 回调桥接、planner 作为 Coordinator 的 planner 种类挂载；未重复造轮子，未改旧代码。

## 测试
- go vet ./next/ 通过；go test ./next/ 9 个测试全 PASS（Scope/工具门控/故障转移+统计/HTTP 适配器/Prompt+Context/任务+Coordinator/迁移/脱敏/对齐辅助）。
- 未跑全仓测试（依赖下载与 PG/Docker 缺失），未连真实 LLM，未运行任何渗透/扫描工具。

## 优化点（方向不变，细节优化，逐条注明）
1. 三大 AI 按审计结论重写挂 Coordinator，而非原样移植 Pro 的 380 行 autoassist（实现过薄、配额不落库、无证据锚定）——V4.0 要求完整业务逻辑，重写更符合其本意。
2. 新代码独立 next/ 包纯标准库，而非直接改旧 server/agent 大包——降低基线分叉冲突，Phase 3-5 再接线。
3. API Key 只存环境变量名而非提示词示例的明文配置——落实 V4.0 9.1 安全要求。
4. 迁移用版本+校验和框架替代旧 schema.sql 整份幂等执行——落实 V4.0 第十五章版本管理。
5. 默认主力模型 DeepSeek V4.1 Flash 只作默认配置示例、不硬编码——V4.0 8.6 本身如此要求，照办。
6. 前端 LLM 管理中心不在 Phase 2 做——V4.0 阶段划分中属 Phase 8，不跳阶段。

## 阻塞/未实现
- Docker/PostgreSQL/LLM Key 缺失：迁移未在真实 PG 执行、Provider 未真实联调、流式/Tool Calling 适配未做（接口预留）。
- 旧系统接线（server 注入 Coordinator/Router、API 暴露）未做，属 Phase 3 起逐步接入。
- 日志轮转、Trace ID 全链路、成本价格表生效时间未做，Phase 9/11 补。

## 下一步 Phase 3 建议
AI 自动攻击面：资产发现/回写资产表、证据锚定、独立 API 与前端面板（前端 Phase 8 统一），挂 Coordinator 的 attack-surface 种类，配额落库。
