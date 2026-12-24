# Phase 8 前端升级报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / 内网扩展版 / wpsec · AGPL-3.0
结论：PARTIAL（页面与导航完成、类型检查通过；查询类后端接口未接线处 mock 降级标注；静态构建成功，8 个 /next/* 路由全部预渲染）

## 页面清单（web/src/app/(main)/next/）
- ai/ AI 控制中心：三大 AI 状态健康徽标、配额/开关说明、模型/Provider、任务与异常
- attack-surface/ 攻击面：统计、风险分布、技术栈、历史、降级说明
- advisor/ 参谋：五类建议、审批门控
- followup/ 续跳：执行链、循环控制、停止原因
- intranet/ 内网拓扑：SVG 拓扑图、路径分级、凭据风险
- llm/ LLM 管理中心：Provider/Gateway/Model、用量、Key 只填环境变量名不回显明文、连接测试格式校验
- tools/ 工具页：消费 GET /api/next/tools 真实定义+健康，失败 mock 降级
- task/ 任务详情增强：真实执行状态、证据、后续任务、审计

## 基础设施
- src/lib/next-api.ts 类型化 client，接口缺失 mock 降级并标注
- src/components/next/next-ui.tsx 共享 PageShell/HealthBadge/InfoCard/MockNote，复用现有 Card/Badge 主题
- 侧边栏新增 ARTEX NEXT 分组 + i18n 中英条目

## 验证
- npm ci 成功（508 包）；tsc --noEmit 通过
- NEXT_EXPORT=1 next build 成功，/next/ai /next/attack-surface /next/advisor /next/followup /next/intranet /next/llm /next/tools /next/task 全部静态预渲染

## 优化点（方向不变）
- 新页面独立 /next/* 路由组，不动旧页面；健康徽标实时反映接口接线状态，不假装运行
- LLM Key 只收环境变量名，前端永不接触明文

## 阻塞
- 后端查询接口（列表/统计/配额/用量）未接线，页面结构占位 mock 标注
- 旧系统接线后 HealthBadge 自动变真实状态
