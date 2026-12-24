<div align="center">

# ARTEX NEXT

**AI 驱动的授权安全测试与内网安全评估平台**

多供应商 · 多网关 · 多模型 · 跨平台

<p>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/Next.js-16-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square" alt="License" />
</p>

作者：**火柴 (huocai250)**

</div>

---

## 这是什么

ARTEX NEXT 把四个项目的长处融成一个平台：以 ARTEX 为基线，吸收 ARTEX-Pro 的三大 AI 系统、内网扩展版的内网评估能力、wpsec 的代理与拦截，升级为多模型、可审计、授权边界写进执行层的自主安全评估系统。

一句话：**AI 负责想和做，规则负责拦和记，人负责批。**

## 三大 AI 系统

| 系统 | 做什么 | 约束 |
|---|---|---|
| AI 自动攻击面 | 全资产分析、风险排序、资产回写 | 每条结论强制证据锚定，无据拒绝 |
| AI 自动参谋 | 任务规划、风险判断、工具与调度建议 | 只建议不执行，执行走审批 |
| AI 自动续跳 | 基于发现生成后续验证任务 | 锚定 finding，三大 AI 默认开启（可显式关闭） |

## 架构

```
MainAgent ──► Planner ──► Worker（沙箱并发执行）
    │             │
    │        Coordinator（攻击面 / 参谋 / 续跳统一调度）
    │
    ├── LLM Gateway：多供应商 · 多网关 · 选路 / 熔断 / 故障转移 / 成本统计
    ├── Tool Registry：执行层范围校验 · 空范围全拒 · CRITICAL 默认关
    ├── Guard：allow / deny / ask 审批门控
    └── PostgreSQL：版本化迁移 · 配额落库 · 全量审计
```

## 安全边界

- 只测授权范围内的目标，范围校验在工具执行层，不靠提示词自觉
- 高风险操作必须人工审批，CRITICAL 级默认关闭
- 真实凭据最小化处理，不外传、不硬编码，日志自动脱敏
- 不做隐蔽持久化，不做未授权接管
- 所有结论区分 confirmed / suspected / insufficient，不编造漏洞

## 技术栈

- **后端**：Go 1.26 标准库，无框架，单二进制（前端静态导出嵌入）
- **前端**：Next.js 16 / React 19 / TypeScript
- **数据**：PostgreSQL，版本化迁移（版本 + 校验和）
- **部署**：Windows / Linux / macOS / Docker / Docker Compose

## 进度

| Phase | 内容 | 状态 |
|---|---|---|
| 0 | 环境确认 | ⚠️ PARTIAL：Go 可用，Docker/PG/LLM Key 本机缺失（环境阻塞） |
| 1 | 四仓库审计 | ✅ 审计完成，分支/HEAD 已核实 |
| 2 | LLM Client / Gateway / Registry / Coordinator 基础架构 | ⚠️ PARTIAL：本地测试通过，真实供应商未联调 |
| 3 | AI 自动攻击面 | ⚠️ PARTIAL：分析链+开关/probe/discovery 已接线，真实探测/LLM 未联调 |
| 4 | AI 自动参谋 | ⚠️ PARTIAL：只建议不执行，真实 LLM 未联调 |
| 5 | AI 自动续跳 | ⚠️ PARTIAL：默认开启（可显式关闭），真实长任务恢复未在 PG 实测 |
| 6 | 内网安全评估 | ⚠️ PARTIAL：分析完成，横向受控验证/session/tunnel 已接线（第九轮默认开，=off 关），真实内网未联调 |
| 7 | 工具系统 | ⚠️ PARTIAL：门控完成，工具 Path 主服务已消费，真实二进制未验收 |
| 8 | 前端升级 | ⚠️ PARTIAL：八页与后端路径/字段已对齐（httptest 全链），登录态浏览器验收待做 |
| 9 | 数据与 API 兼容 | ⚠️ PARTIAL：迁移与接线完成，真实 PG 未联调 |
| 10 | 跨平台部署 | ⚠️ PARTIAL：五目标交叉编译通过，Docker 未实跑 |
| 11 | 全面测试 | ⚠️ PARTIAL：`next` 214 条 PASS（第十三轮口径；第十二轮 207 条、第十一轮 201 条）、vet/tsc 全过；server/traffic 受环境限制 |
| 12 | 最终交付 | ⚠️ PARTIAL：终核整合完成（不推送），部署验收待实机 |

> 总体结论 PARTIAL：Phase 交付物已产出，2026-12-24 终核整合已完成前后端 API 对齐、三大 AI 开关与 cluster 挂载（httptest/mock 级验证）；流式/Tool Calling/egress 已接主链路，真实 PostgreSQL、Docker、LLM 与工具二进制为环境阻塞，仍需部署环境验收。详见 [`docs/upgrade/FINAL-REPORT.md`](docs/upgrade/FINAL-REPORT.md)。

审计、进度、最终报告、使用与故障排查文档见 [`docs/upgrade/`](docs/upgrade/)。

## 参考项目

本项目参考并融合以下项目，保留来源标注：

- [ARTEX](https://github.com/huocai250/ARTEX) — 主基线
- [ARTEX-Pro](https://github.com/huocai250/ARTEX-Pro) — 三大 AI 系统原型
- [artex-Intranet-Extended-Edition](https://github.com/huocai250/artex-Intranet-Extended-Edition) — 内网评估
- [ARTEX-Pro-wpsec](https://github.com/huocai250/ARTEX-Pro-wpsec) — 代理与拦截

## 许可证

[AGPL-3.0](LICENSE)，与参考项目一致。修改版分发或以网络服务形式提供时，必须公开完整源码。

---

<div align="center">

**火柴 (huocai250)** · 授权范围内使用，违者自负

</div>
