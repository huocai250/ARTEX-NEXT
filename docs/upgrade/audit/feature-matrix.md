# 功能矩阵

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


| 功能 | ARTEX | Pro | 内网版 | wpsec | 迁移决策 |
|---|---|---|---|---|---|
| 自主渗透循环Planner/Worker | 有 | 有 | 有(旧) | 有 | 基线保留 |
| 自动攻击面 | 无 | 有(薄) | 无 | 无 | 适配重写(见code-trace) |
| 自动参谋 | 无 | 有(浅) | 无 | 无 | 适配重写 |
| 自动续跳 | 无 | 有(最浅,默认关) | 无 | 无 | 适配重写 |
| 内网honeydetect/recon | 无 | 无 | 有 | 无 | 直接移植(低) |
| session/tunnel | 无 | 无 | 有 | 无 | 分期移植(高,授权门控) |
| egress代理 | gateway线 | 无 | 部分 | 有1060行 | 三方裁决 |
| notify/网络空间/交付报告 | 部分 | 有 | 无 | 有 | 按需适配 |
| gateway/internal沙箱网关 | 有 | 无 | 无 | 无 | 基线保留 |
| MCP双向/Skills | 有 | 有 | 有 | 有 | 基线保留 |
| 凭据库/pending_scope | 无 | 无 | 有 | 无 | 适配(最小化采集) |

## NEXT 落地状态（2026-12-24 第二轮）
| 功能 | 状态 |
|---|---|
| 三大 AI 主闭环（旧任务进/回写/自动执行分级） | 已接线并测试（mock/httptest） |
| Strategy 独立 Agent | 已实现（LLM 编排+规则降级、依赖波次） |
| 横向受控验证/隧道转发 | 已实现（默认关+审批+Scope），真实内网未联调 |
| egress 白名单接主流量链 | 已接线（默认关），沙箱容器可达性未实机验证 |
| 插件加载（Provider/工具目录清单） | 已实现（清单只声明配置不执行代码） |
| 集群队列落库/恢复 | 已实现（fake store 测试），真实 PG 未联调 |
| Platform Adapter/角色分级/日志类别 | 已实现并接线 |

## 第五轮状态（2026-12-24）
| 功能 | 状态 |
|---|---|
| 旧路径门未知命令/版本 stem/间接目标/tar·sed exec | 已修并回归（193 条 PASS 第十轮口径） |
| Provider 真协议插件+音频输入 | 已实现（清单声明+能力门控，mock 上游验证） |
| 集群 verify 限 Worker/admin、Handler admin JWT | 已实现并回归 |
| ssh 类/无目标工具注册 | admin 可注册，风险下限 HIGH 审批兜底 |
