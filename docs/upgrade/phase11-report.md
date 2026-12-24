# Phase 11 全面测试报告（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


结论：PARTIAL（能跑的全跑了；真实 PG/Docker/LLM 联调需部署环境，用户起床后按验收清单实跑）

## 全仓 Go 测试（go1.26.12，go test ./... -count=1）

- 24 个包 PASS，含 next（31/31）、db、guard、intercept、llmpool、internal/*、cmd/*。
- 3 个包 FAIL，逐个归因：

| 包 | 失败 | 原因 | 性质 |
|---|---|---|---|
| agent | 1 个测试 | 测试 fixture 文件放在任务工作区外，被文件守卫拦截（守卫行为正确，测试写错路径） | 真 bug（测试），已修 |
| server | 47 个测试 | 全部同一原因：`ARTEX_PG_DSN 未设置`，本机无 PostgreSQL | 环境缺失 |
| traffic | 1 个测试 | TestTransparentDNSInterceptionAndBlocking UDP DNS 回复超时，本机网络受限 | 环境缺失 |

## 修的 bug

- `agent/side_questions_test.go`：fixture 移到 `sessions/conv-987654/asset.txt`（任务工作区内），复测 PASS。不改守卫逻辑，守卫拦对了。

## 前端复验

- `tsc --noEmit`：通过（无输出）。
- `NEXT_EXPORT=1 npm run build`：Compiled successfully（101s），TypeScript 阶段被 110s 超时截断未跑完；Phase 8 已完整构建通过，本次无前端代码变更。

## 安全检查

- 硬编码密钥扫描（sk-/AKIA/ghp_/私钥头、password/api_key/secret 字面量）：next/、server/next_*.go、deploy/ 零命中。
- 依赖清单：Go 直接依赖 15 个（norma、jwt、pgx、dnsx、gvisor、sqlite 等，版本见 go.mod）；前端 Next.js 16.2.9 / React 19。govulncheck/npm audit 需联网拉漏洞库，本机未跑，列入部署后自检建议。
- .env.example 只有占位值，无真实密钥。

## 交付物

- `docs/upgrade/acceptance-checklist.md`：用户照着点的验收清单（装 Docker→clone→填 .env→启动→页面→LLM Key→三大 AI→红线抽查→备份，每步算对标准+截图指引）。
- `deploy/selfcheck.sh` + `deploy/selfcheck.ps1`：一键自检 Docker/Compose/.env/容器/端口/健康接口/next 五接口，红绿清单。sh 语法校验通过；本机无 Docker 未实跑全绿。

## 阻塞

真实 PG 迁移/回滚、Docker Compose 实机启动、真实 LLM 调用、traffic DNS 测试，均需部署环境。用户验收清单即为这些的实跑路径。

## Phase 12 建议

最终交付：FINAL-REPORT.md（原架构/四仓分析/迁移对照/已实现-未实现清单）、使用与故障排查文档、完整源码打包推送（等用户审批）。

> 口径更新（2026-12-24）：本报告为 Phase 11 当时快照。当前 `next` 测试 193 条 PASS（第十轮口径；189/183/169/156/142/138/128/116/91 为历史轮次）；govulncheck 已扫 `./next/` 无漏洞（全仓未扫），npm audit 未完成（registry 403），详见 vuln-scan-20261224.md 与 FINAL-REPORT.md §11。作者：火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。
