# 仓库清单

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


| 仓库 | 角色 | 规模 | module | Go | 前端 | LICENSE |
|---|---|---|---|---|---|---|
| ARTEX | 主基线 | 975文件,Go559约15.9万行,TS/TSX273 | github.com/Autumn-27/artex | 1.26.10 | Next16/React19静态导出embed | AGPL-3.0 |
| ARTEX-Pro | 三大AI参考 | 845文件,Go417 | github.com/wpsec/ARTEX-local | 1.26.12 | Next16 | AGPL-3.0(web/LICENSE MIT范围未明) |
| artex-Intranet-Extended-Edition | 内网参考 | 788文件,Go415约10.9万行 | github.com/Autumn-27/artex | 1.26.3,norma v0.3.8 | Next16.2.9 | AGPL-3.0 |
| ARTEX-Pro-wpsec | 治理/工具参考 | 835文件,Go412约12.2万行,VERSION0.3.20 | github.com/wpsec/ARTEX-local | 1.26.11 | Next16.4.5 | AGPL-3.0+第三方声明 |
| ARTEX-Next | 目标 | 空仓库 | - | - | - | 待定(须AGPL-3.0兼容) |

克隆为浅克隆depth50到 repos/；分支/HEAD核实见文末（2026-12-24 已补齐）。
共同栈：Go标准库net/http无框架、norma Agent SDK、PostgreSQL、Next.js前端embed单二进制、Docker三镜像。

## Git HEAD 核实（2026-12-24，只读核实）

核实方式：对 `repos/` 下四仓库只读执行 `git rev-parse HEAD`、`git branch --show-current`、
`git log -1`（未修改 repos/ 任何内容；四仓库均有 `.git`，工作区均干净）。
上文“分支/HEAD 待验证”至此补齐。作者：火柴(huocai250)。

| 仓库 | 分支 | HEAD | 最新提交日期 | 最新提交标题 |
|---|---|---|---|---|
| ARTEX | main | `c8a694f17f98f2fd5a75aa424481e67e9f16bd9a` | 2026-12-16T00:14:56+08:00 | fix(security): close the sandbox-to-host escape chain and harden the control plane |
| ARTEX-Pro | main | `b9977ca41d80a77459cdeb96ce147df91df66ed5` | 2026-12-18T19:10:57+08:00 | fix(core): 治理自动资产抽取与范围污染 |
| artex-Intranet-Extended-Edition | main | `48adc7f1d8f62cbc47e658c9a2b47d6f63ca6cb1` | 2026-09-20T00:09:20+08:00 | fix(deploy): Node tarball 改用 .tar.gz 变体(slim 基础镜像无 xz-utils) |
| ARTEX-Pro-wpsec | main | `1bc088e1a0edab7db58d6eaafa63c58dda3dfef6` | 2026-12-03T02:19:15+08:00 | fix(docker): 兼容dash进程组终止 |

## Tag 核实（2026-12-24，只读复核）

对 `repos/` 四仓库只读执行 `git tag`：ARTEX、artex-Intranet-Extended-Edition、ARTEX-Pro-wpsec 无 Tag；ARTEX-Pro 有 `v0.3.20-huocai.1`、`v0.3.20-huocai.2`、`v0.3.21`。四仓库分支均为 `main`，HEAD 与上表一致。工作树 `work/` 本身不是 git 仓库，分支/Tag 以目标仓库终核为准。

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · AGPL-3.0
