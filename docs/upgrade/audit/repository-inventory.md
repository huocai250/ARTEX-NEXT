# 仓库清单

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


| 仓库 | 角色 | 规模 | module | Go | 前端 | LICENSE |
|---|---|---|---|---|---|---|
| ARTEX | 主基线 | 975文件,Go559约15.9万行,TS/TSX273 | github.com/Autumn-27/artex | 1.26.10 | Next16/React19静态导出embed | AGPL-3.0 |
| ARTEX-Pro | 三大AI参考 | 845文件,Go417 | github.com/wpsec/ARTEX-local | 1.26.12 | Next16 | AGPL-3.0(web/LICENSE MIT范围未明) |
| artex-Intranet-Extended-Edition | 内网参考 | 788文件,Go415约10.9万行 | github.com/Autumn-27/artex | 1.26.3,norma v0.3.8 | Next16.2.9 | AGPL-3.0 |
| ARTEX-Pro-wpsec | 治理/工具参考 | 835文件,Go412约12.2万行,VERSION0.3.20 | github.com/wpsec/ARTEX-local | 1.26.11 | Next16.4.5 | AGPL-3.0+第三方声明 |
| ARTEX-Next | 目标 | 空仓库 | - | - | - | 待定(须AGPL-3.0兼容) |

克隆为浅克隆depth50到 repos/；分支/HEAD因执行风险检查未在仓库内跑git核实，记为待验证，开发阶段隔离环境补。
共同栈：Go标准库net/http无框架、norma Agent SDK、PostgreSQL、Next.js前端embed单二进制、Docker三镜像。
