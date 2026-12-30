# ARTEX-NEXT 文档

用户文档拆成四册，按你要做的事选一册看；根目录 [README](../README.md)
是总览与快速开始，细节以这四册和 `.env.example` 的注释为准。

| 册 | 什么时候看 |
|---|---|
| [部署](部署.md) | 第一次装、换机器、Docker / Windows / Linux / macOS / Termux 安装、升级回滚备份 |
| [配置](配置.md) | 改端口、数据库、LLM、工具路径、子系统开关；分清 `config.json` 与 `.env` 谁管什么 |
| [故障排查](故障排查.md) | 起不来、首页 404、连不上库、三大 AI 没动静、Termux browser 工具为 0 等 |
| [开发](开发.md) | 改代码、跑测试、构建发布、大文件拆分约定、文档维护 |

其他已有文档：

- [deploy/DEPLOY.md](../deploy/DEPLOY.md)：部署入口唯一口径与 Compose/镜像分工（部署册引用它，不重复维护两份）。
- [deploy/HYBRID-DISTRIBUTED.md](../deploy/HYBRID-DISTRIBUTED.md)：混合/分布式 Worker。
- [deploy/tool-paths.md](../deploy/tool-paths.md)：各平台第三方工具路径。
- [HTTP_USER_AGENT.md](../HTTP_USER_AGENT.md)：HTTP User-Agent 配置。
- [CHANGELOG.md](../CHANGELOG.md)：版本更新记录。
- `docs/upgrade/`：升级过程的阶段报告与审计记录，是历史档案，不是使用说明。
- `docs/漏洞流量证据.md`、`docs/jev-integration-review.md`：专题记录。

两个自检脚本，分工不同别混用：

- `bash scripts/startup-check.sh`：**启动前**查环境（二进制/配置/端口/PostgreSQL/目录），原生与 Termux 部署用。
- `bash deploy/selfcheck.sh`：**启动后**查接线与接口（容器健康、内嵌前端、NEXT 接口），偏 Docker 部署。

> 使用前提：只对你拥有或已获得明确授权的目标使用。目标是否在授权范围内，
> 由操作者在建任务时负责确认。
