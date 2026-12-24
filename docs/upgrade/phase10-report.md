# Phase 10 跨平台部署报告（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


结论：PARTIAL（部署交付物+交叉编译实测完成；Docker 实机启动需部署环境，本机无 Docker）

## 交付物
- Docker/Docker Compose：复用基线 compose（PostgreSQL 16 健康检查、docker-socket-proxy 收敛权限），.env.example 补 NEXT 开关与工具 Path 占位（无真实密钥）。
- deploy/build-matrix.sh + .ps1：linux/windows/darwin × amd64/arm64 构建矩阵。
- deploy/install.sh + install.ps1：原生安装（自动识别 OS/架构）。
- deploy/tool-paths.md：工具 Path 按平台配置表。
- deploy/DEPLOY.md：一步启动、配置、升级/回滚、备份。
- server/next_llm.go：LLM 适配器接旧 llmpool（动态取全局 provider 含故障转移链），三大 AI 转真实调用链；无激活 profile 时规则降级不变。

## 构建矩阵实测（CGO_ENABLED=0，go1.26.12）
| 目标 | 结果 | 大小 |
|---|---|---|
| linux/amd64 | ✅ | 52M |
| linux/arm64 | ✅ | 49M |
| windows/amd64 | ✅ | 53M |
| darwin/amd64 | ✅ | 53M |
| darwin/arm64 | ✅ | 51M |
注：/tmp 为 512M tmpfs，构建产物须放磁盘目录（优化点已记）。

## 测试
go vet ./next/ ./server/ PASS；go test ./next/ PASS（31/31）。

## 阻塞
本机无 Docker/PostgreSQL，compose 实机启动与真实 PG 冒烟未做；LLM 真实调用需用户 profile/Key。

## Phase 11 建议
全面测试：全仓 go test、前端构建、部署冒烟清单（用户照着点的验收清单+一键自检脚本）、跨平台冒烟。
