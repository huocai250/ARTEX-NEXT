# ARTEX NEXT 部署（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

## 一步启动（Docker Compose，推荐）
```bash
cp .env.example .env   # 改密码等占位值，LLM Key 在系统内 profile 配置
docker compose up -d   # PostgreSQL 16 + 主服务，健康检查自动等待
docker compose ps      # 全部 healthy 后打开 http://localhost:<端口>
```

## 原生部署
- Linux/macOS：`bash deploy/build-matrix.sh && bash deploy/install.sh`
- Windows：`powershell deploy\build-matrix.ps1; powershell deploy\install.ps1`
- 支持 Windows 10/11/Server、Ubuntu/Debian/Kali/Rocky/Alma/Fedora/openSUSE、macOS Intel/Apple Silicon，amd64+arm64。

## 配置
- `.env` 见 `.env.example`：数据库、沙箱、NEXT 开关（迁移/工具执行）、工具 Path。
- LLM：在旧系统 LLM profile 里配供应商与 Key，NEXT 三大 AI 经 llmpool 复用故障转移；无 profile 时规则降级。
- 工具真实执行默认关：`ARTEX_NEXT_TOOL_EXEC=on` + 填工具 Path，仍受授权范围/审批/CRITICAL 门控。

## 升级 / 回滚
- 升级：拉新代码 → `docker compose up -d --build`；next 迁移 0001-0007 启动时事务化自动应用，校验和防篡改。
- 回滚：迁移 down 脚本齐全，RollbackTo 降序回滚并先记备份点；或 `ARTEX_NEXT_MIGRATIONS=off` 跳过 next 迁移。旧 63 表不动。
- 数据备份：`docker compose exec postgres pg_dump -U artex artex > backup.sql`

## 安全边界
只测授权范围目标；高风险审批；CRITICAL 默认关；凭据不落明文；日志脱敏。
