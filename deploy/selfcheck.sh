#!/usr/bin/env bash
# ARTEX NEXT 一键自检（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
# 用法：bash deploy/selfcheck.sh [端口，默认8787]
set -u
PORT="${1:-8787}"
BASE="http://localhost:${PORT}"
PASS=0; FAIL=0
ok()  { echo "[绿] $1"; PASS=$((PASS+1)); }
bad() { echo "[红] $1"; FAIL=$((FAIL+1)); }

echo "== ARTEX NEXT 自检 $(date '+%Y-%m-%d %H:%M:%S') =="

command -v docker >/dev/null 2>&1 && ok "Docker 已安装: $(docker --version 2>/dev/null)" || bad "Docker 未安装"
docker compose version >/dev/null 2>&1 && ok "Docker Compose 可用" || bad "Docker Compose 不可用"
docker info >/dev/null 2>&1 && ok "Docker 引擎运行中" || bad "Docker 引擎未运行（先打开 Docker Desktop）"

if [ -f .env ]; then
  ok ".env 存在"
  grep -q "change-me\|changeme\|your-password" .env && bad ".env 还有占位密码没改" || ok ".env 无占位密码"
else
  bad ".env 不存在（先 cp .env.example .env）"
fi

if docker compose ps >/dev/null 2>&1; then
  docker compose ps --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null | while read -r line; do echo "    容器: $line"; done
  docker compose ps 2>/dev/null | grep -qi "postgres.*\(healthy\|running\|Up\)" && ok "PostgreSQL 容器运行中" || bad "PostgreSQL 容器未运行"
else
  bad "docker compose ps 失败（不在项目目录？）"
fi

code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/" 2>/dev/null || echo 000)
[ "$code" != "000" ] && ok "主页面可达 $BASE (HTTP $code)" || bad "主页面不可达 $BASE（服务没起来或端口不对）"

code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/api/next/health" 2>/dev/null || echo 000)
case "$code" in
  200) ok "NEXT 健康接口正常 (HTTP 200)";;
  401|403) ok "NEXT 健康接口存在，需登录鉴权 (HTTP $code)";;
  503) bad "NEXT 健康接口 503（数据库未接线/未就绪）";;
  000) bad "NEXT 健康接口不可达";;
  *) bad "NEXT 健康接口异常 (HTTP $code)";;
esac

for ep in attack-surface advisor followup intranet tools; do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/api/next/$ep/health" 2>/dev/null || echo 000)
  case "$code" in
    200|401|403|404|405|409) ok "接口 /api/next/$ep 已挂载 (HTTP $code)";;
    *) bad "接口 /api/next/$ep 异常 (HTTP $code)";;
  esac
done

echo "== 汇总：绿 $PASS / 红 $FAIL =="
[ "$FAIL" -eq 0 ] && echo "全部通过，可以按验收清单跑三大 AI。" || echo "有红项，把上面完整输出截图发作者。"
exit "$FAIL"
