#!/usr/bin/env bash
# ARTEX NEXT 一键自检（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
# 用法：bash deploy/selfcheck.sh [端口，默认8787]（在项目根目录运行）
# 覆盖：部署文件/本地 build 接线、Docker、.env、容器、内嵌前端（非 404）、
# NEXT 健康与各子系统接口、集群节点接口。
set -u
cd "$(cd "$(dirname "$0")/.." && pwd)"
PORT="${1:-8787}"
BASE="http://localhost:${PORT}"
PASS=0; FAIL=0
ok()  { echo "[绿] $1"; PASS=$((PASS+1)); }
bad() { echo "[红] $1"; FAIL=$((FAIL+1)); }
http_code() { code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" 2>/dev/null); echo "${code:-000}"; }

echo "== ARTEX NEXT 自检 $(date '+%Y-%m-%d %H:%M:%S') =="

# ---- 部署文件与本地 build 接线（静态检查，不依赖服务起来）----
for f in Dockerfile Dockerfile.worker Dockerfile.gateway Dockerfile.sandbox \
         docker-compose.yml docker-compose.dev.yml docker-compose.prod.yml \
         deploy/build-frontend.sh deploy/artex-next.sh deploy/HYBRID-DISTRIBUTED.md; do
  [ -f "$f" ] && ok "部署文件存在: $f" || bad "部署文件缺失: $f"
done
if grep -q "dockerfile: Dockerfile$" docker-compose.yml && grep -q "embedui" Dockerfile; then
  ok "compose 主服务本地 build + Dockerfile 内嵌前端（embedui）"
else
  bad "compose/Dockerfile 未接本地 build+embedui（可能还在用上游镜像/无前端）"
fi
if grep -Eq 'image:.*ruoji6/artex[:}]' docker-compose.yml; then
  bad "docker-compose.yml 主服务仍指向 ruoji6/artex 上游镜像"
else
  ok "docker-compose.yml 主服务不使用 ruoji6/artex 上游镜像"
fi
grep -q "profiles: \[\"worker\"\]" docker-compose.yml \
  && ok "compose 已接 worker profile（--profile worker）" \
  || bad "compose 缺 worker profile"

command -v docker >/dev/null 2>&1 && ok "Docker 已安装: $(docker --version 2>/dev/null)" || bad "Docker 未安装（原生部署可忽略）"
docker compose version >/dev/null 2>&1 && ok "Docker Compose 可用" || bad "Docker Compose 不可用（原生部署可忽略）"
docker info >/dev/null 2>&1 && ok "Docker 引擎运行中" || bad "Docker 引擎未运行（先打开 Docker Desktop；原生部署可忽略）"

if [ -f .env ]; then
  ok ".env 存在"
  grep -q "change-me\|changeme\|your-password" .env && bad ".env 还有占位密码没改" || ok ".env 无占位密码"
  grep -q "^ARTEX_IMAGE=ruoji6/artex" .env && bad ".env ARTEX_IMAGE 仍是上游 ruoji6/artex（install/update 会自动改本地名）" || ok ".env 镜像名为本地构建"
else
  bad ".env 不存在（先 cp .env.example .env）"
fi

if docker compose ps >/dev/null 2>&1; then
  docker compose ps --format '{{.Service}} {{.State}} {{.Health}}' 2>/dev/null | while read -r line; do echo "    容器: $line"; done
  docker compose ps 2>/dev/null | grep -qi "postgres.*\(healthy\|running\|Up\)" && ok "PostgreSQL 容器运行中" || bad "PostgreSQL 容器未运行"
  docker compose --profile worker ps 2>/dev/null | grep -qi "worker.*\(healthy\|running\|Up\)" \
    && ok "Worker 容器运行中" || echo "    [提示] Worker 未运行（单机部署正常；分布式用 --profile worker 启用）"
else
  bad "docker compose ps 失败（不在项目目录或 Docker 未运行；原生部署看下面 HTTP 检查）"
fi

# ---- HTTP：内嵌前端 + NEXT 接线 ----
body=$(curl -s --max-time 5 "$BASE/" 2>/dev/null || true)
code=$(http_code "$BASE/")
if [ "$code" = "404" ] && printf '%s' "$body" | grep -q "前端未内嵌"; then
  bad "首页 404：二进制未内嵌前端（用 -tags embedui / deploy/build-matrix.sh 重构建）"
elif [ "$code" != "000" ]; then
  ok "主页面可达且非无前端 404 $BASE (HTTP $code)"
else
  bad "主页面不可达 $BASE（服务没起来或端口不对）"
fi

code=$(http_code "$BASE/api/health")
[ "$code" = "200" ] && ok "主服务健康接口正常 /api/health (HTTP 200)" || bad "主服务健康接口异常 /api/health (HTTP $code)"

code=$(http_code "$BASE/api/next/health")
case "$code" in
  200) ok "NEXT 健康接口正常 (HTTP 200)";;
  401|403) ok "NEXT 健康接口存在，需登录鉴权 (HTTP $code)";;
  503) bad "NEXT 健康接口 503（数据库未接线/未就绪）";;
  000) bad "NEXT 健康接口不可达";;
  *) bad "NEXT 健康接口异常 (HTTP $code)";;
esac

for ep in attack-surface advisor followup intranet tools sessions; do
  code=$(http_code "$BASE/api/next/$ep/health")
  case "$code" in
    200|401|403|404|405|409) ok "接口 /api/next/$ep 已挂载 (HTTP $code)";;
    *) bad "接口 /api/next/$ep 异常 (HTTP $code)";;
  esac
done

for ep in stats quota usage migrations; do
  code=$(http_code "$BASE/api/next/$ep")
  case "$code" in
    200|401|403) ok "查询接口 /api/next/$ep 已挂载 (HTTP $code)";;
    *) bad "查询接口 /api/next/$ep 异常 (HTTP $code)";;
  esac
done

# 集群节点接口（混合/分布式接线；404=cluster 路由未挂载，属待接线提示而非服务故障）
code=$(http_code "$BASE/api/next/cluster/nodes")
case "$code" in
  200|401|403) ok "集群接口 /api/next/cluster/nodes 已挂载 (HTTP $code)";;
  404) bad "集群接口 404：cluster 路由未接线（Worker 注册/分发暂不可用，见 deploy/HYBRID-DISTRIBUTED.md）";;
  *) bad "集群接口异常 (HTTP $code)";;
esac

# ---- 六项开关明示（第九轮 M2：五项默认开、=off 关；CRITICAL 默认关、=on 开）----
echo "-- 六项开关（.env 当前值；五项未写=开，CRITICAL 未写=关。UI: AI 控制中心可运行时切换，重启以 .env 为准）--"
for kv in "ARTEX_NEXT_TOOL_EXEC 真实工具执行 on" "ARTEX_NEXT_SESSION session/隧道 on" \
          "ARTEX_NEXT_PROBE 资产探测 on" "ARTEX_NEXT_DISCOVERY 内网发现 on" \
          "ARTEX_NEXT_ENABLE_CRITICAL CRITICAL工具 off" "ARTEX_NEXT_EGRESS egress出口代理 on"; do
  set -- $kv; var=$1; name=$2; def=$3
  val=""
  [ -f .env ] && val=$(grep -E "^${var}=" .env | tail -1 | cut -d= -f2-)
  case "$(printf '%s' "$val" | tr 'A-Z' 'a-z')" in
    on|true|1|yes) echo "    [开] $name ($var=$val)";;
    off|false|0|no) echo "    [关] $name ($var=$val)";;
    *) if [ "$def" = on ]; then echo "    [开·默认] $name ($var=${val:-未写})"; else echo "    [关·默认] $name ($var=${val:-未写})"; fi;;
  esac
done
code=$(http_code "$BASE/api/next/systems")
case "$code" in
  200|401|403) ok "六项开关状态接口 /api/next/systems 已挂载 (HTTP $code，default_off 明示六项)";;
  *) bad "六项开关状态接口 /api/next/systems 异常 (HTTP $code)";;
esac

echo "== 汇总：绿 $PASS / 红 $FAIL =="
[ "$FAIL" -eq 0 ] && echo "全部通过，可以按验收清单跑三大 AI。" || echo "有红项，把上面完整输出截图发作者。"
exit "$FAIL"
