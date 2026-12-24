#!/bin/sh
# ARTEX NEXT Worker 入口（作者：火柴(huocai250)，AGPL-3.0）
# 设置 ARTEX_CLUSTER_CONTROL_URL 时：向控制面注册本节点 + 周期心跳
# （POST /api/next/cluster/register、/heartbeat，见 next/cluster.go），
# 心跳 404（控制面重启丢注册表）自动重新注册。未设置时只跑 Worker 本体。
# 环境变量：
#   ARTEX_CLUSTER_CONTROL_URL  控制面地址，如 http://artex:8787
#   ARTEX_CLUSTER_TOKEN        集群认证令牌（X-Cluster-Token，与控制面一致）
#   ARTEX_WORKER_ID            节点 ID（默认主机名；多副本必须各不相同）
#   ARTEX_WORKER_ADDR          节点可达地址（分发结果里返回给控制面）
#   ARTEX_WORKER_LABELS        标签 k=v,k=v（如 zone=lan,tool=nmap）
#   ARTEX_WORKER_CAPACITY      并行任务上限（默认 2）
#   ARTEX_CLUSTER_HEARTBEAT_S  心跳间隔秒（默认 10，须小于控制面 TTL 30s）
set -u

WORKER_ID="${ARTEX_WORKER_ID:-$(hostname)}"
WORKER_ADDR="${ARTEX_WORKER_ADDR:-http://$(hostname):8787}"
CAPACITY="${ARTEX_WORKER_CAPACITY:-2}"
INTERVAL="${ARTEX_CLUSTER_HEARTBEAT_S:-10}"
CONTROL="${ARTEX_CLUSTER_CONTROL_URL:-}"
CONTROL="${CONTROL%/}"

# 标签 k=v,k=v -> JSON 对象；只接受 [A-Za-z0-9._/-]，防 JSON 注入。
labels_json() {
  out=""; rest="${ARTEX_WORKER_LABELS:-}"
  while [ -n "$rest" ]; do
    case "$rest" in *,*) pair="${rest%%,*}"; rest="${rest#*,}" ;; *) pair="$rest"; rest="" ;; esac
    k="${pair%%=*}"; v="${pair#*=}"
    case "$k" in ''|*[!A-Za-z0-9._/-]*) continue ;; esac
    case "$v" in *[!A-Za-z0-9._/-]*) continue ;; esac
    [ -n "$out" ] && out="$out,"
    out="$out\"$k\":\"$v\""
  done
  printf '{%s}' "$out"
}

cluster_post() { # $1=path $2=json -> 输出 HTTP 状态码
  if [ -n "${ARTEX_CLUSTER_TOKEN:-}" ]; then
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
      -H 'Content-Type: application/json' \
      -H "X-Cluster-Token: ${ARTEX_CLUSTER_TOKEN}" \
      -d "$2" "${CONTROL}$1" 2>/dev/null || echo 000
  else
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
      -H 'Content-Type: application/json' \
      -d "$2" "${CONTROL}$1" 2>/dev/null || echo 000
  fi
}

register() {
  code=$(cluster_post /api/next/cluster/register \
    "{\"id\":\"${WORKER_ID}\",\"addr\":\"${WORKER_ADDR}\",\"capacity\":${CAPACITY},\"labels\":$(labels_json)}")
  echo "[worker] register id=${WORKER_ID} addr=${WORKER_ADDR} -> HTTP ${code}"
}

heartbeat_loop() {
  # 等本体起来再注册，避免控制面分发到未就绪节点。
  i=0
  while [ $i -lt 30 ]; do
    curl -fsS --max-time 2 http://127.0.0.1:8787/api/health >/dev/null 2>&1 && break
    i=$((i + 1)); sleep 2
  done
  register
  while :; do
    sleep "$INTERVAL"
    code=$(cluster_post /api/next/cluster/heartbeat "{\"id\":\"${WORKER_ID}\"}")
    if [ "$code" = "404" ]; then
      echo "[worker] heartbeat 404（控制面注册表已重置），重新注册"
      register
    elif [ "$code" != "200" ]; then
      echo "[worker] heartbeat -> HTTP ${code}（控制面不可达或未接线 cluster 路由，稍后重试）"
    fi
  done
}

if [ -n "$CONTROL" ]; then
  heartbeat_loop &
else
  echo "[worker] 未设置 ARTEX_CLUSTER_CONTROL_URL，跳过节点注册/心跳（单机 Worker）"
fi

exec /app/artex "$@"
