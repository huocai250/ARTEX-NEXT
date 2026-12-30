#!/usr/bin/env bash
# ARTEX-NEXT 启动前自检（原生/Termux 部署用，不假设 Docker）
#
# 与 deploy/selfcheck.sh 的分工：selfcheck 是服务起来之后的接线/接口检查
# （偏 Docker 部署）；本脚本是启动之前查环境——二进制、配置、端口、
# PostgreSQL 连通、目录可写——把最常见的起不来原因提前报出来。
#
# 用法：
#   bash scripts/startup-check.sh              # 默认查 ./artex 与 8787 端口
#   bash scripts/startup-check.sh --port 9000  # 指定将要监听的端口
#   bash scripts/startup-check.sh --bin PATH   # 指定二进制路径
#
# 退出码：0 全部通过（黄项不算失败）；非 0 为红项个数（上限 125）。
# 安全：只 grep 读取 .env 里非密钥的键（端口/主机），绝不 source .env、
# 绝不打印密码/Key 的值。
set -u
cd "$(cd "$(dirname "$0")/.." && pwd)"

BIN="./artex"
PORT=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --port)
      [ "$#" -ge 2 ] || { echo "[startup-check] --port 需要端口参数" >&2; exit 2; }
      PORT="$2"; shift 2 ;;
    --bin)
      [ "$#" -ge 2 ] || { echo "[startup-check] --bin 需要路径参数" >&2; exit 2; }
      BIN="$2"; shift 2 ;;
    --help|-h)
      sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "[startup-check] 未知参数：$1（--help 看用法）" >&2; exit 2 ;;
  esac
done

PASS=0; FAIL=0
ok()   { echo "[绿] $1"; PASS=$((PASS+1)); }
bad()  { echo "[红] $1"; FAIL=$((FAIL+1)); }
warn() { echo "[黄] $1"; }

# 只读单个非密钥键：环境变量优先，其次 .env（不 source，避免执行任意内容）。
env_get() {
  key="$1"
  eval "val=\${$key:-}"
  if [ -z "$val" ] && [ -f .env ]; then
    val="$(grep -E "^${key}=" .env 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '\r')"
  fi
  printf '%s' "$val"
}

is_termux() {
  [ -n "${TERMUX_VERSION:-}" ] && return 0
  case "${PREFIX:-}" in *com.termux*) return 0 ;; esac
  [ "$(uname -o 2>/dev/null || true)" = "Android" ] && return 0
  return 1
}

echo "== ARTEX-NEXT 启动前自检 $(date '+%Y-%m-%d %H:%M:%S') =="
is_termux && echo "    环境：Termux/Android（browser MCP 工具为 0 是平台限制，属正常，见 docs/故障排查.md）"

# ---- 二进制 ----
if [ -f "$BIN" ]; then
  if [ -x "$BIN" ]; then
    ok "二进制存在且可执行：$BIN"
  else
    bad "二进制存在但不可执行：$BIN（修法：chmod +x $BIN；若在 /sdcard 上请移到 Termux 家目录）"
  fi
  if command -v file >/dev/null 2>&1; then
    echo "    $(file "$BIN" 2>/dev/null)"
  fi
else
  bad "找不到二进制：$BIN（先构建：bash scripts/termux-prebuild.sh，或 bash install.sh 选本地编译）"
fi

# ---- 配置文件 ----
if [ -f config.json ]; then
  ok "config.json 存在"
  # 只做最粗的 JSON 形状检查，不解析/不打印里面的密码。
  if command -v python3 >/dev/null 2>&1; then
    if python3 -c 'import json,sys; json.load(open("config.json"))' 2>/dev/null; then
      ok "config.json 是合法 JSON"
    else
      bad "config.json 不是合法 JSON（启动会报错；对照 config.example.json 检查逗号/引号）"
    fi
  fi
elif [ -n "$(env_get ARTEX_PG_DSN)" ]; then
  ok "无 config.json，但已设 ARTEX_PG_DSN 环境变量"
else
  warn "无 config.json 且未见 ARTEX_PG_DSN（首次安装请跑 bash install.sh 生成，或 cp config.example.json config.json 后改数据库连接）"
fi

if [ -f .env ]; then
  ok ".env 存在"
  if grep -Eq 'change-me|changeme|your-password|sk-your-api-key' .env 2>/dev/null; then
    warn ".env 里还有占位符（change-me / sk-your-api-key 等），相关功能会按未配置处理"
  else
    ok ".env 无已知占位符"
  fi
else
  warn ".env 不存在（原生部署可只用 config.json；Docker 部署必须有，先 cp .env.example .env）"
fi

# ---- 端口 ----
if [ -z "$PORT" ]; then
  PORT="$(env_get ARTEX_PORT)"
  [ -n "$PORT" ] || PORT=8787
fi
case "$PORT" in
  ''|*[!0-9]*) bad "端口不是数字：$PORT（ARTEX_PORT 应为 1-65535，填错程序会回退 8787）"; PORT=8787 ;;
  *)
    if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
      bad "端口超出范围：$PORT（应为 1-65535，填错程序会回退 8787）"; PORT=8787
    fi ;;
esac
# 尝试连接本机端口：连得上说明已被占用（或服务已在跑）。
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  exec 3>&- 3<&- 2>/dev/null || true
  warn "端口 $PORT 已有进程在监听（服务可能已启动；若不是 ARTEX，先停掉占用者或换 ARTEX_PORT）"
else
  ok "端口 $PORT 空闲"
fi

# ---- PostgreSQL 连通（只查 TCP 可达，不用账号密码试登录）----
PG_HOST="$(env_get POSTGRES_HOST)"; [ -n "$PG_HOST" ] || PG_HOST=127.0.0.1
# PG_HOST 来自 .env 且下面会拼进 /dev/tcp 路径，只允许主机名/IP 字符集。
case "$PG_HOST" in
  *[!A-Za-z0-9._:-]*) warn "POSTGRES_HOST 含非法字符，已回退 127.0.0.1 检查"; PG_HOST=127.0.0.1 ;;
esac
PG_PORT="$(env_get POSTGRES_PORT)"; [ -n "$PG_PORT" ] || PG_PORT=5432
case "$PG_PORT" in ''|*[!0-9]*) PG_PORT=5432 ;; esac
if command -v pg_isready >/dev/null 2>&1; then
  if pg_isready -h "$PG_HOST" -p "$PG_PORT" -t 3 >/dev/null 2>&1; then
    ok "PostgreSQL 可达：$PG_HOST:$PG_PORT（pg_isready）"
  else
    bad "PostgreSQL 不可达：$PG_HOST:$PG_PORT（先启动 PG；Termux: pg_ctl -D \$PREFIX/var/lib/postgresql start，Docker: docker compose ps）"
  fi
elif command -v timeout >/dev/null 2>&1; then
  if timeout 3 bash -c "exec 3<>/dev/tcp/$PG_HOST/$PG_PORT" 2>/dev/null; then
    ok "PostgreSQL 端口可达：$PG_HOST:$PG_PORT（TCP）"
  else
    bad "PostgreSQL 端口不可达：$PG_HOST:$PG_PORT（先启动 PG 再启动 ARTEX）"
  fi
else
  warn "无 pg_isready/timeout，跳过 PostgreSQL 连通检查（$PG_HOST:$PG_PORT）"
fi

# ---- 目录 ----
for d in prompts skills; do
  [ -d "$d" ] && ok "目录存在：$d/" || warn "目录缺失：$d/（预构建包传文件时别漏；缺 prompts 会影响三大 AI 提示词）"
done
DATA_DIR="$(env_get ARTEX_DATA_DIR)"; [ -n "$DATA_DIR" ] || DATA_DIR="./data"
if [ -d "$DATA_DIR" ]; then
  [ -w "$DATA_DIR" ] && ok "数据目录可写：$DATA_DIR" || bad "数据目录不可写：$DATA_DIR（改权限或换 ARTEX_DATA_DIR）"
else
  warn "数据目录不存在：$DATA_DIR（程序启动时应会自动创建；若创建失败检查当前目录权限）"
fi
[ -w . ] && ok "当前目录可写（日志/密钥文件落盘）" || bad "当前目录不可写：$PWD"

avail_kb="$(df -Pk . 2>/dev/null | awk 'NR==2 {print $4}')"
if [ -n "${avail_kb:-}" ] && [ "$avail_kb" -lt 262144 ] 2>/dev/null; then
  warn "可用磁盘空间不足 256MiB（约 $((avail_kb/1024))MiB），流量/报告落盘可能失败"
fi

echo "== 汇总：绿 $PASS / 红 $FAIL =="
if [ "$FAIL" -eq 0 ]; then
  echo "自检通过，可以启动：./start.sh（浏览器打开 http://127.0.0.1:$PORT）"
else
  echo "有红项，先按上面修法处理再启动；常见问题见 docs/故障排查.md"
fi
[ "$FAIL" -gt 125 ] && FAIL=125
exit "$FAIL"
