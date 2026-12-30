#!/usr/bin/env bash
# ARTEX-NEXT Termux 预构建脚本
#
# 两种用法：
#   1) 在 Termux 本机跑：原生构建（GOOS/GOARCH 不设，走本机 golang），
#      前端自动 --webpack（deploy/build-frontend.sh 已处理）。
#   2) 在电脑/服务器上跑：交叉编译 GOOS=android 的二进制，传到手机
#      Termux 家目录后 chmod +x 即可跑，省掉手机上几分钟的前端+Go 构建。
#      注意：根目录 build.sh 只支持 linux/darwin/windows，会拒绝 android
#      目标，所以本脚本直接 go build，不走 build.sh。
#
# 用法：
#   bash scripts/termux-prebuild.sh                 # 构建前端 + 二进制到 ./artex
#   bash scripts/termux-prebuild.sh --check-only    # 只查依赖/环境，不构建
#   bash scripts/termux-prebuild.sh --skip-frontend # 复用已有 server/webui/dist
#   bash scripts/termux-prebuild.sh --skip-npm-ci   # 前端构建跳过 npm ci
#   bash scripts/termux-prebuild.sh --arch arm64    # 交叉编译架构（默认 arm64）
#   bash scripts/termux-prebuild.sh --output PATH   # 二进制输出路径（默认 ./artex）
#
# 环境变量：ARTEX_BUILD_VERSION 注入版本号（默认 next-local，与本地构建口径一致）。
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

CHECK_ONLY=0
SKIP_FRONTEND=0
ARCH="arm64"
OUTPUT="./artex"

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check-only) CHECK_ONLY=1; shift ;;
    --skip-frontend) SKIP_FRONTEND=1; shift ;;
    --skip-npm-ci) export ARTEX_SKIP_NPM_CI=1; shift ;;
    --arch)
      [ "$#" -ge 2 ] || { echo "[termux-prebuild] --arch 需要参数（arm64/arm/amd64）" >&2; exit 2; }
      ARCH="$2"; shift 2 ;;
    --output)
      [ "$#" -ge 2 ] || { echo "[termux-prebuild] --output 需要路径参数" >&2; exit 2; }
      OUTPUT="$2"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "[termux-prebuild] 未知参数：$1（--help 看用法）" >&2; exit 2 ;;
  esac
done

case "$ARCH" in
  arm64|arm|amd64|386) ;;
  *) echo "[termux-prebuild] 不支持的架构：$ARCH（支持 arm64/arm/amd64/386，手机一般 arm64）" >&2; exit 2 ;;
esac

is_termux() {
  [ -n "${TERMUX_VERSION:-}" ] && return 0
  case "${PREFIX:-}" in *com.termux*) return 0 ;; esac
  [ "$(uname -o 2>/dev/null || true)" = "Android" ] && return 0
  return 1
}

FAIL=0
ok()   { echo "[绿] $1"; }
bad()  { echo "[红] $1"; FAIL=$((FAIL+1)); }
warn() { echo "[黄] $1"; }

if is_termux; then
  MODE="termux-native"
  echo "== Termux 本机预构建（原生构建）=="
else
  MODE="cross-android"
  echo "== Termux 预构建（本机交叉编译 GOOS=android/$ARCH，产物传到手机跑）=="
fi

# ---- 依赖检查 ----
if command -v go >/dev/null 2>&1; then
  ok "Go: $(go version 2>/dev/null)"
else
  bad "未检测到 Go（项目需要 Go 1.26+）"
  is_termux && echo "     Termux 安装：pkg install golang" >&2
fi

if [ "$SKIP_FRONTEND" = "1" ]; then
  if [ -f server/webui/dist/index.html ]; then
    ok "复用已有前端产物 server/webui/dist/index.html"
  else
    bad "--skip-frontend 但 server/webui/dist/index.html 不存在（打出的二进制首页会 404）"
  fi
else
  if command -v npm >/dev/null 2>&1; then
    ok "Node/npm: node $(node --version 2>/dev/null) / npm $(npm --version 2>/dev/null)"
  else
    bad "未检测到 npm（前端静态构建需要 Node.js/npm，或用 --skip-frontend 复用已有产物）"
    is_termux && echo "     Termux 安装：pkg install nodejs" >&2
  fi
fi

if is_termux; then
  # 运行时依赖只提示不拦构建：没有 PG 也能先把二进制打出来。
  command -v psql >/dev/null 2>&1 \
    && ok "PostgreSQL 客户端 psql 已装" \
    || warn "未检测到 psql（运行时需要 PostgreSQL：pkg install postgresql）"
  case "$PWD" in
    /sdcard/*|/storage/*)
      warn "当前目录在共享存储（$PWD），该分区通常 noexec，二进制可能跑不起来；建议把仓库放在 Termux 家目录（~/）下" ;;
    *) ok "仓库目录 $PWD（可执行分区）" ;;
  esac
fi

# 磁盘空间：前端 node_modules + Go 构建缓存吃空间，低于 1GiB 先警告。
avail_kb="$(df -Pk . 2>/dev/null | awk 'NR==2 {print $4}')"
if [ -n "${avail_kb:-}" ] && [ "$avail_kb" -lt 1048576 ] 2>/dev/null; then
  warn "当前分区可用空间不足 1GiB（约 $((avail_kb/1024))MiB），前端构建可能因空间不足失败"
fi

if [ "$FAIL" -ne 0 ]; then
  echo "== 依赖检查未通过（红 $FAIL 项），先补齐再构建 ==" >&2
  exit 1
fi
if [ "$CHECK_ONLY" = "1" ]; then
  echo "== --check-only：依赖齐全，可以构建（去掉 --check-only 正式构建）=="
  exit 0
fi

# ---- 前端 ----
if [ "$SKIP_FRONTEND" != "1" ]; then
  echo "[termux-prebuild] 构建前端静态资源（Termux 上自动 --webpack）…"
  bash deploy/build-frontend.sh
fi
[ -f server/webui/dist/index.html ] || {
  echo "[termux-prebuild] 缺 server/webui/dist/index.html，拒绝继续（否则二进制首页 404）" >&2
  exit 1
}

# ---- Go 二进制 ----
VERSION="${ARTEX_BUILD_VERSION:-next-local}"
VERSION="${VERSION#v}"
mkdir -p "$(dirname "$OUTPUT")"
if [ "$MODE" = "termux-native" ]; then
  echo "[termux-prebuild] 原生编译（embedui 内嵌前端）→ $OUTPUT"
  CGO_ENABLED=0 go build -tags embedui -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
    -o "$OUTPUT" ./cmd/artex
else
  echo "[termux-prebuild] 交叉编译 GOOS=android GOARCH=$ARCH（embedui 内嵌前端）→ $OUTPUT"
  CGO_ENABLED=0 GOOS=android GOARCH="$ARCH" go build -tags embedui -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
    -o "$OUTPUT" ./cmd/artex
fi
chmod +x "$OUTPUT" 2>/dev/null || true

if command -v file >/dev/null 2>&1; then file "$OUTPUT" || true; fi
echo "[绿] 构建完成：$OUTPUT（版本 $VERSION）"
if [ "$MODE" = "cross-android" ]; then
  cat <<EOF
下一步（把产物传到手机）：
  1. 把 $OUTPUT 以及 config.json/.env、prompts/、skills/ 传到 Termux 家目录
     （不要放 /sdcard，共享存储通常 noexec 跑不起来）。
  2. Termux 里：chmod +x ./artex && bash scripts/startup-check.sh
  3. 启动：./start.sh   （或直接 ./artex）
  注意：交叉编译产物是纯 Go（CGO_ENABLED=0），首次上真机请先验证能正常
  连数据库、解析域名；若 DNS 等行为异常，改在 Termux 本机跑本脚本原生构建。
EOF
else
  cat <<'EOF'
下一步：
  bash scripts/startup-check.sh   # 启动前自检（配置/端口/数据库）
  ./start.sh                      # 守护启动（或直接 ./artex）
EOF
fi
