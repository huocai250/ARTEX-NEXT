#!/usr/bin/env bash
# GOPROXY 检测：用户已设则不覆盖；先试官方，不通依次试镜像，选第一个通的。
if [ -z "${GOPROXY:-}" ]; then
  _goproxy_ok=""
  for _gp in "https://proxy.golang.org" "https://goproxy.cn" "https://goproxy.io"; do
    if curl -fsS --max-time 5 -o /dev/null "$_gp/github.com/%21autumn-27/norma/@v/list" 2>/dev/null || curl -fsS --max-time 5 -o /dev/null "$_gp/" 2>/dev/null; then
      _goproxy_ok="$_gp"; break
    fi
  done
  if [ -n "$_goproxy_ok" ]; then
    export GOPROXY="$_goproxy_ok,direct"
    echo "[GOPROXY] $_goproxy_ok"
  else
    echo "[错误] proxy.golang.org / goproxy.cn / goproxy.io 都连不上，请检查网络或手动设置 GOPROXY 后重试" >&2
    exit 1
  fi
  unset _gp _goproxy_ok
fi
# ARTEX NEXT 跨平台构建矩阵（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
# 先构建前端并同步 server/webui/dist，再以 -tags embedui 交叉编译全部目标，
# 保证每个原生二进制都内嵌前端（打开不 404）。Termux 上前端自动 --webpack。
# 用法：bash deploy/build-matrix.sh [输出目录，默认 dist]
# 环境变量：ARTEX_SKIP_FRONTEND=1 复用已有 server/webui/dist（须含 index.html）；
#           ARTEX_TARGETS=linux/amd64,darwin/arm64 覆盖目标列表；
#           ARTEX_BUILD_VERSION=vX.Y.Z 注入版本号。
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-dist}"
mkdir -p "$OUT"

command -v go >/dev/null 2>&1 || { echo "未检测到 Go（>=1.26）：https://go.dev/dl/" >&2; exit 1; }

if [ "${ARTEX_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -f server/webui/dist/index.html ] || {
    echo "ARTEX_SKIP_FRONTEND=1 但 server/webui/dist/index.html 不存在，先跑 deploy/build-frontend.sh" >&2; exit 1; }
  echo "== 复用已有内嵌前端 server/webui/dist"
else
  bash deploy/build-frontend.sh
fi

VERSION="${ARTEX_BUILD_VERSION:-next-local}"
TARGETS="${ARTEX_TARGETS:-linux/amd64,linux/arm64,windows/amd64,windows/arm64,darwin/amd64,darwin/arm64}"
OLD_IFS="$IFS"; IFS=','
# shellcheck disable=SC2206
TARGET_LIST=($TARGETS)
IFS="$OLD_IFS"
for target in "${TARGET_LIST[@]}"; do
  os="${target%/*}"; arch="${target#*/}"; ext=""
  [ "$os" = "windows" ] && ext=".exe"
  echo "== $target (embedui)"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -tags embedui -trimpath \
    -ldflags="-s -w -buildid= -X main.version=${VERSION}" \
    -o "$OUT/artex-next-$os-$arch$ext" ./cmd/artex
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -buildid=" -o "$OUT/artex-next-worker-$os-$arch$ext" ./cmd/artex-next-worker
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -buildid=" -o "$OUT/artex-next-migrate-$os-$arch$ext" ./next/cmd/artex-next-migrate
  if [ "$os" = "windows" ] && [ "$arch" = "amd64" ]; then
    cp "$OUT/artex-next-windows-amd64.exe" ./artex-next.exe
    echo "[ok] Windows 主程序 -> $(pwd)/artex-next.exe"
  fi
done
ls -lh "$OUT"
