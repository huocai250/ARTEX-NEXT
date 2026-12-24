#!/usr/bin/env bash
# ARTEX NEXT 前端静态构建 + 同步内嵌目录（作者：火柴(huocai250)，AGPL-3.0）
# install.sh / update.sh / build.sh / deploy/build-matrix.sh 共用，避免各写一套。
#
# Termux / android-arm64：Turbopack 无原生二进制，next build 直接失败。
# 旧问题：重构建时脚本先撞 Turbopack 失败、用户得手动改 package.json 才行。
# 本脚本自动处理：① 事前检测 Termux/Android 直接 NEXT_BUILD_WEBPACK=1；
# ② 首次构建失败清 .next/out 缓存后 webpack 重试一次；③ 校验 index.html，
# 没有产物就报错退出，绝不打出打开首页 404 的无前端二进制。
# 环境变量：ARTEX_SKIP_NPM_CI=1 跳过 npm ci；NEXT_BUILD_WEBPACK=1 强制 webpack。
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

command -v npm >/dev/null 2>&1 || { echo "[frontend] 未检测到 npm（需要 Node.js/npm）" >&2; exit 1; }

is_termux_or_android() {
  [ -n "${TERMUX_VERSION:-}" ] && return 0
  case "${PREFIX:-}" in *com.termux*) return 0 ;; esac
  [ "$(uname -o 2>/dev/null || true)" = "Android" ] && return 0
  # node 自报平台（Termux 的 nodejs 报 android；个别 proot 环境报 linux，上两条兜底）
  [ "$(node -p 'process.platform' 2>/dev/null || true)" = "android" ] && return 0
  return 1
}

if [ "${NEXT_BUILD_WEBPACK:-0}" != "1" ] && is_termux_or_android; then
  echo "[frontend] 检测到 Termux/Android（Turbopack 不支持），自动使用 --webpack 构建"
  export NEXT_BUILD_WEBPACK=1
fi

if [ "${ARTEX_SKIP_NPM_CI:-0}" != "1" ]; then
  # npm ci 在 Termux 上可能因原生依赖/缓存失败；失败时退 npm install，不直接卡死。
  if ! (cd web && npm ci --no-audit --no-fund); then
    echo "[frontend] npm ci 失败，改用 npm install 重试…" >&2
    (cd web && npm install --no-audit --no-fund)
  fi
fi

build_once() { (cd web && npm run build:static); }

if ! build_once; then
  if [ "${NEXT_BUILD_WEBPACK:-0}" = "1" ]; then
    echo "[frontend] 前端构建失败（已是 webpack 版），请看上方日志" >&2
    exit 1
  fi
  echo "[frontend] 前端构建失败，清缓存后改用 webpack 重试（NEXT_BUILD_WEBPACK=1）…" >&2
  rm -rf web/.next web/out
  NEXT_BUILD_WEBPACK=1 build_once || {
    echo "[frontend] 前端构建失败（webpack 重试亦失败），请看上方日志" >&2; exit 1; }
fi

[ -f web/out/index.html ] || {
  echo "[frontend] 构建后缺 web/out/index.html，拒绝继续（否则二进制打开首页 404）" >&2; exit 1; }

mkdir -p server/webui/dist
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete web/out/ server/webui/dist/
else
  rm -rf server/webui/dist && cp -r web/out server/webui/dist
fi
[ -f server/webui/dist/index.html ] || {
  echo "[frontend] 同步后缺 server/webui/dist/index.html" >&2; exit 1; }
echo "[frontend] 静态前端已同步到 server/webui/dist（embedui 内嵌就绪）"
