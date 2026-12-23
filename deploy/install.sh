#!/usr/bin/env bash
# ARTEX NEXT Linux/macOS 一键安装（作者：火柴(huocai250)，AGPL-3.0）
set -euo pipefail
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"; case "$ARCH" in x86_64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; *) echo "不支持的架构 $ARCH"; exit 1;; esac
BIN="artex-next-$OS-$ARCH"
[ -f "dist/$BIN" ] || { echo "先运行 deploy/build-matrix.sh 生成 dist/$BIN"; exit 1; }
install -m 0755 "dist/$BIN" "${INSTALL_DIR:-/usr/local/bin}/artex-next" 2>/dev/null || { mkdir -p "$HOME/.local/bin"; install -m 0755 "dist/$BIN" "$HOME/.local/bin/artex-next"; echo "已装到 ~/.local/bin/artex-next（确保在 PATH）"; }
[ -f .env ] || cp .env.example .env
echo "完成。编辑 .env 后运行 artex-next，或 docker compose up -d"
