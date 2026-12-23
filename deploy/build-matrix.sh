#!/usr/bin/env bash
# ARTEX NEXT 跨平台构建矩阵（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
mkdir -p "$OUT"
for target in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""
  [ "$os" = "windows" ] && ext=".exe"
  echo "== $target"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -o "$OUT/artex-next-$os-$arch$ext" ./cmd/artex
done
ls -lh "$OUT"
