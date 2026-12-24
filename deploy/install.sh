#!/usr/bin/env bash
# ARTEX NEXT Linux/macOS 一键安装（作者：火柴(huocai250)，AGPL-3.0）
# 等价于 deploy/artex-next.sh install，保留旧入口兼容。
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
exec bash deploy/artex-next.sh install
