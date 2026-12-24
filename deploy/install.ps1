# ARTEX NEXT Windows 安装（作者：火柴(huocai250)，AGPL-3.0）
# 等价于 deploy\artex-next.ps1 install，保留旧入口兼容。
$ErrorActionPreference = "Stop"
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "artex-next.ps1") install
exit $LASTEXITCODE
