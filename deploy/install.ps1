# ARTEX NEXT Windows 安装（作者：火柴(huocai250)，AGPL-3.0）
$ErrorActionPreference = "Stop"
$bin = "dist\artex-next-windows-amd64.exe"
if (-not (Test-Path $bin)) { throw "先运行 deploy\build-matrix.ps1" }
$dest = Join-Path $env:LOCALAPPDATA "ARTEX-NEXT"
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item $bin (Join-Path $dest "artex-next.exe") -Force
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Write-Host "已装到 $dest\artex-next.exe，编辑 .env 后运行，或 docker compose up -d"
