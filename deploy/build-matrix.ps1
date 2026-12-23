# ARTEX NEXT Windows 构建矩阵（作者：火柴(huocai250)，AGPL-3.0）
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force dist | Out-Null
foreach ($t in @(@("windows","amd64"),@("linux","amd64"),@("darwin","arm64"))) {
  $env:CGO_ENABLED="0"; $env:GOOS=$t[0]; $env:GOARCH=$t[1]
  $ext = if ($t[0] -eq "windows") { ".exe" } else { "" }
  go build -trimpath -o "dist/artex-next-$($t[0])-$($t[1])$ext" ./cmd/artex
  if ($LASTEXITCODE -ne 0) { throw "build failed: $($t -join '/')" }
}
Get-ChildItem dist
