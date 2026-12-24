# ARTEX NEXT Windows 构建矩阵（作者：火柴(huocai250)，AGPL-3.0）
# 先构建前端并同步 server/webui/dist，再以 -tags embedui 交叉编译全部目标
# （二进制内嵌前端，打开不 404）。用法：powershell deploy\build-matrix.ps1 [-SkipFrontend]
param([switch]$SkipFrontend, [string]$Out = "dist")
$ErrorActionPreference = "Stop"
# GOPROXY 检测：用户已设则不覆盖；先试官方，不通依次试镜像，选第一个通的。
if (-not $env:GOPROXY) {
  $goproxyOk = $null
  foreach ($gp in @("https://proxy.golang.org", "https://goproxy.cn", "https://goproxy.io")) {
    try {
      Invoke-WebRequest -Uri "$gp/" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop | Out-Null
      $goproxyOk = $gp; break
    } catch {
      # 根路径可能 404/403，能拿到 HTTP 响应也算通
      if ($_.Exception.Response) { $goproxyOk = $gp; break }
    }
  }
  if ($goproxyOk) {
    $env:GOPROXY = "$goproxyOk,direct"
    Write-Host "[GOPROXY] $goproxyOk"
  } else {
    Write-Host "[错误] proxy.golang.org / goproxy.cn / goproxy.io 都连不上，请检查网络或手动设置 GOPROXY 后重试"
    exit 1
  }
}
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force $Out | Out-Null
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw "未检测到 Go（>=1.26）：https://go.dev/dl/" }

if ($SkipFrontend) {
  if (-not (Test-Path "server/webui/dist/index.html")) { throw "-SkipFrontend 但 server/webui/dist/index.html 不存在" }
  Write-Host "== 复用已有内嵌前端 server/webui/dist"
} else {
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "未检测到 npm（前端构建需要 Node.js/npm）" }
  Push-Location web
  try {
    npm ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { npm install --no-audit --no-fund; if ($LASTEXITCODE -ne 0) { throw "npm install 失败" } }
    npm run build:static
    if ($LASTEXITCODE -ne 0) {
      Write-Host "[frontend] 构建失败，清缓存后 webpack 重试..."
      Remove-Item -Recurse -Force .next, out -ErrorAction SilentlyContinue
      $env:NEXT_BUILD_WEBPACK = "1"
      npm run build:static
      if ($LASTEXITCODE -ne 0) { throw "前端构建失败（webpack 重试亦失败）" }
    }
  } finally { Pop-Location }
  if (-not (Test-Path "web/out/index.html")) { throw "构建后缺 web/out/index.html，拒绝继续（否则首页 404）" }
  if (Test-Path "server/webui/dist") { Remove-Item -Recurse -Force "server/webui/dist" }
  Copy-Item -Recurse "web/out" "server/webui/dist"
}

$version = if ($env:ARTEX_BUILD_VERSION) { $env:ARTEX_BUILD_VERSION } else { "next-local" }
$targets = @(@("windows","amd64"),@("windows","arm64"),@("linux","amd64"),@("linux","arm64"),@("darwin","amd64"),@("darwin","arm64"))
foreach ($t in $targets) {
  $env:CGO_ENABLED = "0"; $env:GOOS = $t[0]; $env:GOARCH = $t[1]
  $ext = if ($t[0] -eq "windows") { ".exe" } else { "" }
  Write-Host "== $($t[0])/$($t[1]) (embedui)"
  go build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=$version" -o "$Out/artex-next-$($t[0])-$($t[1])$ext" ./cmd/artex
  if ($LASTEXITCODE -ne 0) { throw "build failed: $($t -join '/')" }
  if ($t[0] -eq "windows" -and $t[1] -eq "amd64") {
    Copy-Item "$Out/artex-next-windows-amd64.exe" "artex-next.exe" -Force
    Write-Host "[ok] Windows 主程序 -> $((Get-Location).Path)\artex-next.exe"
  }
}
Get-ChildItem $Out
