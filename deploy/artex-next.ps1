# ARTEX NEXT 原生部署生命周期脚本 Windows（作者：火柴(huocai250)，AGPL-3.0）
# 用法：powershell deploy\artex-next.ps1 <install|start|stop|restart|status|update|uninstall|env-check> [-Purge]
param(
  [Parameter(Position = 0)][string]$Action = "status",
  [switch]$Purge
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$Root = (Get-Location).Path
$PidFile = Join-Path $Root ".artex-next.pid"
$LogFile = Join-Path $Root "artex-next.log"
$Port = if ($env:ARTEX_PORT) { [int]$env:ARTEX_PORT } else { 8787 }

function Find-Bin {
  if ($env:ARTEX_BIN -and (Test-Path $env:ARTEX_BIN)) { return $env:ARTEX_BIN }
  foreach ($c in @("artex.exe", "dist\artex-next-windows-amd64.exe", "dist\artex-next-windows-arm64.exe")) {
    if (Test-Path $c) { return (Resolve-Path $c).Path }
  }
  $cmd = Get-Command artex-next -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return $null
}
function Running-Pid {
  if (-not (Test-Path $PidFile)) { return $null }
  $pidVal = Get-Content $PidFile -ErrorAction SilentlyContinue
  if ($pidVal -and (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) { return [int]$pidVal }
  return $null
}
function Cmd-EnvCheck {
  Write-Host "== 环境检查 Windows $env:PROCESSOR_ARCHITECTURE"
  foreach ($c in @("go", "node", "npm", "docker", "git")) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { Write-Host "[ok] $c 已安装" } else { Write-Host "[--] $c 未安装" }
  }
  $bin = Find-Bin
  if ($bin) { Write-Host "[ok] 二进制: $bin" } else { Write-Host "[--] 未找到二进制（先 powershell deploy\build-matrix.ps1）" }
  if (Test-Path .env) { Write-Host "[ok] .env 存在" } else { Write-Host "[--] .env 不存在（copy .env.example .env）" }
}
function Cmd-Install {
  $bin = Find-Bin
  if (-not $bin) { & powershell -ExecutionPolicy Bypass -File deploy\build-matrix.ps1; $bin = Find-Bin }
  if (-not $bin) { throw "构建后仍无二进制" }
  $dest = Join-Path $env:LOCALAPPDATA "ARTEX-NEXT"
  New-Item -ItemType Directory -Force $dest | Out-Null
  Copy-Item $bin (Join-Path $dest "artex-next.exe") -Force
  if (-not (Test-Path .env)) { Copy-Item .env.example .env }
  Write-Host "已装到 $dest\artex-next.exe"
  Write-Host "Windows 服务（管理员 PowerShell）：powershell deploy\windows\install-service.ps1 install"
  Write-Host "启动：powershell deploy\artex-next.ps1 start -> http://localhost:$Port"
}
function Cmd-Start {
  $running = Running-Pid
  if ($running) { Write-Host "已在运行 pid=$running -> http://localhost:$Port"; return }
  $bin = Find-Bin
  if (-not $bin) { throw "未找到二进制，先 install 或 build-matrix" }
  New-Item -ItemType Directory -Force data | Out-Null
  $proc = Start-Process -FilePath $bin -ArgumentList @("-addr", ":$Port", "-proxy", "127.0.0.1:8788") `
    -WorkingDirectory $Root -RedirectStandardOutput $LogFile -RedirectStandardError "$LogFile.err" `
    -WindowStyle Hidden -PassThru
  Set-Content $PidFile $proc.Id
  foreach ($i in 1..30) {
    try {
      Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/health" -TimeoutSec 2 -UseBasicParsing | Out-Null
      Write-Host "已启动 pid=$($proc.Id) -> http://localhost:$Port（日志 $LogFile）"; return
    } catch { Start-Sleep 1 }
    if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) { throw "进程已退出，看日志 $LogFile.err" }
  }
  throw "已拉起但健康检查未过，看日志 $LogFile"
}
function Cmd-Stop {
  $running = Running-Pid
  if ($running) {
    Stop-Process -Id $running -ErrorAction SilentlyContinue
    Start-Sleep 2
    if (Get-Process -Id $running -ErrorAction SilentlyContinue) { Stop-Process -Id $running -Force }
    Write-Host "已停止 pid=$running"
  } else { Write-Host "未在运行" }
  Remove-Item $PidFile -ErrorAction SilentlyContinue
}
function Cmd-Status {
  $running = Running-Pid
  if ($running) {
    Write-Host "运行中 pid=$running port=$Port"
    try { (Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/health" -TimeoutSec 3 -UseBasicParsing).Content }
    catch { Write-Host "健康接口无响应" }
  } else { Write-Host "未运行"; exit 3 }
}
function Cmd-Update {
  if ((Test-Path .git) -and (Get-Command git -ErrorAction SilentlyContinue)) {
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { Write-Host "git pull 未能快进，沿用当前代码继续构建" }
  }
  $wasRunning = [bool](Running-Pid)
  if ($wasRunning) { Cmd-Stop }
  $bin = Find-Bin
  if ($bin) { Copy-Item $bin "$bin.old" -Force; Write-Host "已备份旧二进制 -> $bin.old" }
  & powershell -ExecutionPolicy Bypass -File deploy\build-matrix.ps1
  if ($wasRunning) { Cmd-Start }
  Write-Host "更新完成"
}
function Cmd-Uninstall {
  Cmd-Stop
  $dest = Join-Path $env:LOCALAPPDATA "ARTEX-NEXT\artex-next.exe"
  if (Test-Path $dest) { Remove-Item $dest -Force; Write-Host "已删 $dest" }
  Write-Host "Windows 服务如已装：管理员运行 powershell deploy\windows\install-service.ps1 uninstall"
  if ($Purge) {
    Remove-Item -Recurse -Force data -ErrorAction SilentlyContinue
    Remove-Item $LogFile, "$LogFile.err" -ErrorAction SilentlyContinue
    Write-Host "已删除 data 与日志（-Purge）"
  } else { Write-Host "数据与配置保留（data\.env、config.json）；彻底删除加 -Purge" }
}

switch ($Action) {
  "install" { Cmd-Install }
  "start" { Cmd-Start }
  "stop" { Cmd-Stop }
  "restart" { Cmd-Stop; Cmd-Start }
  "status" { Cmd-Status }
  "update" { Cmd-Update }
  "uninstall" { Cmd-Uninstall }
  "env-check" { Cmd-EnvCheck }
  default { Write-Host "用法：powershell deploy\artex-next.ps1 <install|start|stop|restart|status|update|uninstall|env-check> [-Purge]"; exit 2 }
}
