# ARTEX NEXT Windows 一键安装（作者：火柴(huocai250)，AGPL-3.0）
# 和 install.sh 一样：先选方式、填完信息，再安装启动。
#   1) Docker 部署（推荐）
#   2) 本地编译运行（Go + 前端构建）
# 用法：powershell -ExecutionPolicy Bypass -File deploy\install.ps1 [-Docker|-Local]
param(
  [switch]$Docker,
  [switch]$Local
)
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
$Root = (Get-Location).Path
$EnvFile = Join-Path $Root ".env"

function Ask([string]$Prompt, [string]$Default) {
  if ($Default) { $v = Read-Host "$Prompt [$Default]" } else { $v = Read-Host $Prompt }
  if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
  return $v.Trim()
}
function Ask-Secret([string]$Prompt) {
  $s = Read-Host $Prompt -AsSecureString
  $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
function New-Random([int]$Len) {
  $chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = New-Object byte[] $Len
  $rng.GetBytes($bytes)
  -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}
function Env-Get([string]$Key) {
  if (-not (Test-Path $EnvFile)) { return "" }
  foreach ($line in [IO.File]::ReadAllLines($EnvFile)) {
    if ($line -match "^$Key=(.*)$") { return $Matches[1] }
  }
  return ""
}
function Env-Set([string]$Key, [string]$Value) {
  $lines = @()
  if (Test-Path $EnvFile) { $lines = @([IO.File]::ReadAllLines($EnvFile)) }
  $found = $false
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match "^$Key=") { $lines[$i] = "$Key=$Value"; $found = $true }
  }
  if (-not $found) { $lines += "$Key=$Value" }
  [IO.File]::WriteAllLines($EnvFile, $lines, (New-Object Text.UTF8Encoding($false)))
}
function Ensure-EnvFile {
  if (-not (Test-Path $EnvFile)) {
    if (Test-Path ".env.example") { Copy-Item ".env.example" $EnvFile }
    else { [IO.File]::WriteAllText($EnvFile, "", (New-Object Text.UTF8Encoding($false))) }
  }
  New-Item -ItemType Directory -Force "data" | Out-Null
  New-Item -ItemType Directory -Force "skills" | Out-Null
}
function Ask-LlmKeys {
  $key = Ask-Secret "DEEPSEEK_API_KEY（可留空，后续在 UI 配）"
  if ($key) { Env-Set "DEEPSEEK_API_KEY" $key; $env:DEEPSEEK_API_KEY = $key }
  $key = Ask-Secret "ANTHROPIC_API_KEY（可留空，后续在 UI 配）"
  if ($key) { Env-Set "ANTHROPIC_API_KEY" $key; $env:ANTHROPIC_API_KEY = $key }
}
function Ask-Port {
  while ($true) {
    $p = Ask "访问端口" "8787"
    $n = 0
    if ([int]::TryParse($p, [ref]$n) -and $n -ge 1 -and $n -le 65535) { return $n }
    Write-Host "端口无效，请输入 1-65535 的数字"
  }
}
function Wait-Health([int]$Port, [int]$TimeoutSec) {
  $url = "http://127.0.0.1:$Port/api/health"
  Write-Host "等待服务就绪（$url，超时 ${TimeoutSec}s）..."
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    try {
      $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 3
      if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 300) { Write-Host "[ok] 健康检查通过"; return $true }
    } catch {
      if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) {
        Write-Host "[ok] 健康检查通过（已启用认证，HTTP 401）"; return $true
      }
    }
    Start-Sleep -Seconds 2
  }
  Write-Host "[--] 等待就绪超时，请看日志排查"
  return $false
}
function Assert-LastExit([string]$What) {
  if ($LASTEXITCODE -ne 0) { throw "$What 失败（退出码 $LASTEXITCODE），请看上方日志" }
}

function Install-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "未检测到 docker，请先安装 Docker Desktop：https://www.docker.com/products/docker-desktop/"
  }
  docker compose version | Out-Null
  Assert-LastExit "docker compose 检测"
  docker info | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Docker 未运行，请先启动 Docker Desktop 再重试" }
  Write-Host "[ok] 已检测到 docker 与 docker compose"

  Ensure-EnvFile
  # 填信息：DB 密码 / LLM Key / 端口，填完才装
  $curPw = Env-Get "POSTGRES_PASSWORD"
  if (-not $curPw -or $curPw -eq "change-me-please") {
    $pw = Ask-Secret "Postgres 密码（回车随机生成）"
    if (-not $pw) { $pw = New-Random 24 }
    Env-Set "POSTGRES_PASSWORD" $pw
  }
  Ask-LlmKeys
  $port = Ask-Port
  Env-Set "ARTEX_PORT" "$port"

  # 本地 NEXT 镜像名（不用上游 ruoji6/*），与 install.sh 一致
  if ((Env-Get "ARTEX_IMAGE") -in @("ruoji6/artex", "")) { Env-Set "ARTEX_IMAGE" "artex-next" }
  if ((Env-Get "ARTEX_GATEWAY_IMAGE") -in @("ruoji6/artex-gateway", "")) { Env-Set "ARTEX_GATEWAY_IMAGE" "artex-next-gateway" }
  if ((Env-Get "ARTEX_SANDBOX_IMAGE") -in @("ruoji6/artex-sandbox", "")) { Env-Set "ARTEX_SANDBOX_IMAGE" "artex-next-sandbox:latest" }
  Env-Set "ARTEX_SANDBOX_MODE" "docker"
  $dataDir = (Join-Path $Root "data") -replace "\\", "/"
  if ((Env-Get "ARTEX_HOST_DATA_DIR") -in @("", "/path/to/ARTEX/data")) { Env-Set "ARTEX_HOST_DATA_DIR" $dataDir }
  foreach ($k in @("ARTEX_GATEWAY_TOKEN", "ARTEX_DOCKER_PROXY_TOKEN", "ARTEX_PG_APP_PASSWORD")) {
    if (-not (Env-Get $k)) { Env-Set $k (New-Random 32); Write-Host "[ok] 已自动生成 $k" }
  }
  Write-Host "[ok] 配置已写入 .env"

  Write-Host "本地构建 ARTEX NEXT 镜像（主服务内嵌前端）..."
  docker compose -f docker-compose.yml build artex docker-socket-proxy artex-perms artex-gateway
  Assert-LastExit "镜像构建"
  docker compose -f docker-compose.yml --profile build-sandbox build sandbox-image
  if ($LASTEXITCODE -ne 0) { Write-Host "[--] 沙箱镜像构建失败：沙箱工具将不可用，可稍后单独构建" }
  docker pull postgres:16-alpine
  Assert-LastExit "拉取 postgres 镜像"

  Write-Host "启动服务..."
  docker compose -f docker-compose.yml up -d --remove-orphans
  Assert-LastExit "docker compose up"
  if (-not (Wait-Health $port 180)) {
    Write-Host "服务仍在启动中，查看日志：docker compose -f docker-compose.yml logs -f artex"
  }
  Write-Host "[ok] 启动完成 -> http://localhost:$port"
  Write-Host "查看日志：docker compose -f docker-compose.yml logs -f artex"
}

function Install-Local {
  Ensure-EnvFile
  Write-Host "数据库安装方式："
  Write-Host "  1) 连接已有 PostgreSQL"
  Write-Host "  2) 用 Docker 起一个 PostgreSQL（需要 docker）"
  $dbHost = "127.0.0.1"; $dbPort = 5432; $dbUser = "artex"; $dbPass = ""; $dbName = "artex"; $dbSsl = "disable"
  if ((Ask "选择" "1") -eq "2") {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "未检测到 docker，请先安装 Docker Desktop" }
    $dbPass = Ask-Secret "Postgres 密码（回车随机生成）"
    if (-not $dbPass) { $dbPass = New-Random 24 }
    docker run -d --name artex-pg -p 5432:5432 -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=$dbPass -e POSTGRES_DB=artex -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
    Assert-LastExit "启动 PostgreSQL 容器"
  } else {
    $dbHost = Ask "数据库地址" "127.0.0.1"
    $dbPort = [int](Ask "端口" "5432")
    $dbUser = Ask "账号" "artex"
    $dbPass = Ask-Secret "密码"
    $dbName = Ask "数据库名" "artex"
    $dbSsl = Ask "sslmode (disable/require)" "disable"
  }
  $config = @{ database = @{ host = $dbHost; port = $dbPort; user = $dbUser; password = $dbPass; dbname = $dbName; sslmode = $dbSsl } }
  [IO.File]::WriteAllText((Join-Path $Root "config.json"), ($config | ConvertTo-Json -Depth 3), (New-Object Text.UTF8Encoding($false)))
  Write-Host "[ok] 已生成 config.json"
  # exe 双击启动优先读 .env 拼 DSN（ARTEX_PG_APP_* / POSTGRES_*），
  # 必须与 config.json 同步用户刚输入的账号密码，否则读到旧密码认证失败。
  Env-Set "POSTGRES_HOST" $dbHost
  Env-Set "POSTGRES_PORT" "$dbPort"
  Env-Set "POSTGRES_USER" $dbUser
  Env-Set "POSTGRES_PASSWORD" $dbPass
  Env-Set "POSTGRES_DB" $dbName
  Env-Set "POSTGRES_SSLMODE" $dbSsl
  Env-Set "ARTEX_PG_APP_USER" $dbUser
  Env-Set "ARTEX_PG_APP_PASSWORD" $dbPass
  Ask-LlmKeys
  $port = Ask-Port
  Env-Set "ARTEX_PORT" "$port"
  # 本地 exe 无 Docker 沙箱：写 local，避免 browser MCP 报 docker.sock 错误
  Env-Set "ARTEX_SANDBOX_MODE" "local"
  Write-Host "[ok] 配置已写入 .env"

  if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw "未检测到 Go，请先安装 Go（>=1.26）：https://go.dev/dl/" }
  Write-Host "[ok] $(go version)"

  if (Get-Command npm -ErrorAction SilentlyContinue) {
    Write-Host "构建前端静态产物..."
    Push-Location web
    try {
      npm ci --no-audit --no-fund
      if ($LASTEXITCODE -ne 0) { Write-Host "npm ci 失败，改用 npm install 重试..."; npm install --no-audit --no-fund; Assert-LastExit "npm install" }
      npm run build:static
      Assert-LastExit "前端构建"
    } finally { Pop-Location }
    if (-not (Test-Path "web\out\index.html")) { throw "前端构建后缺 web\out\index.html，拒绝继续" }
    if (Test-Path "server\webui\dist") { Remove-Item "server\webui\dist" -Recurse -Force }
    Copy-Item "web\out" "server\webui\dist" -Recurse
    Write-Host "编译内嵌单二进制..."
    $env:CGO_ENABLED = "0"
    go build -tags embedui -trimpath -ldflags "-s -w -X main.version=next-local" -o artex-next.exe ./cmd/artex
    Assert-LastExit "Go 编译"
  } else {
    Write-Host "[--] 未检测到 npm：将编译不内嵌前端的后端（前端需另跑 npm run dev）"
    $env:CGO_ENABLED = "0"
    go build -ldflags "-s -w -X main.version=next-local" -o artex-next.exe ./cmd/artex
    Assert-LastExit "Go 编译"
  }
  Write-Host "[ok] 编译完成 -> $Root\artex-next.exe"
  Write-Host "启动 -> http://localhost:$port（Ctrl-C 退出）"
  & (Join-Path $Root "artex-next.exe") -addr ":$port" -proxy "127.0.0.1:8788"
}

Write-Host "=========================================="
Write-Host "  ARTEX NEXT 安装部署（作者：火柴(huocai250)）"
Write-Host "  1) Docker 部署（推荐：独立沙箱 + 全流量网关）"
Write-Host "  2) 本地运行（Go 编译）"
Write-Host "=========================================="
if ($Docker) { Install-Docker }
elseif ($Local) { Install-Local }
else {
  switch (Ask "选择" "1") {
    "1" { Install-Docker }
    "2" { Install-Local }
    default { throw "无效选择" }
  }
}
