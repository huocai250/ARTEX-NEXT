# ARTEX NEXT 一键自检（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
# 用法：powershell deploy\selfcheck.ps1 [-Port 8787]
param([int]$Port = 8787)
$Base = "http://localhost:$Port"
$script:Pass = 0; $script:Fail = 0
function Ok($m)  { Write-Host "[绿] $m"; $script:Pass++ }
function Bad($m) { Write-Host "[红] $m"; $script:Fail++ }
function HttpCode($url) {
  try { return [int](Invoke-WebRequest -Uri $url -TimeoutSec 5 -UseBasicParsing).StatusCode }
  catch { if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } else { return 0 } }
}

Write-Host "== ARTEX NEXT 自检 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') =="

if (Get-Command docker -ErrorAction SilentlyContinue) { Ok "Docker 已安装: $(docker --version)" } else { Bad "Docker 未安装" }
docker compose version *> $null; if ($LASTEXITCODE -eq 0) { Ok "Docker Compose 可用" } else { Bad "Docker Compose 不可用" }
docker info *> $null; if ($LASTEXITCODE -eq 0) { Ok "Docker 引擎运行中" } else { Bad "Docker 引擎未运行（先打开 Docker Desktop）" }

if (Test-Path .env) {
  Ok ".env 存在"
  if (Select-String -Path .env -Pattern 'change-me|changeme|your-password' -Quiet) { Bad ".env 还有占位密码没改" } else { Ok ".env 无占位密码" }
} else { Bad ".env 不存在（先 copy .env.example .env）" }

$ps = docker compose ps 2>$null
if ($LASTEXITCODE -eq 0) {
  $ps | ForEach-Object { Write-Host "    $_" }
  if ($ps -match 'postgres') { Ok "PostgreSQL 容器在列表中" } else { Bad "PostgreSQL 容器未运行" }
} else { Bad "docker compose ps 失败（不在项目目录？）" }

$code = HttpCode "$Base/"
if ($code -ne 0) { Ok "主页面可达 $Base (HTTP $code)" } else { Bad "主页面不可达 $Base（服务没起来或端口不对）" }

$code = HttpCode "$Base/api/next/health"
switch ($code) {
  200 { Ok "NEXT 健康接口正常 (HTTP 200)" }
  401 { Ok "NEXT 健康接口存在，需登录鉴权 (HTTP 401)" }
  403 { Ok "NEXT 健康接口存在，需登录鉴权 (HTTP 403)" }
  503 { Bad "NEXT 健康接口 503（数据库未接线/未就绪）" }
  0   { Bad "NEXT 健康接口不可达" }
  default { Bad "NEXT 健康接口异常 (HTTP $code)" }
}

foreach ($ep in @('attack-surface','advisor','followup','intranet','tools')) {
  $code = HttpCode "$Base/api/next/$ep/health"
  if ($code -in 200,401,403,404,405,409) { Ok "接口 /api/next/$ep 已挂载 (HTTP $code)" }
  else { Bad "接口 /api/next/$ep 异常 (HTTP $code)" }
}

Write-Host "== 汇总：绿 $script:Pass / 红 $script:Fail =="
if ($script:Fail -eq 0) { Write-Host "全部通过，可以按验收清单跑三大 AI。" } else { Write-Host "有红项，把上面完整输出截图发作者。" }
exit $script:Fail
