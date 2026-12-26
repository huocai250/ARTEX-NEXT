# ARTEX NEXT 一键自检（作者：火柴(huocai250)，AGPL-3.0）
# 用法：powershell deploy\selfcheck.ps1 [-Port 8787]
param([int]$Port = 8787)
$ErrorActionPreference = "Continue"
Set-Location (Join-Path $PSScriptRoot "..")
$Base = "http://localhost:$Port"
$script:Pass = 0; $script:Fail = 0
function Ok($m)  { Write-Host "[绿] $m"; $script:Pass++ }
function Bad($m) { Write-Host "[红] $m"; $script:Fail++ }
function HttpCode($url) {
  try { return [int](Invoke-WebRequest -Uri $url -TimeoutSec 5 -UseBasicParsing).StatusCode }
  catch { if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode } else { return 0 } }
}

Write-Host "== ARTEX NEXT 自检 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') =="

foreach ($f in @("Dockerfile","Dockerfile.worker","Dockerfile.gateway","Dockerfile.sandbox",
                 "docker-compose.yml","docker-compose.dev.yml","docker-compose.prod.yml",
                 "deploy/build-frontend.sh","deploy/artex-next.ps1","deploy/HYBRID-DISTRIBUTED.md")) {
  if (Test-Path $f) { Ok "部署文件存在: $f" } else { Bad "部署文件缺失: $f" }
}
$compose = Get-Content docker-compose.yml -Raw -ErrorAction SilentlyContinue
if ($compose -match 'dockerfile: Dockerfile' -and (Get-Content Dockerfile -Raw) -match 'embedui') {
  Ok "compose 主服务本地 build + Dockerfile 内嵌前端（embedui）"
} else { Bad "compose/Dockerfile 未接本地 build+embedui" }
if ($compose -match 'image:.*ruoji6/artex[:}]') { Bad "docker-compose.yml 主服务仍指向 ruoji6/artex" }
else { Ok "docker-compose.yml 主服务不使用 ruoji6/artex 上游镜像" }

if (Get-Command docker -ErrorAction SilentlyContinue) { Ok "Docker 已安装: $(docker --version)" } else { Bad "Docker 未安装（原生部署可忽略）" }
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
} else { Bad "docker compose ps 失败（不在项目目录或 Docker 未运行）" }

$code = HttpCode "$Base/"
if ($code -eq 404) { Bad "首页 404：可能二进制未内嵌前端（用 build-matrix 重构建）" }
elseif ($code -ne 0) { Ok "主页面可达 $Base (HTTP $code)" }
else { Bad "主页面不可达 $Base（服务没起来或端口不对）" }

$code = HttpCode "$Base/api/health"
if ($code -eq 200) { Ok "主服务健康接口正常 /api/health" } else { Bad "主服务健康接口异常 (HTTP $code)" }

$code = HttpCode "$Base/api/next/health"
switch ($code) {
  200 { Ok "NEXT 健康接口正常 (HTTP 200)" }
  401 { Ok "NEXT 健康接口存在，需登录鉴权 (HTTP 401)" }
  403 { Ok "NEXT 健康接口存在，需登录鉴权 (HTTP 403)" }
  503 { Bad "NEXT 健康接口 503（数据库未接线/未就绪）" }
  0   { Bad "NEXT 健康接口不可达" }
  default { Bad "NEXT 健康接口异常 (HTTP $code)" }
}

foreach ($ep in @('attack-surface','advisor','followup','intranet','tools','sessions')) {
  $code = HttpCode "$Base/api/next/$ep/health"
  if ($code -in 200,401,403,404,405,409) { Ok "接口 /api/next/$ep 已挂载 (HTTP $code)" }
  else { Bad "接口 /api/next/$ep 异常 (HTTP $code)" }
}
foreach ($ep in @('stats','quota','usage','migrations')) {
  $code = HttpCode "$Base/api/next/$ep"
  if ($code -in 200,401,403) { Ok "查询接口 /api/next/$ep 已挂载 (HTTP $code)" }
  else { Bad "查询接口 /api/next/$ep 异常 (HTTP $code)" }
}
$code = HttpCode "$Base/api/next/cluster/nodes"
if ($code -in 200,401,403) { Ok "集群接口 /api/next/cluster/nodes 已挂载 (HTTP $code)" }
elseif ($code -eq 404) { Bad "集群接口 404：cluster 路由未接线（见 deploy/HYBRID-DISTRIBUTED.md）" }
else { Bad "集群接口异常 (HTTP $code)" }

# ---- 五项开关明示（默认开、=off 关，与 selfcheck.sh / UI 开关同口径）----
# 注意口径：未写/空/无法识别的值一律是「开·默认」，只有显式 off/false/0/no
# 才关。旧版把未写显示成「关·默认」，与实际默认开相反，会误导排查。
Write-Host "-- 五项开关（.env 当前值；未写=开。UI: AI 控制中心可运行时切换，重启以 .env 为准）--"
$envText = if (Test-Path .env) { Get-Content .env -Raw } else { "" }
foreach ($kv in @(@("ARTEX_NEXT_TOOL_EXEC","真实工具执行"),@("ARTEX_NEXT_SESSION","session/隧道"),
                  @("ARTEX_NEXT_PROBE","资产探测"),@("ARTEX_NEXT_DISCOVERY","内网发现"),
                  @("ARTEX_NEXT_EGRESS","egress出口代理"))) {
  # 同名变量多行时最后一行生效（与 shell/compose 一致），故取最后一个匹配，
  # 不能用 -match（只取第一个）。
  $val = ""
  $found = [regex]::Matches($envText, "(?m)^\s*$($kv[0])\s*=\s*(.*?)\s*$")
  if ($found.Count -gt 0) { $val = $found[$found.Count - 1].Groups[1].Value.Trim().Trim('"').Trim("'") }
  switch ($val.ToLower()) {
    { $_ -in @("on","true","1","yes") }  { Write-Host "    [开] $($kv[1]) ($($kv[0])=$val)" }
    { $_ -in @("off","false","0","no") } { Write-Host "    [关] $($kv[1]) ($($kv[0])=$val)" }
    default { Write-Host "    [开·默认] $($kv[1]) ($($kv[0])=$(if ($val) { $val } else { '未写' }))" }
  }
}
$code = HttpCode "$Base/api/next/systems"
if ($code -in 200,401,403) { Ok "五项开关状态接口 /api/next/systems 已挂载 (HTTP $code，default_off 明示五项)" }
else { Bad "五项开关状态接口 /api/next/systems 异常 (HTTP $code)" }

Write-Host "== 汇总：绿 $script:Pass / 红 $script:Fail =="
if ($script:Fail -eq 0) { Write-Host "全部通过，可以按验收清单跑三大 AI。" } else { Write-Host "有红项，把上面完整输出截图发作者。" }
exit $script:Fail
