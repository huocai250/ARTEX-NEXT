# ARTEX NEXT Windows 服务脚本（作者：火柴(huocai250)，AGPL-3.0）
# 用法（管理员 PowerShell）：powershell deploy\windows\install-service.ps1 <install|uninstall|start|stop|status>
# Go 二进制本身不实现 Windows 服务协议：优先用 NSSM 包装为真服务；
# 无 NSSM 时退回开机计划任务（SYSTEM 身份跑 start.bat 守护循环），不假装是服务。
param([Parameter(Position = 0)][string]$Action = "status")
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$ServiceName = "ARTEX-NEXT"
$Bin = Join-Path $Root "artex-next.exe"
if (-not (Test-Path $Bin)) { $Bin = Join-Path $Root "dist\artex-next-windows-amd64.exe" }
$Nssm = Get-Command nssm -ErrorAction SilentlyContinue

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "需要管理员 PowerShell"
  }
}
switch ($Action) {
  "install" {
    Assert-Admin
    if (-not (Test-Path $Bin)) { throw "未找到二进制 $Bin，先 build-matrix 或 install" }
    if ($Nssm) {
      & nssm install $ServiceName $Bin "-addr" ":8787" "-proxy" "127.0.0.1:8788"
      & nssm set $ServiceName AppDirectory $Root
      & nssm set $ServiceName Start SERVICE_AUTO_START
      & nssm set $ServiceName AppStdout (Join-Path $Root "artex-next.log")
      & nssm set $ServiceName AppStderr (Join-Path $Root "artex-next.log")
      Start-Service $ServiceName
      Write-Host "已用 NSSM 装为 Windows 服务 $ServiceName 并启动"
    } else {
      $actionObj = New-ScheduledTaskAction -Execute (Join-Path $Root "start.bat") -WorkingDirectory $Root
      $trigger = New-ScheduledTaskTrigger -AtStartup
      $principalObj = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
      Register-ScheduledTask -TaskName $ServiceName -Action $actionObj -Trigger $trigger -Principal $principalObj -Force | Out-Null
      Start-ScheduledTask -TaskName $ServiceName
      Write-Host "未装 NSSM：已注册开机计划任务 $ServiceName（SYSTEM 跑 start.bat 守护循环）并启动"
      Write-Host "要真 Windows 服务：装 NSSM（https://nssm.cc）后重跑 install"
    }
  }
  "uninstall" {
    Assert-Admin
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
      Stop-Service $ServiceName -ErrorAction SilentlyContinue
      if ($Nssm) { & nssm remove $ServiceName confirm } else { & sc.exe delete $ServiceName }
      Write-Host "已卸载服务 $ServiceName"
    }
    if (Get-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue) {
      Unregister-ScheduledTask -TaskName $ServiceName -Confirm:$false
      Write-Host "已删除计划任务 $ServiceName"
    }
  }
  "start" {
    Assert-Admin
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) { Start-Service $ServiceName }
    else { Start-ScheduledTask -TaskName $ServiceName }
    Write-Host "已启动 $ServiceName"
  }
  "stop" {
    Assert-Admin
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) { Stop-Service $ServiceName }
    else { Stop-ScheduledTask -TaskName $ServiceName }
    Write-Host "已停止 $ServiceName"
  }
  "status" {
    $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
    if ($svc) { $svc | Format-Table Name, Status, StartType }
    elseif (Get-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue) {
      Get-ScheduledTask -TaskName $ServiceName | Format-Table TaskName, State
    } else { Write-Host "未安装（install 先装）" }
  }
  default { Write-Host "用法：install-service.ps1 <install|uninstall|start|stop|status>"; exit 2 }
}
