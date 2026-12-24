@echo off
rem ARTEX NEXT 生命周期入口 Windows（作者：火柴(huocai250)，AGPL-3.0）
rem 用法：deploy\artex-next.bat start|stop|restart|status|update|uninstall|install|env-check
chcp 65001 >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0artex-next.ps1" %*
exit /b %ERRORLEVEL%
