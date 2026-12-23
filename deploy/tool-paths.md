# 工具 Path 按平台配置（作者：火柴(huocai250)，AGPL-3.0）

内置工具默认未安装（Path 空，Health=unavailable）。部署时按平台填环境变量或注册表配置：

| 工具 | Linux | macOS | Windows |
|---|---|---|---|
| port_scan | /usr/bin/nmap | /opt/homebrew/bin/nmap | C:\Program Files (x86)\Nmap\nmap.exe |
| vuln_scan | /usr/local/bin/nuclei | /opt/homebrew/bin/nuclei | C:\tools\nuclei.exe |
| dns_lookup | 内置 | 内置 | 内置 |
| http_probe / tls_check | 内置 | 内置 | 内置 |

启用真实执行还需 ARTEX_NEXT_TOOL_EXEC=on，且仍受授权范围、HIGH+ 审批、CRITICAL 默认关门控。
