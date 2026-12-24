# 工具 Path 按平台配置（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec，AGPL-3.0）

内置工具默认未安装（Path 空，Health=unavailable）。部署时按平台填环境变量或注册表配置：

| 工具 | Linux | macOS | Windows |
|---|---|---|---|
| port_scan | /usr/bin/nmap | /opt/homebrew/bin/nmap | C:\Program Files (x86)\Nmap\nmap.exe |
| vuln_scan | /usr/local/bin/nuclei | /opt/homebrew/bin/nuclei | C:\tools\nuclei.exe |
| dns_lookup | 内置 | 内置 | 内置 |
| http_probe / tls_check | 内置 | 内置 | 内置 |

真实执行第九轮默认开（ARTEX_NEXT_TOOL_EXEC=off 显式关），且仍受授权范围、HIGH+ 审批、CRITICAL 默认关门控。

变量名规则：`ARTEX_NEXT_TOOL_<工具名大写>_PATH`（全部 10 个内置工具见 `.env.example`），由 `next/tool_paths.go` 解析并有单元测试；主服务接线消费修复中/待验证，终核前单填 Path 不保证 Health 变为可用。
