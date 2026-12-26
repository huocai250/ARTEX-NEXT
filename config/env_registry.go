// Env var registry: the single inventory of environment variables this
// program (and its compose deployment) actually reads.
//
// Sources, unioned at generation time and kept honest by
// TestEnvRegistryCoversExampleAndCompose:
//   - Go code: os.Getenv/LookupEnv and getenv-style helper literals,
//     Env: struct fields, and env-name constants (non-test files);
//   - .env.example keys (descriptions/defaults taken from there);
//   - docker-compose*.yml ${VAR} interpolations.
//
// That union is larger than any single source (the oft-quoted "81" was one
// partial count); registering the full union means a variable read anywhere
// is discoverable here, with its category, whether it is secret, and where
// it was found. Secret entries never carry a default value.
package config

// EnvVar describes one registered environment variable.
type EnvVar struct {
	Name        string // e.g. ARTEX_NEXT_TOOL_EXEC; for Pattern entries, the pattern
	Category    string // core/deploy/database/llm/next*/sandbox/gateway/...
	Default     string // documented/code default; always "" for secrets
	Description string
	Secret      bool   // value must never be logged or given a default
	Pattern     bool   // Name is a pattern (dynamic suffix), not a literal var
	Source      string // where found: go / .env.example / compose, +-joined
}

// envRegistry is sorted by Name. Do not hand-edit single entries without
// updating the sources above; the coverage test fails on drift.
var envRegistry = []EnvVar{
	{Name: "ANTHROPIC_API_KEY", Category: "llm", Default: "", Description: "LLM（任选其一或都填；也可留空到 UI 里配）", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_BIND", Category: "deploy", Default: "127.0.0.1", Description: "仅 prod 覆盖（docker-compose.prod.yml）用：管理口绑定地址，默认只绑回环走反代， 直曝改 0.0.0.0。基础编排不读此项（默认绑全部网卡）。", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_BTW_MAX_OUTPUT_TOKENS", Category: "core", Default: "", Description: "旁问（btw）最大输出 token 数", Secret: false, Source: "go"},
	{Name: "ARTEX_BUILD_VERSION", Category: "deploy", Default: "", Description: "部署/镜像配置", Secret: false, Source: "compose"},
	{Name: "ARTEX_CLUSTER_CONTROL_URL", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_CLUSTER_TOKEN", Category: "cluster", Default: "", Description: "集群认证令牌：控制面与 Worker 一致，设为随机长字符串；留空则集群 API 只靠登录鉴权", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_CONFIG", Category: "core", Default: "", Description: "config.json 路径覆盖（默认 ./config.json 或二进制旁）", Secret: false, Source: "go"},
	{Name: "ARTEX_CONFIG_DIR", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_DATA_DIR", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_DOCKER_API_VERSION", Category: "docker", Default: "", Description: "Docker 配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_DOCKER_HOST", Category: "docker", Default: "", Description: "Docker 配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_DOCKER_PROXY_LISTEN", Category: "docker", Default: "", Description: "Docker 配置", Secret: false, Source: "go"},
	{Name: "ARTEX_DOCKER_PROXY_SOCKET", Category: "docker", Default: "", Description: "Docker 配置", Secret: false, Source: "go"},
	{Name: "ARTEX_DOCKER_PROXY_TOKEN", Category: "docker", Default: "", Description: "artex 与 docker-socket-proxy 之间的内部鉴权密钥（install.sh / update.sh 自动生成）", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_EMBEDDED_TRANSPARENT_DNS", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_EMBEDDED_TRANSPARENT_TCP", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_EMBEDDED_TRANSPARENT_UDP", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_EMERGENCY_STOP", Category: "core", Default: "off", Description: "紧急停止开关", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_GATEWAY_ADMIN_PORT", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_GATEWAY_APPLY_IPTABLES", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_GATEWAY_CONTROL_URL", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_GATEWAY_DIAL_TIMEOUT_S", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_GATEWAY_DNS_PORT", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_GATEWAY_IMAGE", Category: "gateway", Default: "artex-next-gateway", Description: "全流量透明代理网关镜像", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_GATEWAY_MITM_ADDR", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_GATEWAY_MITM_PORT", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go"},
	{Name: "ARTEX_GATEWAY_MODE", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_GATEWAY_TCP_PORT", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_GATEWAY_TOKEN", Category: "gateway", Default: "", Description: "artex 与 artex-gateway 之间的内部鉴权密钥（建议设为随机长字符串）", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_GATEWAY_UDP_PORT", Category: "gateway", Default: "", Description: "透明代理网关配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_HOST_DATA_DIR", Category: "deploy", Default: "", Description: "必填（Docker 部署时）：宿主机上 ./data 目录的绝对路径，用于给兄弟沙箱容器精确挂载单个任务目录", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_HTTP_USER_AGENT", Category: "core", Default: "", Description: "HTTP User-Agent；留空时从浏览器 UA 样本中随机抽选，填写则使用固定值", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_IMAGE", Category: "deploy", Default: "artex-next", Description: "Docker 部署配置（复制为 .env） 本地构建的镜像名（docker compose up -d --build 由本地 NEXT 代码 build， 不用上游 ruoji6/artex）；参见 deploy/DEPLOY.md。", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_INTERNAL_SUBNET", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_LLM_BASE_URL", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_LLM_MODEL", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_LLM_PROVIDER", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_LLM_PROXY", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_LLM_STREAM", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: false, Source: "go"},
	{Name: "ARTEX_LOG_DIR", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_MASTER_KEY", Category: "core", Default: "", Description: "落库密钥加密主密钥", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_MEMORY_LIMIT", Category: "deploy", Default: "4g", Description: "容器与工具执行资源上限（防止单个子进程吃满宿主机内存导致 swap 抖动） ARTEX_MEMORY_LIMIT 同时用于 Docker mem_limit 与 memswap_limit（默认 4g，禁止容器使用宿主机 swap） 小内存 VPS（如 4G/8G）建议按宿主机可用内存的一半左右设置，为系统和 Post", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_AUTO_PIPELINE", Category: "next", Default: "on", Description: "自动流水线：任务创建后自动下发 攻击面→参谋→内网拓扑→续跳（默认开；=off 关闭）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_DISCOVERY", Category: "next", Default: "on", Description: "五项开关之一：内网发现（默认开，=off 关）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_DISCOVERY_MAX_HOSTS", Category: "next", Default: "", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_NEXT_EGRESS", Category: "next-egress", Default: "on", Description: "五项开关之一：egress 出口代理（默认开，=off 关）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_EGRESS_ADDR", Category: "next-egress", Default: "127.0.0.1:18080", Description: "NEXT egress 出口配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_EGRESS_ALLOW_PRIVATE", Category: "next-egress", Default: "off", Description: "NEXT egress 出口配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_EGRESS_SNI", Category: "next-egress", Default: "on", Description: "egress SNI 校验（默认开，=off 关）/ WAF（默认关）/ 私网解析显式放行", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_EGRESS_UPSTREAM", Category: "next-egress", Default: "", Description: "NEXT egress 出口配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_EGRESS_WAF", Category: "next-egress", Default: "off", Description: "NEXT egress 出口配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_ENABLE_CRITICAL", Category: "next", Default: "off", Description: "兼容保留：最高危开关已移除", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_EXECUTION_MODE", Category: "next", Default: "approval", Description: "兼容保留：执行模式（不再门控执行）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_EXEC_MAX_OUTPUT", Category: "next", Default: "", Description: "第十三轮：真实命令捕获上限（空=取 max(1MiB, TOOL_MAX_OUTPUT)）", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_FOLLOWUP", Category: "next", Default: "on", Description: "三大 AI 默认开启（攻击面/参谋/续跳一致，第六轮）；续跳可用 ARTEX_NEXT_FOLLOWUP=off/false/0/no 显式关闭。 五项开关（默认开、=off 显式关）：真实工具执行 ARTEX_NEXT_TOOL_EXEC、session ARTEX_NEXT_SESSION、探测 ARTEX_NEX", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_FOLLOWUP_MAX_DEPTH", Category: "next", Default: "", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_NEXT_LEGACY_CONTAINED", Category: "next", Default: "off", Description: "兼容保留：旧路径出口管控声明（执行层已不按此拦截）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LEGACY_GATE_STRICT", Category: "next", Default: "off", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_API_KEY_ENV", Category: "next-llm", Default: "DEEPSEEK_API_KEY", Description: "NEXT LLM Key 所在的环境变量名（非 Key 本身）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_BASE_URL", Category: "next-llm", Default: "https://api.deepseek.com/v1", Description: "LLM 默认配置（管理中心保存后以落库配置为准；此处只决定首次默认）。 Key 绝不填明文：ARTEX_NEXT_LLM_API_KEY_ENV 填的是环境变量名， 真实 Key 放在该变量里（如 DEEPSEEK_API_KEY，勿提交到仓库）。", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_INPUT_PRICE_PER_M", Category: "next-llm", Default: "", Description: "DEEPSEEK_API_KEY= # 填真实 Key；留空/占位符视为未配置 价格为估算占位（每百万 Token），按实际账单在管理中心修正", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_KIND", Category: "next-llm", Default: "openai", Description: "NEXT LLM 配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_MODEL", Category: "next-llm", Default: "deepseek-v4.1-flash", Description: "NEXT LLM 配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_LLM_OUTPUT_PRICE_PER_M", Category: "next-llm", Default: "", Description: "NEXT LLM 配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_LOG_FILE", Category: "next", Default: "", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_MAX_ADVICE", Category: "next", Default: "12", Description: "第十二轮上限可配：参谋单轮建议 / 续跳单轮生成 / 工具输出保留字节", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_MAX_ASSETS", Category: "next", Default: "200", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN", Category: "next", Default: "6", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_MIGRATIONS", Category: "next", Default: "on", Description: "next 子系统迁移开关：off 关闭 0001-0007 版本化迁移", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_PROBE", Category: "next", Default: "on", Description: "五项开关之一：资产探测（默认开，=off 关）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_PROMPTS_DIR", Category: "next", Default: "", Description: "Prompt 模板目录（留空依次找 ./prompts、程序目录/prompts；Docker 镜像已内置 /app/prompts）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_PROVIDER_PLUGINS_DIR", Category: "next", Default: "", Description: "ARTEX NEXT 子系统配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_PY_MODULE_ALLOWLIST", Category: "next", Default: "", Description: "python -m 模块 allowlist 扩展（逗号分隔）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_QUOTA_LIMIT", Category: "next", Default: "100", Description: "第四轮新增：子系统配额上限 / 单轮资产上限（显式设置不硬编码截断）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_APPROVAL_FROM", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_CIDRS", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_DOMAINS", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_EXCLUDED_CIDRS", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_EXCLUDED_DOMAINS", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_EXCLUDED_HOSTS", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_HOSTS", Category: "next-scope", Default: "", Description: "范围信息可选：任务目标自动推导 Scope 供任务/发现/报表读取， 执行层不按范围拦截；以下仅作额外声明", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_MAX_RISK", Category: "next-scope", Default: "", Description: "Scope 风险字段（兼容保留：仅保存/展示，不再作为执行拦截条件）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_RECORD", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SCOPE_SUBJECT", Category: "next-scope", Default: "", Description: "NEXT Scope 范围配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_SECRET_FILE", Category: "next", Default: "", Description: "NEXT 密钥文件路径（文件内容为密钥，路径本身非密钥）", Secret: false, Source: "go"},
	{Name: "ARTEX_NEXT_SESSION", Category: "next", Default: "on", Description: "五项开关之一：session/隧道（默认开，=off 关）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_ASSET_IMPORT_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_CREDENTIAL_AUDIT_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_DNS_LOOKUP_PATH", Category: "next-tool", Default: "", Description: "工具二进制路径（按平台填，空=未安装，Health 报 unavailable） 变量名规则：ARTEX_NEXT_TOOL_<工具名大写>_PATH，由 next/tool_paths.go 解析， 主服务启动时 RegisterBuiltinsFromEnv 消费（填了路径健康检查随之变化）。 Linux/macO", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_EXEC", Category: "next-tool", Default: "on", Description: "五项开关之一：真实工具执行（默认开，=off 关）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_HTTP_PROBE_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_LATERAL_VALIDATION_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_MAX_OUTPUT", Category: "next-tool", Default: "65536", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_PLUGINS_DIR", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_PORT_SCAN_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_REPORT_GENERATE_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_SERVICE_FINGERPRINT_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_TLS_CHECK_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_VULN_SCAN_PATH", Category: "next-tool", Default: "", Description: "NEXT 工具路径/执行配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_NOTIFY_ALLOW_LOCAL", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_PG_APP_PASSWORD", Category: "database", Default: "", Description: "PostgreSQL 数据库配置", Secret: true, Source: "go+.env.example+compose"},
	{Name: "ARTEX_PG_APP_USER", Category: "database", Default: "artex_app", Description: "控制面连接数据库用的非超级用户账号（compose 的 postgres-roles 自动创建并转移表属主； install.sh / update.sh 自动生成口令）。必须与 POSTGRES_USER 不同。", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_PG_DSN", Category: "database", Default: "", Description: "PostgreSQL DSN（优先于 config.json database）", Secret: true, Source: "go"},
	{Name: "ARTEX_PIDS_LIMIT", Category: "deploy", Default: "512", Description: "部署/镜像配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_PORT", Category: "deploy", Default: "8787", Description: "宿主机访问端口（基础编排与 prod 覆盖都尊重；容器内固定 8787，代理口固定 8788）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_PROXY_BLOCK_PRIVATE", Category: "proxy", Default: "false", Description: "抓包代理 SSRF 防护：本机/云元数据/ARTEX 自身与 postgres 网段始终禁止；设为 true 时额外拦截其他私有网段（内网渗透保持 false）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_PROXY_PROTECT_IPS", Category: "proxy", Default: "", Description: "宿主机自己的局域网 IP（可逗号分隔）。这些地址上的 :8787/:8788 会被代理拒绝，其他端口仍可当作扫描目标", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_REPEATER_ALLOW_LOCAL", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_RUN_AS", Category: "deploy", Default: "1000:1000", Description: "控制面容器的运行身份（非 root）；需与 ARTEX_SANDBOX_USER 一致，默认 1000:1000", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_SANDBOX_ALLOW_NET_RAW", Category: "sandbox", Default: "true", Description: "允许沙箱中经 file-cap (cap_net_raw+ep) 授权的 nmap / nping / ping 发起 SYN/UDP/ICMP 探测（所有 SUID/SGID 已剥离）； 如使用不受信任的第三方自定义镜像，请设为 false 以强制 no-new-privileges:true", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_AUTO_STOP", Category: "sandbox", Default: "true", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_CPUS", Category: "sandbox", Default: "2", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_DNS", Category: "sandbox", Default: "", Description: "可选：覆盖沙箱容器默认 DNS（留空时自动使用 artex-sandbox 网桥网关 IP）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_GATEWAY", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_SANDBOX_IMAGE", Category: "sandbox", Default: "artex-next-sandbox:latest", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_INSTANCE", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go"},
	{Name: "ARTEX_SANDBOX_MEMORY_MB", Category: "sandbox", Default: "2048", Description: "单沙箱容器资源限额与自动停机策略", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_MODE", Category: "sandbox", Default: "docker", Description: "沙箱容器隔离（推荐 docker；单机无 Docker 可改为 local）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_NETWORK", Category: "sandbox", Default: "artex-sandbox", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_PIDS_LIMIT", Category: "sandbox", Default: "256", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_PROXY_URL", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_SANDBOX_REQUIRE_DOCKER", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go"},
	{Name: "ARTEX_SANDBOX_RUNTIME", Category: "sandbox", Default: "", Description: "可选：切换沙箱容器运行时（留空用默认 runc；填 runsc 可启用 gVisor 内核级隔离）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_SESSION_IDLE_MIN", Category: "sandbox", Default: "20", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_SHM_MB", Category: "sandbox", Default: "512", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_SUBNET", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_SANDBOX_TMP_MB", Category: "sandbox", Default: "", Description: "沙箱容器配置", Secret: false, Source: "go"},
	{Name: "ARTEX_SANDBOX_TRANSPARENT", Category: "sandbox", Default: "true", Description: "全流量透明代理网关（#218 Phase 3）：开启后自动将沙箱容器的裸 TCP / UDP / DNS 全部收口到 artex-gateway", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SANDBOX_USER", Category: "sandbox", Default: "1000:1000", Description: "沙箱容器配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_SELFUPDATE_SMOKE", Category: "core", Default: "", Description: "核心运行配置", Secret: false, Source: "go"},
	{Name: "ARTEX_SKILL_DIR", Category: "core", Default: "", Description: "技能目录（优先于 config.json skill_dir）", Secret: false, Source: "go"},
	{Name: "ARTEX_TAG", Category: "deploy", Default: "latest", Description: "部署/镜像配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_TOOL_CGROUP_PARENT", Category: "tool-limits", Default: "", Description: "工具执行资源限制", Secret: false, Source: "go"},
	{Name: "ARTEX_TOOL_MEMORY_LIMIT_MB", Category: "tool-limits", Default: "2048", Description: "单条 Bash / 自定义命令或脚本工具的内存上限（MiB，默认 2048；设为 0 关闭）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_TOOL_PIDS_LIMIT", Category: "tool-limits", Default: "256", Description: "单条命令的进程/线程数上限（仅在 Linux cgroup v2 可委托时生效，默认 256；设为 0 关闭）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_TOOL_TIMEOUT_S", Category: "tool-limits", Default: "120", Description: "Bash 和自定义命令/脚本的默认超时时间（秒，默认 120）", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_WORKER_ADDR", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_WORKER_CAPACITY", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "compose"},
	{Name: "ARTEX_WORKER_ID", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_WORKER_IMAGE", Category: "cluster", Default: "artex-next-worker", Description: "混合/分布式集群配置", Secret: false, Source: ".env.example+compose"},
	{Name: "ARTEX_WORKER_LABELS", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "go+compose"},
	{Name: "ARTEX_WORKER_MEMORY_LIMIT", Category: "cluster", Default: "", Description: "混合/分布式集群配置", Secret: false, Source: "compose"},
	{Name: "DEEPSEEK_API_KEY", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: true, Source: "go+compose"},
	{Name: "GEMINI_API_KEY", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: true, Source: "go+.env.example+compose"},
	{Name: "GOOGLE_API_KEY", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: true, Source: "go"},
	{Name: "OPENAI_API_KEY", Category: "llm", Default: "", Description: "LLM 提供方配置", Secret: true, Source: "go+.env.example+compose"},
	{Name: "POSTGRES_DB", Category: "database", Default: "artex", Description: "PostgreSQL 数据库配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "POSTGRES_HOST", Category: "database", Default: "", Description: "PostgreSQL 数据库配置", Secret: false, Source: "go"},
	{Name: "POSTGRES_PASSWORD", Category: "database", Default: "", Description: "PostgreSQL 数据库配置", Secret: true, Source: "go+.env.example+compose"},
	{Name: "POSTGRES_PORT", Category: "database", Default: "", Description: "PostgreSQL 数据库配置", Secret: false, Source: "go+compose"},
	{Name: "POSTGRES_SSLMODE", Category: "database", Default: "", Description: "PostgreSQL 数据库配置", Secret: false, Source: "go"},
	{Name: "POSTGRES_USER", Category: "database", Default: "artex", Description: "PostgreSQL 数据库配置", Secret: false, Source: "go+.env.example+compose"},
	{Name: "ARTEX_NEXT_TOOL_<NAME>_PATH", Category: "next-tool", Description: "工具二进制路径动态变量：<NAME> 为工具名大写（next/tool_paths.go 解析，空=未安装）", Pattern: true, Source: "go+.env.example"},
}

// EnvRegistry returns a copy of the full registry (sorted by name, pattern
// entries last).
func EnvRegistry() []EnvVar {
	out := make([]EnvVar, len(envRegistry))
	copy(out, envRegistry)
	return out
}

// LookupEnvVar returns the registry entry for a literal variable name.
func LookupEnvVar(name string) (EnvVar, bool) {
	for _, e := range envRegistry {
		if !e.Pattern && e.Name == name {
			return e, true
		}
	}
	return EnvVar{}, false
}

// IsSecretEnvVar reports whether name is a registered secret variable.
// Unregistered names matching obvious secret shapes are also treated as
// secret, so log redaction fails closed for new variables.
func IsSecretEnvVar(name string) bool {
	if e, ok := LookupEnvVar(name); ok {
		return e.Secret
	}
	for _, frag := range []string{"API_KEY", "_TOKEN", "PASSWORD", "SECRET", "MASTER_KEY"} {
		if containsFold(name, frag) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	upper := func(b byte) byte {
		if b >= 'a' && b <= 'z' {
			return b - 'a' + 'A'
		}
		return b
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		ok := true
		for j := 0; j < len(sub); j++ {
			if upper(s[i+j]) != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
