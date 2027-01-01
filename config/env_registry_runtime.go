package config

import "sort"

// runtimeEnvRegistry adds variables that are read directly by runtime
// packages (logging/pricing/budget, FOFA, Miansha, worker and data paths)
// rather than appearing in .env.example or compose interpolation. They are
// appended to the same registry so the settings center exposes one complete,
// sorted inventory without maintaining a second source of truth.
var runtimeEnvRegistry = []EnvVar{
	{Name: "ARTEX_COST_CURRENCY", Category: "observability", Default: "USD", Description: "费用估算与预算展示使用的货币标签（默认 USD）。它只改变标签，不做汇率换算；修改后需重启，且不会换算已经记录的用量。", Source: "go"},
	{Name: "ARTEX_LOG_FORMAT", Category: "observability", Default: "json", Description: "服务日志格式：json 或 text。写入无效值时使用 json；重启后的新进程生效。", Source: "go"},
	{Name: "ARTEX_LOG_HTTP", Category: "observability", Default: "0", Description: "设为 1 时记录每个 API/MCP 请求；默认只记录慢请求和 5xx（仍统计全部请求）。保存后立即用于后续请求。", Source: "go"},
	{Name: "ARTEX_LOG_LEVEL", Category: "observability", Default: "info", Description: "服务日志级别：debug、info、warn（warning）、error，也可用 slog 数字级别。无效值回退为 info；重启后生效。", Source: "go"},
	{Name: "ARTEX_LOG_OUTPUT", Category: "observability", Default: "stderr", Description: "结构化日志输出位置：stderr，或 log 以转发到进程标准日志（可进入界面日志面板）。重启后生效。", Source: "go"},
	{Name: "ARTEX_MODEL_PRICES_JSON", Category: "observability", Default: "", Description: "模型每百万 Token 价格表 JSON，例如 {\"gpt-x\":{\"input_per_million\":2.5,\"output_per_million\":10}}。支持 cache_read_per_million 与 cache_write_per_million；未配置价格的模型显示为未定价。重启后生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_BALANCED_COST", Category: "budget", Default: "2.00", Description: "balanced（正常跑）档位的单任务费用上限，非负数；达到上限后停止新的模型调用。保存后在下一次预算检查生效，不影响已记账用量。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_BALANCED_OUTPUT", Category: "budget", Default: "8192", Description: "balanced（正常跑）档位的单次模型输出上限，非负整数；0 表示该档位不额外限制单次输出。保存后下一次调用生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_BALANCED_TOKENS", Category: "budget", Default: "800000", Description: "balanced（正常跑）档位的单任务 Token 上限，正整数；达到上限后停止新的模型调用。保存后在下一次预算检查生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_CURRENCY", Category: "budget", Default: "USD", Description: "Next 预算展示的货币标签；留空时回退 ARTEX_COST_CURRENCY，再回退 USD。只改标签不做汇率换算；重启后生效，且不会转换历史费用。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_MODE", Category: "budget", Default: "balanced", Description: "Next 启动时的默认预算档位：saver（省着跑）、balanced（正常跑）、max（拉满/不设任务限制）；启动默认值，重启后生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_SAVER_COST", Category: "budget", Default: "0.20", Description: "saver（省着跑）档位的单任务费用上限，非负数；达到上限后停止新的模型调用。保存后在下一次预算检查生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_SAVER_OUTPUT", Category: "budget", Default: "2048", Description: "saver（省着跑）档位的单次模型输出上限，非负整数；0 表示该档位不额外限制单次输出。保存后下一次调用生效。", Source: "go"},
	{Name: "ARTEX_NEXT_BUDGET_SAVER_TOKENS", Category: "budget", Default: "120000", Description: "saver（省着跑）档位的单任务 Token 上限，正整数；达到上限后停止新的模型调用。保存后在下一次预算检查生效。", Source: "go"},
	{Name: "ARTEX_NEXT_CORPUS_PATH", Category: "next", Default: "", Description: "Next 用户知识库/PoC 索引快照文件路径；留空使用数据目录下的 next-corpus.json。修改后需重启，新路径没有旧文件时不会自动迁移已有导入。", Source: "go"},
	{Name: "ARTEX_NEXT_MIANSHA_ENROLL_TOKEN", Category: "miansha", Default: "", Description: "控制面接受 Miansha Windows Agent 注册时使用的轻量口令；仅在服务启动初始化时读取。留空时按服务端内置策略处理。", Secret: true, Source: "go"},
	{Name: "ARTEX_NEXT_MIANSHA_STATE_PATH", Category: "miansha", Default: "", Description: "Next Miansha 控制面登记、指令和回执状态文件路径；留空使用数据目录下的 next-miansha-state.json。重启后生效。", Source: "go"},
	{Name: "ARTEX_NEXT_REMOTE_SESSIONS_PATH", Category: "next", Default: "", Description: "Next 远程会话元数据与加密凭据文件路径；留空使用数据目录下的 next-remote-sessions.json。重启后生效。", Source: "go"},
	{Name: "ARTEX_SKILL_MARKET_DIR", Category: "next", Default: "", Description: "额外技能市场目录；每次读取市场时都会检查，保存后刷新市场即可看到新目录。相对路径 skills 始终作为回退。", Source: "go"},
	{Name: "ARTEX_SLOW_REQUEST_MS", Category: "observability", Default: "1000", Description: "HTTP 慢请求阈值（毫秒，正整数）；请求耗时达到或超过该值会进入慢请求列表。重启后生效。", Source: "go"},
	{Name: "ARTEX_WORKER_STALE_SECONDS", Category: "next", Default: "", Description: "工作项心跳过期秒数：正整数为固定阈值，0 或留空按本次运行预算推导，负数关闭过期回收。新领取的工作项立即采用新值，已登记的心跳保持原阈值。", Source: "go"},
	{Name: "ARTEX_MIANSHA_SERVICE_STATE", Category: "miansha", Default: "", Description: "仅 Windows 独立 Miansha Agent 服务配置读取的状态路径；默认在 ProgramData\\ArtexMianSha\\agent.json。它不是控制面变量，修改控制面环境不会影响 Agent 服务。", Source: "go"},
	{Name: "ARTEX_MIANSHA_STATE", Category: "miansha", Default: "", Description: "仅独立 Miansha Agent 读取的本机登记/运行状态路径；默认在用户配置目录 artex-miansha\\agent.json。它不是控制面变量，请在 Agent 所在机器配置。", Source: "go"},
	{Name: "DOCKER_HOST", Category: "docker", Default: "", Description: "Docker Engine API 地址（如 unix:///var/run/docker.sock、tcp://host:2375 或 npipe:////./pipe/docker_engine）；留空使用 Docker SDK 默认端点。重启后生效。", Source: "go"},
	{Name: "FOFA_API_URL", Category: "fofa", Default: "https://fofa.info/api/v1/search/all", Description: "FOFA 查询 API 的 HTTP(S) 地址；仅在 Next 子系统启动初始化时读取，重启后生效。", Source: "go"},
	{Name: "FOFA_EMAIL", Category: "fofa", Default: "", Description: "FOFA 账号邮箱，与控制面保存的 FOFA_KEY 配套使用；仅在 Next 子系统启动时读取，重启后生效。未配置时 FOFA 查询不可用。", Source: "go"},
	{Name: "FOFA_KEY", Category: "fofa", Default: "", Description: "FOFA API Key，仅用于向 FOFA_API_URL 发起查询；只在 Next 子系统启动时读取，绝不回显。重启后生效。", Secret: true, Source: "go"},
}

func init() {
	envRegistry = append(envRegistry, runtimeEnvRegistry...)
	sort.SliceStable(envRegistry, func(i, j int) bool { return envRegistry[i].Name < envRegistry[j].Name })
}
