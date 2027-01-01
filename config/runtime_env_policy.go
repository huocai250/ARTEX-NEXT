package config

// runtimeEnvPolicy describes how the in-app environment settings center may
// apply a registered variable. It deliberately separates three cases:
//
//   - hot: the reader looks up the process environment for every use;
//   - restart: the main process snapshots it at startup, so saving persists an
//     overlay that is applied to the process environment before readers run on
//     the next start;
//   - read-only: changing only this process would have no effect, break a
//     companion service, or mislead the operator about stronger controls that
//     already have their own durable settings.
//
// The registry remains the source of truth for names/defaults/descriptions.
// This layer only adds application semantics and never invents a new variable.
type runtimeEnvPolicy struct {
	Kind    string   `json:"kind"`
	Apply   string   `json:"apply"`
	Options []string `json:"options,omitempty"`
	Warning string   `json:"warning,omitempty"`
	Reason  string   `json:"read_only_reason,omitempty"`
}

const (
	runtimeApplyHot     = "hot"
	runtimeApplyRestart = "restart"
	runtimeApplyDeploy  = "deployment"
	runtimeApplyManaged = "managed"
)

var runtimeEnvHot = map[string]bool{
	// internal/httpidentity/useragent.go reads UserAgent per request.
	"ARTEX_HTTP_USER_AGENT": true,
	// server/repeater.go checks this on every local-target decision.
	"ARTEX_REPEATER_ALLOW_LOCAL": true,
	// observability/http.go reads this for every API request.
	"ARTEX_LOG_HTTP": true,
	// next/budget.go resolves these from the environment on every budget read.
	"ARTEX_NEXT_BUDGET_SAVER_TOKENS":    true,
	"ARTEX_NEXT_BUDGET_SAVER_OUTPUT":    true,
	"ARTEX_NEXT_BUDGET_SAVER_COST":      true,
	"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": true,
	"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": true,
	"ARTEX_NEXT_BUDGET_BALANCED_COST":   true,
	// server/skill_market.go reads the extra directory for each listing.
	"ARTEX_SKILL_MARKET_DIR": true,
	// server/engine.go reads the lease threshold for each newly claimed item.
	"ARTEX_WORKER_STALE_SECONDS": true,
}

var runtimeEnvReadOnly = map[string]runtimeEnvPolicy{
	// Host/orchestration values. The application process cannot change the
	// container port mapping, image tag, host bind or resource quota of itself
	// or its siblings.
	"ARTEX_BIND":                  {Apply: runtimeApplyDeploy, Reason: "由生产 Compose 的反向代理绑定地址决定；应修改部署配置并重建/重启服务。"},
	"ARTEX_BUILD_VERSION":         {Apply: runtimeApplyDeploy, Reason: "镜像构建元数据，仅供部署流水线使用。"},
	"ARTEX_PORT":                  {Apply: runtimeApplyDeploy, Reason: "容器内部监听的兼容值；宿主机访问端口由 Compose 端口映射决定。在容器内改端口会导致界面失联。"},
	"ARTEX_IMAGE":                 {Apply: runtimeApplyDeploy, Reason: "Compose 镜像名，由部署配置维护。"},
	"ARTEX_TAG":                   {Apply: runtimeApplyDeploy, Reason: "Compose 镜像标签，由部署配置维护。"},
	"ARTEX_MEMORY_LIMIT":          {Apply: runtimeApplyDeploy, Reason: "控制面容器的内存配额，只能在部署配置中设置。"},
	"ARTEX_PIDS_LIMIT":            {Apply: runtimeApplyDeploy, Reason: "控制面容器的 PID 配额，只能在部署配置中设置。"},
	"ARTEX_RUN_AS":                {Apply: runtimeApplyDeploy, Reason: "控制面容器的运行身份，由 Compose 在创建容器时决定。"},
	"ARTEX_GATEWAY_IMAGE":         {Apply: runtimeApplyDeploy, Reason: "独立网关容器使用的镜像，只能在部署配置中设置。"},
	"ARTEX_WORKER_IMAGE":          {Apply: runtimeApplyDeploy, Reason: "独立 Worker 容器使用的镜像，只能在部署配置中设置。"},
	"ARTEX_WORKER_MEMORY_LIMIT":   {Apply: runtimeApplyDeploy, Reason: "独立 Worker 容器的资源配额，只能在部署配置中设置。"},
	"ARTEX_WORKER_CAPACITY":       {Apply: runtimeApplyDeploy, Reason: "独立 Worker 进程的启动参数，控制面无法远程修改其环境。"},
	"ARTEX_WORKER_ADDR":           {Apply: runtimeApplyDeploy, Reason: "独立 Worker 进程的监听/注册参数；请更新该 Worker 的部署环境。"},
	"ARTEX_DATA_DIR":              {Apply: runtimeApplyDeploy, Reason: "数据目录由启动参数 --data-dir 决定；修改此变量不会迁移正在使用的数据库和文件。"},
	"ARTEX_SELFUPDATE_SMOKE":      {Apply: runtimeApplyDeploy, Reason: "自更新程序的内部探针标记，不是运维配置。"},
	"ARTEX_MIANSHA_STATE":         {Apply: runtimeApplyDeploy, Reason: "只由独立 Miansha Agent 在所在机器读取；请在 Agent 主机修改配置并重启 Agent。"},
	"ARTEX_MIANSHA_SERVICE_STATE": {Apply: runtimeApplyDeploy, Reason: "只由 Windows Miansha Agent 服务在其所在机器读取；请在 Agent 主机修改服务配置。"},

	// Secrets shared with a sibling process or already-encrypted state.
	"ARTEX_DOCKER_PROXY_TOKEN": {Apply: runtimeApplyDeploy, Reason: "由控制面与 docker-socket-proxy 共用；只改控制面会令内部鉴权失配，需同步更新两侧部署。"},
	"ARTEX_GATEWAY_TOKEN":      {Apply: runtimeApplyDeploy, Reason: "由控制面与 artex-gateway 共用；只改控制面会令内部鉴权失配，需同步更新两侧部署。"},
	"ARTEX_CLUSTER_TOKEN":      {Apply: runtimeApplyDeploy, Reason: "由控制面与所有 Worker 共用；轮换时必须同步更新全部 Worker。"},
	"ARTEX_MASTER_KEY":         {Apply: runtimeApplyDeploy, Reason: "用于解密已落库的密钥；直接更换会使旧密文无法解密，需使用专门的主密钥轮换流程。"},
	"POSTGRES_USER":            {Apply: runtimeApplyDeploy, Reason: "数据库初始化/角色配置；只在控制面修改不会更新 PostgreSQL 中已有的账号。"},
	"POSTGRES_PASSWORD":        {Apply: runtimeApplyDeploy, Reason: "数据库初始化/角色配置；必须在 PostgreSQL 中同步改密码，不能只改控制面环境。"},
	"POSTGRES_DB":              {Apply: runtimeApplyDeploy, Reason: "数据库初始化参数；修改它不会重命名已存在的数据库。"},
	"ARTEX_PG_APP_USER":        {Apply: runtimeApplyDeploy, Reason: "由数据库角色初始化流程创建；只在控制面修改会造成连接账号不存在。"},
	"ARTEX_PG_APP_PASSWORD":    {Apply: runtimeApplyDeploy, Reason: "与数据库角色的实际口令绑定；必须由数据库或部署脚本同步更新。"},

	// Companion gateway process reads these from its own container environment.
	"ARTEX_GATEWAY_ADMIN_PORT":        {Apply: runtimeApplyDeploy, Reason: "独立网关容器的监听端口；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_DNS_PORT":          {Apply: runtimeApplyDeploy, Reason: "独立网关容器的监听端口；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_MITM_PORT":         {Apply: runtimeApplyDeploy, Reason: "独立网关容器的监听端口；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_TCP_PORT":          {Apply: runtimeApplyDeploy, Reason: "独立网关容器的监听端口；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_UDP_PORT":          {Apply: runtimeApplyDeploy, Reason: "独立网关容器的监听端口；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_MITM_ADDR":         {Apply: runtimeApplyDeploy, Reason: "独立网关容器的 MITM 监听地址；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_MODE":              {Apply: runtimeApplyDeploy, Reason: "独立网关容器的运行模式；应修改该容器的部署环境。"},
	"ARTEX_GATEWAY_APPLY_IPTABLES":    {Apply: runtimeApplyDeploy, Reason: "由网关/容器启动流程决定是否写入转发规则，不能在控制面进程中热改。"},
	"ARTEX_NEXT_EGRESS_ALLOW_PRIVATE": {Apply: runtimeApplyDeploy, Reason: "由独立 egress 出口进程读取；请在出口服务的部署配置中修改并重启它。"},
	"ARTEX_NEXT_EGRESS_SNI":           {Apply: runtimeApplyDeploy, Reason: "由独立 egress 出口进程读取；请在出口服务的部署配置中修改并重启它。"},
	"ARTEX_NEXT_EGRESS_WAF":           {Apply: runtimeApplyDeploy, Reason: "由独立 egress 出口进程读取；请在出口服务的部署配置中修改并重启它。"},

	// Stronger, already-persisted controls. Duplicating them here would let the
	// env overlay disagree with the state the UI is actually showing.
	"ARTEX_NEXT_TOOL_EXEC":              {Apply: runtimeApplyManaged, Reason: "运行时系统开关已有持久化状态；请在「Next → 系统」中控制，避免环境覆盖与站内状态混淆。"},
	"ARTEX_NEXT_PROBE":                  {Apply: runtimeApplyManaged, Reason: "运行时系统开关已有持久化状态；请在「Next → 系统」中控制。"},
	"ARTEX_NEXT_DISCOVERY":              {Apply: runtimeApplyManaged, Reason: "运行时发现开关已有持久化状态；请在「Next → 系统」中控制。"},
	"ARTEX_NEXT_EGRESS":                 {Apply: runtimeApplyManaged, Reason: "出口代理启停是运行时开关；请在「Next → 系统」中控制。"},
	"ARTEX_NEXT_SESSION":                {Apply: runtimeApplyManaged, Reason: "兼容保留值；session 由运行时开关管理，不再通过此变量关闭。"},
	"ARTEX_NEXT_EXECUTION_MODE":         {Apply: runtimeApplyManaged, Reason: "兼容保留；该变量不门控执行。实际模式与预算请在「Next → 执行」中设置。"},
	"ARTEX_NEXT_LLM_API_KEY_ENV":        {Apply: runtimeApplyManaged, Reason: "NEXT 模型配置由站内管理中心持久化；请在那里配置模型与密钥，此处仅展示环境默认值。"},
	"ARTEX_NEXT_LLM_BASE_URL":           {Apply: runtimeApplyManaged, Reason: "NEXT 模型配置由站内管理中心持久化；修改环境仅可能影响尚未初始化的新实例。"},
	"ARTEX_NEXT_LLM_KIND":               {Apply: runtimeApplyManaged, Reason: "NEXT 模型配置由站内管理中心持久化；请在那里选择提供方类型。"},
	"ARTEX_NEXT_LLM_MODEL":              {Apply: runtimeApplyManaged, Reason: "NEXT 模型配置由站内管理中心持久化；请在那里设置模型。"},
	"ARTEX_NEXT_LLM_INPUT_PRICE_PER_M":  {Apply: runtimeApplyManaged, Reason: "模型计费价由站内模型配置管理，避免与预算统计所用量价不一致。"},
	"ARTEX_NEXT_LLM_OUTPUT_PRICE_PER_M": {Apply: runtimeApplyManaged, Reason: "模型计费价由站内模型配置管理，避免与预算统计所用量价不一致。"},
}

var runtimeEnvWarnings = map[string]string{
	"ARTEX_PG_DSN":                      "错误的 DSN 会导致重启后无法连接数据库；保存前请确认地址、账号和权限。它包含口令，界面不会回显。",
	"ARTEX_EMERGENCY_STOP":              "仅设置环境默认值；紧急停止同时受站内持久化状态影响，恢复运行需在站内解除停止。",
	"ARTEX_SANDBOX_MODE":                "切换为 local 会失去容器隔离；请确认已理解两种执行后端的差异并先在测试任务验证。",
	"ARTEX_NEXT_EGRESS_ADDR":            "重启时重新绑定 egress 监听地址；地址冲突会导致出口或启动失败。",
	"ARTEX_CLUSTER_CONTROL_URL":         "仅在单实例控制面/Worker 角色启动时读取；已有集群配置不会自动迁移或改址。",
	"ARTEX_LLM_BASE_URL":                "环境变量是启动配置的覆盖项；若站内已保存模型配置，以持久化配置为准。",
	"ARTEX_LLM_MODEL":                   "环境变量是启动配置的覆盖项；若站内已保存模型配置，以持久化配置为准。",
	"ARTEX_LLM_PROVIDER":                "环境变量是启动配置的覆盖项；若站内已保存模型配置，以持久化配置为准。",
	"ARTEX_MODEL_PRICES_JSON":           "单位为每百万 Token；未配置价格的模型显示为未定价。重启后生效，不会改写已记账的历史费用。",
	"ARTEX_COST_CURRENCY":               "只改变费用展示标签，不换算汇率，也不会转换已记录的费用。重启后生效。",
	"ARTEX_NEXT_BUDGET_MODE":            "只设置启动默认档位；若已在「Next → 执行」保存过档位，以站内持久化设置为准。重启后生效。",
	"ARTEX_NEXT_BUDGET_CURRENCY":        "只改变预算展示标签，不换算汇率，也不会转换已记录的费用。重启后生效。",
	"ARTEX_SLOW_REQUEST_MS":             "只设置下次启动时 HTTP 请求记录器的慢请求阈值；重启后生效，不会修改已有统计。",
	"ARTEX_NEXT_BUDGET_SAVER_TOKENS":    "在下一次预算检查生效，也会影响正在运行的任务；不退还或重置已记账用量。",
	"ARTEX_NEXT_BUDGET_SAVER_OUTPUT":    "在下一次模型调用生效；0 表示该档位不额外限制单次输出。",
	"ARTEX_NEXT_BUDGET_SAVER_COST":      "在下一次预算检查生效，也会影响正在运行的任务；不退还或重置已记账费用。",
	"ARTEX_NEXT_BUDGET_BALANCED_TOKENS": "在下一次预算检查生效，也会影响正在运行的任务；不退还或重置已记账用量。",
	"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT": "在下一次模型调用生效；0 表示该档位不额外限制单次输出。",
	"ARTEX_NEXT_BUDGET_BALANCED_COST":   "在下一次预算检查生效，也会影响正在运行的任务；不退还或重置已记账费用。",
	"ARTEX_WORKER_STALE_SECONDS":        "新领取的工作项采用新阈值，已登记的心跳保持原阈值。负数关闭过期回收，请谨慎使用。",
	"ARTEX_NEXT_REMOTE_SESSIONS_PATH":   "更改路径会切换到另一份会话存储；重启后旧路径中的会话不会自动迁移。",
	"ARTEX_NEXT_MIANSHA_STATE_PATH":     "更改路径会指向新的状态文件；重启后旧登记和回执不会自动迁移。",
	"ARTEX_NEXT_CORPUS_PATH":            "更改路径会切换到另一份语料快照；重启后旧路径文件不会移动或删除。",
	"ARTEX_NEXT_MIANSHA_ENROLL_TOKEN":   "保存后需重启控制面才采用新口令，不会自动轮换或注销已登记 Agent；独立 Agent 的启动参数需另行保持一致。",
	"DOCKER_HOST":                       "修改后会切换沙箱使用的 Docker 守护进程；端点不可达时依赖 Docker 的工具会失败，重启后生效。",
	"FOFA_KEY":                          "密钥不回显；仅在 Next 子系统启动时读取，重启后生效。",
}

func runtimePolicyForEnv(e EnvVar) runtimeEnvPolicy {
	p := runtimeEnvPolicy{Kind: "text", Apply: runtimeApplyRestart}
	if e.Secret {
		p.Kind = "secret"
	}
	if p.Kind != "secret" {
		switch {
		case containsRuntimeName(boolEnvVars, e.Name):
			p.Kind = "boolean"
		case containsRuntimeName(portEnvVars, e.Name):
			p.Kind = "port"
		case containsRuntimeName(positiveIntEnvVars, e.Name), containsRuntimeName(nonNegativeIntEnvVars, e.Name):
			p.Kind = "integer"
		case containsRuntimeName(addrEnvVars, e.Name):
			p.Kind = "address"
		case containsRuntimeName(urlEnvVars, e.Name):
			p.Kind = "url"
		}
		if allowed, ok := enumEnvVars[e.Name]; ok {
			p.Kind = "enum"
			p.Options = append([]string(nil), allowed...)
		}
		switch e.Name {
		case "ARTEX_SANDBOX_CPUS":
			p.Kind = "number"
		case "ARTEX_WORKER_STALE_SECONDS":
			p.Kind = "integer"
		case "ARTEX_NEXT_BUDGET_SAVER_COST", "ARTEX_NEXT_BUDGET_BALANCED_COST":
			p.Kind = "number"
		}
	}
	if override, ok := runtimeEnvReadOnly[e.Name]; ok {
		apply := override.Apply
		p.Apply = apply
		p.Reason = override.Reason
	} else if runtimeEnvHot[e.Name] {
		p.Apply = runtimeApplyHot
	}
	if warning, ok := runtimeEnvWarnings[e.Name]; ok {
		p.Warning = warning
	}
	return p
}
