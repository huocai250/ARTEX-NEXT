// 第一轮复审修复核心（作者：火柴(huocai250)，AGPL-3.0，参考 ARTEX/ARTEX-Pro/
// 内网扩展版/wpsec）。覆盖：密钥库接口、Gateway 真接线运行时、预算生效、
// 安全 HTTP（防重定向越界/DNS rebinding）、价格多币种、路由过滤、
// 结构化输出重试、Prompt 调试持久化接口、项目实体、平台适配。
// 脱敏口径（用户 2026-12-24 明确）：AI 发现的漏洞/证据/结果完整呈现，
// 不打码不模糊；Redact 只脱真实凭据/Key/令牌值。
package next

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// RedactCredentials 是 Redact 的语义别名：只脱凭据，不动漏洞证据。
func RedactCredentials(s string) string { return Redact(s) }

// --- 密钥库接口（9.1：环境变量/系统密钥库，Key 不明文落库） ---

type SecretStore interface {
	Get(ctx context.Context, name string) (string, error)
}

// EnvSecretStore 从环境变量读密钥（name 为变量名）。
type EnvSecretStore struct{ Getenv func(string) string }

func (s EnvSecretStore) Get(_ context.Context, name string) (string, error) {
	get := s.Getenv
	if get == nil {
		get = os.Getenv
	}
	if !envNamePattern.MatchString(name) {
		return "", fmt.Errorf("next: 密钥引用 %q 不是合法环境变量名", name)
	}
	v := get(name)
	if strings.TrimSpace(v) == name || IsPlaceholderSecretValue(v) {
		return "", nil // 占位符/示例值不算已配置 Key
	}
	return v, nil
}

// KeyringSecretStore 系统密钥库：默认走 OS 实现（Windows Credential
// Manager/DPAPI、macOS Keychain、Linux Secret Service，见 keyring*.go）；
// Lookup 非空时用注入函数（测试/外部 Secret Manager 适配）。
type KeyringSecretStore struct {
	Lookup func(ctx context.Context, service, account string) (string, error)
}

func (s KeyringSecretStore) Get(ctx context.Context, name string) (string, error) {
	if s.Lookup != nil {
		return s.Lookup(ctx, "artex-next", name)
	}
	return OSKeyring{}.Get(ctx, name)
}

// ProfileKeyResolver 解析 profile:<id> 引用（系统模型接入 llm_profiles 的
// Key），由 server 在接线时注入；未注入时 profile: 引用解析为空。
var ProfileKeyResolver func(ctx context.Context, profileID string) (string, error)

// ResolveSecretRef 解析 env:NAME / keyring:NAME / profile:<id> / 裸环境变量名。
// keyring 为空时用 OS 系统密钥库默认实现。
func ResolveSecretRef(ctx context.Context, ref string, keyring SecretStore) (string, error) {
	ref = strings.TrimSpace(ref)
	v, err := resolveSecretRefRaw(ctx, ref, keyring)
	if err != nil {
		return "", err
	}
	if IsPlaceholderSecretValue(v) {
		return "", nil // 占位符/示例值不算已配置 Key
	}
	return v, nil
}

func resolveSecretRefRaw(ctx context.Context, ref string, keyring SecretStore) (string, error) {
	switch {
	case strings.HasPrefix(ref, "keyring:"):
		if keyring == nil {
			keyring = DefaultSecretStore()
		}
		return keyring.Get(ctx, strings.TrimPrefix(ref, "keyring:"))
	case strings.HasPrefix(ref, "profile:"):
		if ProfileKeyResolver == nil {
			return "", fmt.Errorf("next: profile 密钥引用未接线")
		}
		return ProfileKeyResolver(ctx, strings.TrimPrefix(ref, "profile:"))
	case strings.HasPrefix(ref, "env:"):
		return EnvSecretStore{}.Get(ctx, strings.TrimPrefix(ref, "env:"))
	default:
		return EnvSecretStore{}.Get(ctx, ref)
	}
}

// --- Gateway 真接线运行时（8.2：GatewayEntry 生产消费） ---

// GatewayRuntime 一个网关的运行时状态：配额/并发/健康/审计计数。
type GatewayRuntime struct {
	Entry      GatewayEntry
	mu         sync.Mutex
	sem        chan struct{}
	Requests   int64
	Errors     int64
	LastError  string
	LastOKAt   time.Time
	Healthy    bool
	HealthNote string
}

func (g *GatewayRuntime) acquire(ctx context.Context) (func(), error) {
	if g.sem == nil {
		return func() {}, nil
	}
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (g *GatewayRuntime) record(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Requests++
	if err != nil {
		g.Errors++
		g.LastError = Redact(err.Error())
		g.Healthy = false
	} else {
		g.LastOKAt = time.Now()
		g.Healthy = true
		g.HealthNote = ""
	}
}

// Snapshot 网关状态快照（管理中心/健康检查）。
func (g *GatewayRuntime) Snapshot() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return map[string]any{
		"name": g.Entry.Name, "kind": g.Entry.Kind, "base_url": g.Entry.BaseURL,
		"enabled": g.Entry.Enabled, "healthy": g.Healthy, "requests": g.Requests,
		"errors": g.Errors, "last_error": g.LastError, "last_ok_at": g.LastOKAt,
		"health_note": g.HealthNote,
	}
}

// CheckHealth 对网关 HealthPath（或 BaseURL）发 GET 探活；无 BaseURL 报未配置。
func (g *GatewayRuntime) CheckHealth(ctx context.Context, client *http.Client) error {
	if g.Entry.BaseURL == "" {
		g.mu.Lock()
		g.HealthNote = "未配置 base_url"
		g.mu.Unlock()
		return errors.New("next: 网关未配置 base_url")
	}
	if client == nil {
		client = providerHTTPClient(5 * time.Second)
	}
	u := strings.TrimSuffix(g.Entry.BaseURL, "/")
	if g.Entry.HealthPath != "" {
		u += "/" + strings.TrimPrefix(g.Entry.HealthPath, "/")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if g.Entry.AuthEnv != "" {
		if key, err := ResolveSecretRef(ctx, g.Entry.AuthEnv, nil); err == nil && key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		g.record(err)
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		err := fmt.Errorf("next: 网关 %s 健康检查 HTTP %d", g.Entry.Name, resp.StatusCode)
		g.record(err)
		return err
	}
	g.record(nil)
	return nil
}

// gatewayClient 把 Provider Client 包进网关配额/审计/健康记录。
type gatewayClient struct {
	inner Client
	gw    *GatewayRuntime
}

func (c gatewayClient) Complete(ctx context.Context, req Request) (Response, error) {
	if !c.gw.Entry.Enabled {
		return Response{}, fmt.Errorf("next: 网关 %s 已停用", c.gw.Entry.Name)
	}
	release, err := c.gw.acquire(ctx)
	if err != nil {
		return Response{}, err
	}
	defer release()
	resp, err := c.inner.Complete(ctx, req)
	c.gw.record(err)
	return resp, err
}

// --- BudgetGuard 生效（9.3：调用前阻断 + 真值记账） ---

// PreCheck 调用前预算检查：已超限直接阻断（不发请求）。
func (g *BudgetGuard) PreCheck(scopes ...string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, scope := range scopes {
		b, ok := g.budgets[scope]
		if !ok {
			continue
		}
		s := g.spent[scope]
		if b.MaxTokens > 0 && s.Usage.Total() >= b.MaxTokens {
			return fmt.Errorf("next: 预算 %s token 已耗尽 %d/%d，策略 %s，阻断调用", scope, s.Usage.Total(), b.MaxTokens, b.OnExceed)
		}
		if b.MaxCost > 0 && s.Cost >= b.MaxCost {
			return fmt.Errorf("next: 预算 %s 成本已耗尽 %.4f/%.4f，策略 %s，阻断调用", scope, s.Cost, b.MaxCost, b.OnExceed)
		}
	}
	return nil
}

// Spent 返回某 scope 已花（管理中心展示真值）。
func (g *BudgetGuard) Spent(scope string) UsageRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.spent[scope]
}

// --- 路由成本/速度/能力过滤（8.6） ---

// RouteFilter 路由过滤条件。
type RouteFilter struct {
	Capability    string
	Capabilities  []string // 全部所需能力（全查，第六轮中2）
	MinContext    int
	MaxInputPrice float64 // 每百万输入价上限，0 不限
	Currency      string
	PreferCheap   bool
	PreferFast    bool // 按历史平均延迟（Router 记录）
}

// FilterCandidates 按过滤条件筛模型并排序（便宜/快优先）。
func FilterCandidates(models []ModelInfo, f RouteFilter, latency map[string]time.Duration) []ModelInfo {
	var out []ModelInfo
	for _, m := range models {
		if !m.Enabled {
			continue
		}
		if !modelHasAllCapabilities(m, f.Capability, f.Capabilities) {
			continue
		}
		if f.MinContext > 0 && m.ContextTokens > 0 && m.ContextTokens < f.MinContext {
			continue
		}
		if f.MaxInputPrice > 0 && m.InputPricePerM > f.MaxInputPrice {
			continue
		}
		if f.Currency != "" && m.Currency != "" && !strings.EqualFold(m.Currency, f.Currency) {
			continue
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if f.PreferCheap && out[i].InputPricePerM != out[j].InputPricePerM {
			return out[i].InputPricePerM < out[j].InputPricePerM
		}
		if f.PreferFast && latency != nil {
			li, lj := latency[out[i].ID], latency[out[j].ID]
			if li != 0 && lj != 0 && li != lj {
				return li < lj
			}
		}
		return out[i].Priority > out[j].Priority
	})
	return out
}

// --- 价格多币种解析（9.3） ---

var currencyRatesToCNY = map[string]float64{"CNY": 1, "USD": 7.2, "EUR": 7.8, "JPY": 0.048, "GBP": 9.1}

// ConvertCurrency 按内置参考汇率换算（估算口径，展示须标注）；未知币种报错不编造。
func ConvertCurrency(amount float64, from, to string) (float64, error) {
	rf, ok1 := currencyRatesToCNY[strings.ToUpper(from)]
	rt, ok2 := currencyRatesToCNY[strings.ToUpper(to)]
	if !ok1 || !ok2 {
		return 0, fmt.Errorf("next: 不支持的币种 %s->%s", from, to)
	}
	return amount * rf / rt, nil
}

// ParsePrice 解析 "0.5 CNY/M"、"$2/M"、"¥0.5" 等价格文本为 (每百万价, 币种)。
func ParsePrice(s string) (float64, string, error) {
	s = strings.TrimSpace(s)
	cur := "CNY"
	for sym, c := range map[string]string{"$": "USD", "¥": "CNY", "€": "EUR", "£": "GBP"} {
		if strings.Contains(s, sym) {
			cur = c
			s = strings.ReplaceAll(s, sym, "")
		}
	}
	for _, c := range []string{"CNY", "USD", "EUR", "JPY", "GBP", "RMB"} {
		if strings.Contains(strings.ToUpper(s), c) {
			cur = c
			if cur == "RMB" {
				cur = "CNY"
			}
			s = strings.ReplaceAll(strings.ToUpper(s), c, "")
		}
	}
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "/M"))
	s = strings.TrimSpace(strings.TrimSuffix(s, "per 1M"))
	var v float64
	if _, err := fmt.Sscanf(s, "%g", &v); err != nil || v < 0 {
		return 0, "", fmt.Errorf("next: 价格解析失败 %q", s)
	}
	return v, cur, nil
}

// --- 安全 HTTP：防重定向越界 + DNS rebinding（第七章执行层） ---

// safeDialer 带 Scope 校验的拨号器（DialContext 方法形态，供
// http.Transport / tls.Dialer.NetDialer 注入）。
type safeDialer struct {
	scope   Scope
	timeout time.Duration
}

func (d safeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return SafeDialContext(d.scope, d.timeout)(ctx, network, addr)
}

// SafeDialer 返回带 Scope 校验的拨号器：目标查 Scope、解析逐 IP
// 校验、钉 IP 拨号（第四轮 H1，见 repair4_net.go）。resolver 参数
// 保留兼容，解析统一经 lookupIPs。
func SafeDialer(scope Scope, resolver *net.Resolver) safeDialer {
	return safeDialer{scope: scope, timeout: 5 * time.Second}
}

// SafeHTTPClient 返回带 Scope 校验的 HTTP 客户端：每次重定向目标须在
// Scope 内且跨主机剥密钥头，拨号经 SafeDialContext 防 rebinding，
// 禁环境代理绕过。maxRedirects<=0 默认 3。
func SafeHTTPClient(scope Scope, timeout time.Duration, maxRedirects int) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if maxRedirects <= 0 {
		maxRedirects = 3
	}
	tr := &http.Transport{
		Proxy:           nil,
		DialContext:     SafeDialContext(scope, 5*time.Second),
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			if !scope.Allows(req.URL.String()) {
				return fmt.Errorf("%w: 重定向目标 %s 越界，拒绝跟随", ErrOutOfScope, req.URL.Host)
			}
			stripSensitiveOnCrossHostRedirect(req, via)
			return nil
		},
	}
}

// ValidateRedirectChain 校验一串重定向 URL 全部在 Scope 内（离线校验/测试）。
func ValidateRedirectChain(scope Scope, urls []string) error {
	for _, u := range urls {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			return fmt.Errorf("next: 重定向 URL 无效 %q", u)
		}
		if !scope.Allows(u) {
			return fmt.Errorf("%w: 重定向 %s 越界", ErrOutOfScope, u)
		}
	}
	return nil
}

// --- 结构化输出 JSON 修复重试（第十章） ---

// CompleteJSON 调用 LLM 并解析 JSON 对象；解析失败把错误回喂模型重试
// （最多 retries 次），仍失败返回错误不编造。
func CompleteJSON(ctx context.Context, client Client, req Request, retries int) (map[string]any, Response, error) {
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	cur := req
	for attempt := 0; attempt <= retries; attempt++ {
		resp, err := client.Complete(ctx, cur)
		if err != nil {
			return nil, resp, err
		}
		obj, err := ValidateJSONOutput(resp.Text)
		if err == nil {
			return obj, resp, nil
		}
		lastErr = err
		cur.Messages = append(append([]Message{}, req.Messages...),
			Message{Role: RoleAssistant, Content: resp.Text},
			Message{Role: RoleUser, Content: "上次输出不是合法 JSON 对象（" + err.Error() + "）。只输出一个合法 JSON 对象，不要代码围栏和解释。"})
	}
	return nil, Response{}, fmt.Errorf("next: 结构化输出重试 %d 次仍失败: %w", retries, lastErr)
}

// --- Prompt/Context 调试持久化（第十章） ---

// PromptDebugRecord 一次渲染调试记录（system 全文保留供复核）。
type PromptDebugRecord struct {
	TaskID    string    `json:"task_id"`
	Agent     string    `json:"agent"`
	Template  string    `json:"template"`
	Version   int       `json:"version"`
	System    string    `json:"system"`
	User      string    `json:"user,omitempty"`
	TokensEst int       `json:"tokens_est"`
	At        time.Time `json:"at"`
}

// PromptDebugStore 调试记录持久化接口（PG 实现见 pgstore 扩展/migration 0009）。
type PromptDebugStore interface {
	SavePromptDebug(ctx context.Context, rec PromptDebugRecord) error
	ListPromptDebug(ctx context.Context, taskID string, limit int) ([]PromptDebugRecord, error)
}

// MemoryPromptDebugStore 内存实现（无 PG 时调试仍可用，上限防爆）。
type MemoryPromptDebugStore struct {
	mu   sync.Mutex
	recs []PromptDebugRecord
}

func (s *MemoryPromptDebugStore) SavePromptDebug(_ context.Context, rec PromptDebugRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.At.IsZero() {
		rec.At = time.Now()
	}
	s.recs = append(s.recs, rec)
	if len(s.recs) > 500 {
		s.recs = s.recs[len(s.recs)-500:]
	}
	return nil
}

func (s *MemoryPromptDebugStore) ListPromptDebug(_ context.Context, taskID string, limit int) ([]PromptDebugRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PromptDebugRecord
	for i := len(s.recs) - 1; i >= 0; i-- {
		if taskID == "" || s.recs[i].TaskID == taskID {
			out = append(out, s.recs[i])
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// RenderSystemPrompt 渲染 system 模板并记录调试（store 可空）。
func RenderSystemPrompt(ctx context.Context, pm *PromptManager, store PromptDebugStore,
	taskID, agent, template string, data any) (string, error) {
	if pm == nil {
		return "", errors.New("next: PromptManager 未配置")
	}
	out, err := pm.Render(template, 0, data)
	if err != nil {
		return "", err
	}
	if store != nil {
		_ = store.SavePromptDebug(ctx, PromptDebugRecord{
			TaskID: taskID, Agent: agent, Template: template,
			System: out, TokensEst: EstimateTokens(out), At: time.Now(),
		})
	}
	return out, nil
}

// LayeredContextToMessages 分层记忆接线：已确认事实进 system，推测单独标注，
// 短期历史按预算截断（ContextManager）。
func LayeredContextToMessages(layers ContextLayers, budgetTokens int) []Message {
	var sb strings.Builder
	sb.WriteString("已确认事实（有证据来源）：\n")
	for _, f := range layers.ConfirmedFacts() {
		sb.WriteString("- " + f.Text + "（来源：" + f.Source + "）\n")
	}
	sb.WriteString("模型推测（未确认，不得当结论）：\n")
	for _, layer := range [][]Fact{layers.Project, layers.Asset, layers.AgentMem, layers.History, layers.Evidence} {
		for _, f := range layer {
			if !f.Confirmed {
				sb.WriteString("- [推测] " + f.Text + "\n")
			}
		}
	}
	cm := ContextManager{BudgetTokens: budgetTokens}
	return cm.Build(sb.String(), layers.ShortTerm)
}

// --- 项目实体（7.1 授权模型必填 + 项目） ---

// Project 项目实体：授权主体/记录/范围必填，任务归属项目。
type Project struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Subject   string    `json:"subject"` // 授权主体（必填）
	Record    string    `json:"record"`  // 授权记录引用（必填）
	Scope     Scope     `json:"scope"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (p Project) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("next: 项目名称必填")
	}
	if strings.TrimSpace(p.Subject) == "" || strings.TrimSpace(p.Record) == "" {
		return errors.New("next: 授权主体与授权记录必填（7.1）")
	}
	if p.Scope.Empty() {
		return errors.New("next: 项目授权范围 Scope 必填")
	}
	return p.Scope.ValidateRiskFields()
}

// ProjectStore 项目持久化接口。
type ProjectStore interface {
	SaveProject(ctx context.Context, p *Project) error
	ListProjects(ctx context.Context) ([]Project, error)
	GetProject(ctx context.Context, id string) (*Project, error)
}

// MemoryProjectStore 内存项目库（无 PG 时可用）。
type MemoryProjectStore struct {
	mu sync.Mutex
	m  map[string]*Project
}

func NewMemoryProjectStore() *MemoryProjectStore {
	return &MemoryProjectStore{m: map[string]*Project{}}
}

func (s *MemoryProjectStore) SaveProject(_ context.Context, p *Project) error {
	if err := p.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = newID("proj_")
	}
	now := time.Now()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	// 同步授权字段进 Scope，保证执行层校验一致。
	p.Scope.Subject = p.Subject
	p.Scope.Record = p.Record
	cp := *p
	s.m[p.ID] = &cp
	return nil
}

func (s *MemoryProjectStore) ListProjects(_ context.Context) ([]Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Project, 0, len(s.m))
	for _, p := range s.m {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryProjectStore) GetProject(_ context.Context, id string) (*Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return nil, fmt.Errorf("next: 项目 %s 不存在", id)
	}
	cp := *p
	return &cp, nil
}

// --- 平台适配（第十二/十四章） ---

// PlatformInfo 当前平台信息与工具可用性声明。
type PlatformInfo struct {
	OS        string   `json:"os"`
	Arch      string   `json:"arch"`
	GoVersion string   `json:"go_version"`
	Service   string   `json:"service"` // systemd|launchd|windows-service|none
	Install   []string `json:"install_hints"`
}

func CurrentPlatform() PlatformInfo {
	p := PlatformInfo{OS: NativePlatform.OS(), Arch: NativePlatform.Arch(),
		GoVersion: runtime.Version(), Service: NativePlatform.ServiceManager()}
	switch NativePlatform.OS() {
	case "linux":
		p.Service = "systemd"
		p.Install = []string{"deploy/install.sh", "deploy/systemd/artex-next.service"}
	case "darwin":
		p.Service = "launchd"
		p.Install = []string{"brew install artex-next（见 deploy/macos/Homebrew 说明）", "deploy/macos/com.artex.next.plist"}
	case "windows":
		p.Service = "windows-service"
		p.Install = []string{"deploy/install.ps1", "deploy/windows/install-service.ps1"}
	default:
		p.Service = "none"
	}
	return p
}

// ToolPlatformOK 工具平台/架构声明校验：声明不含当前平台则不可用（建议远程 Worker）。
func ToolPlatformOK(d ToolDef) bool {
	if len(d.Platforms) > 0 {
		ok := false
		for _, p := range d.Platforms {
			if strings.EqualFold(p, runtime.GOOS) || p == "all" {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(d.Arch) > 0 {
		ok := false
		for _, a := range d.Arch {
			if strings.EqualFold(a, runtime.GOARCH) || a == "all" {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// --- LLM Provider 插件注册（8.5 自定义 Provider，第五轮 M3 真协议注册） ---
//
// 真协议注册：插件 kind 是独立协议身份（不得覆盖内置三协议、不得
// 重复注册静默覆盖），带能力声明（8.5/8.9）；请求需要的能力
// （audio/vision/tool-use/json）不在声明内时明确拒绝，不静默丢失。
// 清单式插件（plugins.go）声明 base_kind/api_path/auth/headers/
// capabilities，工厂按声明构造适配器，不是只改个 kind 名的别名。

// ProviderPlugin 自定义 Provider 工厂：kind -> 构造 Client。
type ProviderPlugin func(cfg ProviderConfig) (Client, error)

var providerPlugins = struct {
	sync.RWMutex
	m    map[string]ProviderPlugin
	caps map[string][]string
}{m: map[string]ProviderPlugin{}, caps: map[string][]string{}}

var providerKindPat = regexp.MustCompile(`^[a-z][a-z0-9_\-]{1,63}$`)

var knownCapabilities = map[string]bool{
	"chat": true, "reasoning": true, "tool-use": true, "json": true,
	"vision": true, "audio": true, "streaming": true, "cache": true,
}

// RegisterProviderPlugin 注册自定义协议插件（部署/扩展代码调用）。
func RegisterProviderPlugin(kind string, fn ProviderPlugin) error {
	return RegisterProviderPluginWithCapabilities(kind, fn, nil)
}

// RegisterProviderPluginWithCapabilities 注册带能力声明的协议插件。
func RegisterProviderPluginWithCapabilities(kind string, fn ProviderPlugin, capabilities []string) error {
	if !providerKindPat.MatchString(kind) || fn == nil {
		return errors.New("next: provider plugin kind 无效或 factory 必填")
	}
	if kind == "openai" || kind == "anthropic" || kind == "gemini" ||
		kind == "ollama" || kind == "azure" {
		return fmt.Errorf("next: provider plugin kind %q 为内置协议，禁止覆盖注册", kind)
	}
	for _, c := range capabilities {
		if !knownCapabilities[c] {
			return fmt.Errorf("next: provider plugin %s 未知能力声明 %q", kind, c)
		}
	}
	providerPlugins.Lock()
	defer providerPlugins.Unlock()
	if _, exists := providerPlugins.m[kind]; exists {
		return fmt.Errorf("next: provider plugin kind %q 已注册，禁止重复覆盖", kind)
	}
	providerPlugins.m[kind] = fn
	if len(capabilities) > 0 {
		providerPlugins.caps[kind] = append([]string(nil), capabilities...)
	}
	return nil
}

// ProviderPluginCapabilities 查询已注册插件的能力声明。
func ProviderPluginCapabilities(kind string) ([]string, bool) {
	providerPlugins.RLock()
	defer providerPlugins.RUnlock()
	caps, ok := providerPlugins.caps[kind]
	return append([]string(nil), caps...), ok
}

// capabilityClient 按能力声明门控请求：声明外能力明确拒绝。
type capabilityClient struct {
	Client
	kind string
	caps map[string]bool
}

func (c capabilityClient) check(req Request) error {
	return c.checkCaps(RequiredCapabilities(req))
}

// checkCaps 能力门全查（第六轮中2）：所需能力逐项查声明。
func (c capabilityClient) checkCaps(caps []string) error {
	if len(c.caps) == 0 {
		return nil
	}
	for _, need := range caps {
		if !c.caps[need] {
			return fmt.Errorf("next: provider plugin %s 未声明 %s 能力，拒绝静默丢失", c.kind, need)
		}
	}
	return nil
}

func (c capabilityClient) Complete(ctx context.Context, req Request) (Response, error) {
	if err := c.check(req); err != nil {
		return Response{}, err
	}
	return c.Client.Complete(ctx, req)
}

func (c capabilityClient) StreamComplete(ctx context.Context, req Request, onChunk func(StreamChunk) error) error {
	if err := c.checkCaps(append(RequiredCapabilities(req), "streaming")); err != nil {
		return err
	}
	sc, ok := c.Client.(StreamClient)
	if !ok {
		return fmt.Errorf("next: provider plugin %s 不支持流式输出", c.kind)
	}
	return sc.StreamComplete(ctx, req, onChunk)
}

// NewProviderClient 按 kind 构造：内置三协议走 HTTPAdapter，
// 自定义 kind 走已注册插件，未注册明确报错。
func NewProviderClient(cfg ProviderConfig) (Client, error) {
	switch cfg.Kind {
	case "openai", "anthropic", "gemini":
		return NewHTTPAdapter(cfg)
	case "ollama", "azure":
		// 第十一轮 M3：异构预设协议内置可用；第十二轮
		// cfg.Mapping 非空时覆盖预设。
		mapping, defPath, _ := presetMapping(cfg.Kind)
		if cfg.Mapping != nil {
			mapping = cfg.Mapping
		}
		return newMappedAdapter(cfg, mapping, defPath)
	case "custom":
		// 第十二轮 H3：管理中心 custom 声明式映射直达适配器。
		if cfg.Mapping == nil {
			return nil, fmt.Errorf("next: provider %s kind=custom 须声明 mapping", cfg.Name)
		}
		return newMappedAdapter(cfg, cfg.Mapping, "")
	}
	providerPlugins.RLock()
	fn, ok := providerPlugins.m[cfg.Kind]
	caps := providerPlugins.caps[cfg.Kind]
	providerPlugins.RUnlock()
	if !ok {
		return nil, fmt.Errorf("next: provider kind %q 未注册插件", cfg.Kind)
	}
	client, err := fn(cfg)
	if err != nil {
		return nil, err
	}
	if len(caps) == 0 {
		return client, nil
	}
	set := map[string]bool{}
	for _, c := range caps {
		set[c] = true
	}
	return capabilityClient{Client: client, kind: cfg.Kind, caps: set}, nil
}

// RegisteredProviderKinds 已注册插件 kind 列表。
func RegisteredProviderKinds() []string {
	providerPlugins.RLock()
	defer providerPlugins.RUnlock()
	out := []string{"openai", "anthropic", "gemini", "ollama", "azure", "custom"}
	for k := range providerPlugins.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
