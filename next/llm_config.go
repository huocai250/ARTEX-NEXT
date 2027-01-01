// LLM 多供应商/多网关/多模型生产接线（V4.0 第八/九章）。
// 作者：火柴(huocai250)，参考 ARTEX llmpool 故障转移思路，AGPL-3.0。
// Provider/Gateway/Model/AgentAssignment 四概念分离（8.2）；API Key 只存
// 环境变量名（9.1），配置持久化与管理中心 API 见 llm_admin_api.go。
package next

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ProviderEntry 一个供应商/网关入口配置（官方/中转站/本地/企业网关均可）。
type ProviderEntry struct {
	Name          string            `json:"name"`
	Kind          string            `json:"kind"` // openai|anthropic|gemini|ollama|azure|custom
	BaseURL       string            `json:"base_url"`
	APIPath       string            `json:"api_path,omitempty"`
	APIKeyEnv     string            `json:"api_key_env,omitempty"` // 只存环境变量名，永不存真实 Key
	CustomHeaders map[string]string `json:"custom_headers,omitempty"`
	TimeoutSec    int               `json:"timeout_sec,omitempty"`
	MaxRetries    int               `json:"max_retries,omitempty"`
	MaxConcurrent int               `json:"max_concurrent,omitempty"`
	Gateway       string            `json:"gateway,omitempty"` // 所属网关名（与 Provider 分离记录）
	Enabled       bool              `json:"enabled"`
	// SourceType/Protocol 管理中心展示字段（official/relay/local/enterprise；
	// openai-compatible/deepseek-compatible/anthropic/gemini），持久化回显，
	// 路由协议以 Kind 为准。
	SourceType string `json:"source_type,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	// Mapping 第十二轮 H3：custom 异构协议声明式映射（管理
	// 中心可配，kind=custom 必填；ollama/azure 可覆盖预设）。
	Mapping *ProviderMappingSpec `json:"mapping,omitempty"`
}

// GatewayEntry 网关入口配置（管理中心持久化；与 Provider 分离记录，
// 模型经 ModelEntry.Gateway 引用网关名。AuthEnv 只存环境变量名）。
type GatewayEntry struct {
	ID         string `json:"id,omitempty"`
	Name       string `json:"name"`
	Kind       string `json:"kind,omitempty"` // relay/local/enterprise/litellm/ollama/...
	BaseURL    string `json:"base_url,omitempty"`
	APIPath    string `json:"api_path,omitempty"`
	AuthEnv    string `json:"auth_env,omitempty"` // 只存环境变量名
	HealthPath string `json:"health_path,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// ModelEntry 模型目录条目（含能力注册表与价格表，8.9/9.3）。
type ModelEntry struct {
	ID                  string                     `json:"id"`
	Provider            string                     `json:"provider"`
	UpstreamModel       string                     `json:"upstream_model"`
	ContextTokens       int                        `json:"context_tokens,omitempty"`
	MaxOutputTokens     int                        `json:"max_output_tokens,omitempty"`
	Capabilities        []string                   `json:"capabilities,omitempty"`
	CapabilityStates    map[string]CapabilityState `json:"capability_states,omitempty"`
	InputPricePerM      float64                    `json:"input_price_per_m"`
	OutputPricePerM     float64                    `json:"output_price_per_m"`
	CacheReadPricePerM  float64                    `json:"cache_read_price_per_m,omitempty"`
	CacheWritePricePerM float64                    `json:"cache_write_price_per_m,omitempty"`
	Currency            string                     `json:"currency,omitempty"`
	PriceEstimated      bool                       `json:"price_estimated,omitempty"` // 估算价，不得当实际费用
	Priority            int                        `json:"priority,omitempty"`
	Enabled             bool                       `json:"enabled"`
	Name                string                     `json:"name,omitempty"`               // 管理中心展示名
	Gateway             string                     `json:"gateway,omitempty"`            // 所属网关名（引用 Gateways）
	PriceEffectiveAt    string                     `json:"price_effective_at,omitempty"` // 价格生效时间（展示/审计）
}

// AssignmentEntry Agent 独立模型配置（8.7）。
type AssignmentEntry struct {
	AgentKind    string   `json:"agent_kind"`
	ModelID      string   `json:"model_id"`
	Fallbacks    []string `json:"fallbacks,omitempty"`
	BudgetTokens int      `json:"budget_tokens,omitempty"` // 历史预算字段：仅展示统计，不阻断调用
	BudgetCost   float64  `json:"budget_cost,omitempty"`   // 历史成本字段：仅展示统计
	// 路由偏好（第四轮）：备用段按成本/速度重排，价格上限硬过滤备用。
	PreferCheap   bool    `json:"prefer_cheap,omitempty"`
	PreferFast    bool    `json:"prefer_fast,omitempty"`
	MaxInputPrice float64 `json:"max_input_price,omitempty"`
	Currency      string  `json:"currency,omitempty"`
}

// BudgetEntry 任务/项目预算配置。
type BudgetEntry struct {
	MaxTokens int     `json:"max_tokens,omitempty"`
	MaxCost   float64 `json:"max_cost,omitempty"`
}

// LLMConfig 管理中心持久化的完整配置。
type LLMConfig struct {
	Providers   []ProviderEntry   `json:"providers"`
	Gateways    []GatewayEntry    `json:"gateways,omitempty"`
	Models      []ModelEntry      `json:"models"`
	Assignments []AssignmentEntry `json:"assignments,omitempty"`
	// 任务/项目预算（第四轮）：保留展示与统计，不再作为调用门槛。
	TaskBudget      BudgetEntry            `json:"task_budget,omitempty"`
	ProjectBudgets  map[string]BudgetEntry `json:"project_budgets,omitempty"`
	DefaultModel    string                 `json:"default_model,omitempty"`
	FallbackModel   string                 `json:"fallback_model,omitempty"`   // 全局备用模型（管理中心）
	FailoverEnabled bool                   `json:"failover_enabled,omitempty"` // 开启时分配 Fallbacks 含 FallbackModel
}

// DefaultLLMConfig 默认配置：仅当 Key 环境变量里有真实（非占位符）
// Key 时才生成 DeepSeek V4.1 Flash 默认条目；无 Key（清库/全新安装、
// 也没在模型接入里配）返回空配置，管理中心不显示用不了的默认
// deepseek/deepseek-official。价格为估算占位（PriceEstimated=true）。
func DefaultLLMConfig(getenv func(string) string) LLMConfig {
	if getenv == nil {
		getenv = os.Getenv
	}
	base := strings.TrimSpace(getenv("ARTEX_NEXT_LLM_BASE_URL"))
	if base == "" {
		base = "https://api.deepseek.com/v1"
	}
	model := strings.TrimSpace(getenv("ARTEX_NEXT_LLM_MODEL"))
	if model == "" {
		model = "deepseek-v4.1-flash"
	}
	keyEnv := strings.TrimSpace(getenv("ARTEX_NEXT_LLM_API_KEY_ENV"))
	if keyEnv == "" {
		keyEnv = "DEEPSEEK_API_KEY"
	}
	if v := strings.TrimSpace(getenv(keyEnv)); v == keyEnv || IsPlaceholderSecretValue(v) {
		return LLMConfig{Providers: []ProviderEntry{}, Gateways: []GatewayEntry{}, Models: []ModelEntry{}}
	}
	kind := strings.TrimSpace(getenv("ARTEX_NEXT_LLM_KIND"))
	if kind == "" {
		kind = "openai"
	}
	inP := envFloat(getenv, "ARTEX_NEXT_LLM_INPUT_PRICE_PER_M", 0.5)
	outP := envFloat(getenv, "ARTEX_NEXT_LLM_OUTPUT_PRICE_PER_M", 2.0)
	cfg := LLMConfig{
		Providers: []ProviderEntry{{
			Name: "deepseek", Kind: kind, BaseURL: base, APIKeyEnv: keyEnv,
			TimeoutSec: 120, MaxRetries: 2, MaxConcurrent: 4,
			Gateway: "deepseek-official", Enabled: true,
			SourceType: "official", Protocol: "openai-compatible",
		}},
		Gateways: []GatewayEntry{{
			Name: "deepseek-official", Kind: "official", BaseURL: base, Enabled: true,
		}},
		Models: []ModelEntry{{
			ID: "deepseek-v4.1-flash", Provider: "deepseek", UpstreamModel: model,
			ContextTokens: 256000, MaxOutputTokens: 8192,
			Capabilities: []string{"chat", "reasoning", "tool-use", "json"},
			// DeepSeek 官方 API 文档声明 chat/JSON 输出/工具调用；
			// 换供应商时应在管理中心按其文档改状态，未验证不得选路。
			CapabilityStates: map[string]CapabilityState{
				"chat": CapDocumented, "reasoning": CapDocumented,
				"tool-use": CapDocumented, "json": CapDocumented,
			},
			InputPricePerM: inP, OutputPricePerM: outP,
			CacheReadPricePerM: inP / 10, CacheWritePricePerM: inP,
			Currency: "CNY", PriceEstimated: true, Priority: 100, Enabled: true,
		}},
		DefaultModel: "deepseek-v4.1-flash",
	}
	for _, kind := range []AgentKind{AgentAttackSurface, AgentAdvisor, AgentStrategy,
		AgentFollowup, AgentIntranet, AgentEvidence, AgentReview, AgentReport} {
		cfg.Assignments = append(cfg.Assignments,
			AssignmentEntry{AgentKind: string(kind), ModelID: cfg.DefaultModel})
	}
	return cfg
}

func envFloat(getenv func(string) string, key string, def float64) float64 {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
			return f
		}
		warnInvalidEnvOnce(key, v, "默认价格")
	}
	return def
}

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Validate 校验配置：Key 只允许环境变量名、自定义认证头只允许 env: 引用、
// 模型/分配引用必须存在。拒绝把真实密钥写进配置落库。
func (c LLMConfig) Validate() error {
	providers := map[string]bool{}
	for _, p := range c.Providers {
		if p.Name == "" || p.BaseURL == "" {
			return errors.New("next: provider name/base_url 必填")
		}
		if providers[p.Name] {
			return fmt.Errorf("next: provider %s 重复", p.Name)
		}
		providers[p.Name] = true
		if p.Kind == "" {
			return fmt.Errorf("next: provider %s kind 必填", p.Name)
		}
		known := false
		for _, k := range RegisteredProviderKinds() {
			if k == p.Kind {
				known = true
			}
		}
		if !known {
			return fmt.Errorf("next: provider %s kind %q 不支持（未注册插件）", p.Name, p.Kind)
		}
		if p.Kind == "custom" {
			if err := p.Mapping.validate(); err != nil {
				return fmt.Errorf("next: provider %s %w", p.Name, err)
			}
		} else if p.Mapping != nil {
			if err := p.Mapping.validate(); err != nil {
				return fmt.Errorf("next: provider %s %w", p.Name, err)
			}
		}
		if p.APIKeyEnv != "" && !validSecretRef(p.APIKeyEnv) {
			return fmt.Errorf("next: provider %s api_key_env 必须是环境变量名或 keyring:NAME 引用（不得填真实 Key）", p.Name)
		}
		for k, v := range p.CustomHeaders {
			lk := strings.ToLower(k)
			if (lk == "authorization" || lk == "x-api-key" || lk == "api-key") &&
				!strings.HasPrefix(v, "env:") && !strings.HasPrefix(v, "keyring:") {
				return fmt.Errorf("next: provider %s 自定义认证头 %s 只允许 env:变量名/keyring:NAME 引用", p.Name, k)
			}
			if (strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "keyring:")) && !validSecretRef(v) {
				return fmt.Errorf("next: provider %s 请求头 %s 的密钥引用无效", p.Name, k)
			}
		}
		// 重试/并发/超时字段仅兼容保存，不在此按数值设门槛。
	}
	models := map[string]bool{}
	for _, m := range c.Models {
		if m.ID == "" || m.UpstreamModel == "" {
			return errors.New("next: model id/upstream_model 必填")
		}
		if models[m.ID] {
			return fmt.Errorf("next: model %s 重复", m.ID)
		}
		models[m.ID] = true
		if !providers[m.Provider] {
			return fmt.Errorf("next: model %s 的 provider %s 不存在", m.ID, m.Provider)
		}
		for _, price := range []float64{m.InputPricePerM, m.OutputPricePerM, m.CacheReadPricePerM, m.CacheWritePricePerM} {
			if math.IsNaN(price) || math.IsInf(price, 0) || price < 0 {
				return fmt.Errorf("next: model %s 价格必须是非负有限数字", m.ID)
			}
		}
	}
	if c.DefaultModel != "" && !models[c.DefaultModel] {
		return fmt.Errorf("next: default_model %s 不存在", c.DefaultModel)
	}
	if c.FallbackModel != "" && !models[c.FallbackModel] {
		return fmt.Errorf("next: fallback_model %s 不存在", c.FallbackModel)
	}
	gateways := map[string]bool{}
	for _, g := range c.Gateways {
		if g.Name == "" {
			return errors.New("next: gateway name 必填")
		}
		if gateways[g.Name] {
			return fmt.Errorf("next: gateway %s 重复", g.Name)
		}
		gateways[g.Name] = true
		if g.AuthEnv != "" && !validSecretRef(g.AuthEnv) {
			return fmt.Errorf("next: gateway %s auth_env 必须是环境变量名或 keyring:NAME 引用（不得填真实 Key）", g.Name)
		}
	}
	for _, a := range c.Assignments {
		if a.AgentKind == "" || !models[a.ModelID] {
			return fmt.Errorf("next: assignment %s 的模型 %s 不存在", a.AgentKind, a.ModelID)
		}
		for _, fb := range a.Fallbacks {
			if !models[fb] {
				return fmt.Errorf("next: assignment %s 的备用模型 %s 不存在", a.AgentKind, fb)
			}
		}
	}
	return nil
}

// resolveHeaders 把 env:NAME/keyring:NAME 请求头值解析为真实密钥
// （只进请求头不落日志；解析失败为空串，认证失败如实呈现）。
func resolveHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "keyring:") {
			out[k] = resolveSecretRefValue(context.Background(), v)
		} else {
			out[k] = v
		}
	}
	return out
}

// LLMStack 是由 LLMConfig 构建的生产接线：Registry+Router+Assignment。
type LLMStack struct {
	Config      LLMConfig
	Registry    *ModelRegistry
	Router      *GatewayRouter
	Assignments map[AgentKind]AssignmentEntry
	Prices      *PriceTable
	Gateways    map[string]*GatewayRuntime // GatewayEntry 生产消费（配额/审计/健康）
	Budget      *BudgetGuard               // Agent/任务/项目用量统计（永不阻断）
	// Policy enforces the operator's selected task budget at model-call time.
	// Nil keeps legacy library/test callers unbudgeted.
	Policy *ExecutionModeManager
	// TaskResolver 按任务 ID 解析任务（用来补 ProjectID 归集用量），
	// 生产接线注入 TaskManager.Get；为空时只用配置预算。
	TaskResolver func(taskID string) (*Task, error)
	Usage        *UsageTracker
}

// BuildLLMStack 按配置构建全部 Provider Adapter（带重试/并发门）与路由。
// fallback 为旧 llmpool 适配器：注册为 provider "llmpool" 的兜底模型，
// 仅在配置模型全部失败时经路由故障转移命中（优先级最低）。
func BuildLLMStack(cfg LLMConfig, usage *UsageTracker, logger *Logger, fallback Client) (*LLMStack, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	reg := NewModelRegistry()
	providers := map[string]Client{}
	gateways := map[string]string{}
	gwRuntimes := map[string]*GatewayRuntime{}
	for _, g := range cfg.Gateways {
		rt := &GatewayRuntime{Entry: g, Healthy: g.Enabled}
		// 网关不设并发配额。
		gwRuntimes[g.Name] = rt
	}
	for _, p := range cfg.Providers {
		// enabled 仅展示；所有已配置 Provider 均接入运行栈。
		to := time.Duration(p.TimeoutSec) * time.Second
		adapter, err := NewProviderClient(ProviderConfig{
			Name: p.Name, Kind: p.Kind, BaseURL: p.BaseURL, APIKeyEnv: p.APIKeyEnv,
			Timeout: to, APIPath: p.APIPath, CustomHeaders: resolveHeaders(p.CustomHeaders),
			MaxRetries: p.MaxRetries, MaxConcurrent: p.MaxConcurrent, Mapping: p.Mapping,
		})
		if err != nil {
			return nil, err
		}
		gw := p.Gateway
		if gw == "" {
			gw = p.Name
		}
		// GatewayEntry 真接线：网关 BaseURL/AuthEnv 覆盖 Provider 入口；
		// enabled 仅展示，不再阻断，请求照常记录审计/健康/用量。
		if rt, ok := gwRuntimes[gw]; ok {
			if rt.Entry.BaseURL != "" || rt.Entry.APIPath != "" || rt.Entry.AuthEnv != "" {
				ov := ProviderConfig{
					Name: p.Name, Kind: p.Kind, BaseURL: p.BaseURL, APIKeyEnv: p.APIKeyEnv,
					Timeout: to, APIPath: p.APIPath, CustomHeaders: resolveHeaders(p.CustomHeaders),
					MaxRetries: p.MaxRetries, MaxConcurrent: p.MaxConcurrent, Mapping: p.Mapping,
				}
				if rt.Entry.BaseURL != "" {
					ov.BaseURL = rt.Entry.BaseURL
				}
				if rt.Entry.APIPath != "" {
					ov.APIPath = rt.Entry.APIPath
				}
				if rt.Entry.AuthEnv != "" {
					ov.APIKeyEnv = rt.Entry.AuthEnv
				}
				a2, err := NewProviderClient(ov)
				if err != nil {
					return nil, fmt.Errorf("next: gateway %s override for provider %s: %w", rt.Entry.Name, p.Name, err)
				}
				adapter = a2
			}
			providers[p.Name] = gatewayClient{inner: adapter, gw: rt}
		} else {
			providers[p.Name] = adapter
		}
		gateways[p.Name] = gw
	}
	prices := NewPriceTable()
	for _, m := range cfg.Models {
		info := ModelInfo{
			ID: m.ID, Provider: m.Provider, UpstreamModel: m.UpstreamModel,
			ContextTokens: m.ContextTokens, InputPricePerM: m.InputPricePerM,
			OutputPricePerM: m.OutputPricePerM, CacheReadPricePerM: m.CacheReadPricePerM,
			CacheWritePricePerM: m.CacheWritePricePerM, Currency: m.Currency,
			PriceEstimated: m.PriceEstimated, Capabilities: m.Capabilities,
			CapabilityStates: m.CapabilityStates, Priority: m.Priority, Enabled: m.Enabled,
		}
		if err := reg.Register(info); err != nil {
			return nil, err
		}
		prices.Add(PriceEntry{
			Model: m.ID, InputPer1K: m.InputPricePerM / 1000,
			OutputPer1K: m.OutputPricePerM / 1000, CachedPer1K: m.CacheReadPricePerM / 1000,
			CacheWritePer1K: m.CacheWritePricePerM / 1000, Currency: m.Currency,
		})
	}
	if fallback != nil {
		providers["llmpool"] = fallback
		gateways["llmpool"] = "llmpool"
		_ = reg.Register(ModelInfo{
			ID: "llmpool-default", Provider: "llmpool", UpstreamModel: "llmpool-default",
			Capabilities: []string{"chat", "json", "reasoning"}, Priority: -100, Enabled: true,
		})
	}
	for _, m := range cfg.Models {
		if m.Gateway != "" {
			gateways[m.Provider] = m.Gateway
		}
	}
	router := NewGatewayRouter(reg, providers, usage)
	router.Logger = logger
	router.Gateways = gateways
	router.Prices = prices
	budget := NewBudgetGuard()
	for _, a := range cfg.Assignments {
		if a.BudgetTokens > 0 || a.BudgetCost > 0 {
			budget.Set(Budget{Scope: "agent:" + a.AgentKind,
				MaxTokens: a.BudgetTokens, MaxCost: a.BudgetCost, OnExceed: "pause"})
		}
	}
	for pid, b := range cfg.ProjectBudgets {
		if b.MaxTokens > 0 || b.MaxCost > 0 {
			budget.Set(Budget{Scope: "project:" + pid,
				MaxTokens: b.MaxTokens, MaxCost: b.MaxCost, OnExceed: "pause"})
		}
	}
	stack := &LLMStack{Config: cfg, Registry: reg, Router: router,
		Assignments: map[AgentKind]AssignmentEntry{}, Prices: prices,
		Gateways: gwRuntimes, Budget: budget, Usage: usage}
	for _, a := range cfg.Assignments {
		stack.Assignments[AgentKind(a.AgentKind)] = a
	}
	return stack, nil
}

// AgentClient 返回某 Agent 的统一 LLM Client：按 Assignment 选模型、
// 备用模型故障转移、用量记账（经 Router）。未分配时用默认模型。
// 返回值同时实现 StreamClient，SSE 主链路真流式（第三轮中4）。
func (s *LLMStack) AgentClient(kind AgentKind) Client {
	return agentClient{stack: s, kind: kind}
}

// agentClient Agent 主链路 Client（Complete + StreamComplete 共用
// 选路逻辑，避免两条路径漂移）。
type agentClient struct {
	stack *LLMStack
	kind  AgentKind
}

var (
	_ Client       = agentClient{}
	_ StreamClient = agentClient{}
)

func (c agentClient) route(req Request) (RouteRequest, Request, error) {
	s := c.stack
	// 任务解析：经 TaskResolver 补齐 ProjectID，用量按项目归集。
	// 预算只作统计展示，不在此设置门槛、不预检拦截。
	if req.TaskID != "" && s.TaskResolver != nil {
		if task, err := s.TaskResolver(req.TaskID); err == nil && task != nil {
			if req.ProjectID == "" {
				req.ProjectID = task.ProjectID
			}
		}
	}
	// 严格选路：首选 + Assignment 备用 +（开启故障转移时）全局备用
	// + llmpool 兜底（仅 chat 能力，json/tool-use 请求会被能力过滤，
	// 不静默丢失结构化/工具能力）。绝不发往未配置的任意模型。
	rr := RouteRequest{PreferredModel: s.Config.DefaultModel, Capabilities: RequiredCapabilities(req), Strict: true}
	if a, ok := s.Assignments[c.kind]; ok {
		rr.PreferredModel = a.ModelID
		rr.Fallbacks = append(rr.Fallbacks, a.Fallbacks...)
		rr.PreferCheap = a.PreferCheap
		rr.PreferFast = a.PreferFast
		rr.MaxInputPrice = a.MaxInputPrice
		rr.Currency = a.Currency
	}
	if s.Config.FailoverEnabled && s.Config.FallbackModel != "" &&
		s.Config.FallbackModel != rr.PreferredModel {
		rr.Fallbacks = append(rr.Fallbacks, s.Config.FallbackModel)
	}
	if _, ok := s.Registry.Get("llmpool-default"); ok {
		rr.Fallbacks = append(rr.Fallbacks, "llmpool-default")
	}
	if req.Model != "" {
		rr.PreferredModel = req.Model
	}
	if req.Purpose == "" {
		req.Purpose = string(c.kind)
	}
	return rr, req, nil
}

func (c agentClient) charge(req Request, resp Response) (cost float64, priced bool) {
	s := c.stack
	rec := UsageRecord{TaskID: req.TaskID, Purpose: req.Purpose, Model: resp.Model, Usage: resp.Usage}
	if info, ok := s.Registry.Get(resp.Model); ok {
		rec.Cost = info.Cost(resp.Usage)
		cost, priced = rec.Cost, true
	}
	if s.Budget == nil {
		return cost, priced
	}
	_ = s.Budget.Charge("agent:"+string(c.kind), rec)
	if req.TaskID != "" {
		_ = s.Budget.Charge("task:"+req.TaskID, rec)
	}
	if req.ProjectID != "" {
		_ = s.Budget.Charge("project:"+req.ProjectID, rec)
	}
	return cost, priced
}

func (c agentClient) admit(req Request) (*BudgetPermit, error) {
	if c.stack.Policy == nil || req.TaskID == "" || req.Purpose == "connection-test" {
		return nil, nil
	}
	return c.stack.Policy.BeginTaskCall(req.TaskID, EstimateNextRequestTokens(req), req.MaxTokens)
}

func settleNextPermit(permit *BudgetPermit, req Request, resp Response, cost float64, priced bool) {
	if permit == nil {
		return
	}
	fillMissingUsage(req, &resp)
	total := int64(resp.Usage.Total())
	out := int64(resp.Usage.OutputTokens)
	in := total - out
	permit.Settle(BudgetSettlement{InputTokens: in, OutputTokens: out, Cost: cost, Priced: priced, EstOutput: int64(EstimateTokens(resp.Text))})
}

// fillMissingUsage accounts for providers that omit usage entirely or report
// only one side of it. Some OpenAI-compatible relays do this; a successful call
// must not be recorded as free or as having zero input. Positive
// provider-reported fields are preserved; only omitted/zero fields are estimated.
func fillMissingUsage(req Request, resp *Response) {
	if resp.Usage.InputTokens <= 0 {
		in := EstimateNextRequestTokens(req)
		// Cache buckets are subsets of input. If a relay reports only those
		// buckets, the reconstructed input total must still cover them.
		if floor := max(resp.Usage.CachedTokens, resp.Usage.CacheWriteTokens); in < floor {
			in = floor
		}
		resp.Usage.InputTokens = in
	}
	if resp.Usage.OutputTokens <= 0 {
		out := EstimateTokens(resp.Text)
		if out == 0 && len(resp.ToolCalls) > 0 {
			out = len(resp.ToolCalls) * 16
		}
		resp.Usage.OutputTokens = out
	}
}

func (c agentClient) Complete(ctx context.Context, req Request) (Response, error) {
	rr, req, err := c.route(req)
	if err != nil {
		return Response{}, err
	}
	permit, err := c.admit(req)
	if err != nil {
		return Response{}, err
	}
	if permit != nil && permit.MaxOutput > 0 && (req.MaxTokens <= 0 || req.MaxTokens > permit.MaxOutput) {
		req.MaxTokens = permit.MaxOutput
	}
	resp, err := c.stack.Router.Complete(ctx, rr, req)
	if err != nil {
		if permit != nil {
			permit.Release()
		}
		return resp, err
	}
	cost, priced := c.charge(req, resp)
	settleNextPermit(permit, req, resp, cost, priced)
	return resp, nil
}

// StreamComplete 流式主链路：Router 流式选路→用量记账（不做预算拦截）。
func (c agentClient) StreamComplete(ctx context.Context, req Request,
	onChunk func(StreamChunk) error) error {
	rr, req, err := c.route(req)
	if err != nil {
		return err
	}
	permit, err := c.admit(req)
	if err != nil {
		return err
	}
	if permit != nil && permit.MaxOutput > 0 && (req.MaxTokens <= 0 || req.MaxTokens > permit.MaxOutput) {
		req.MaxTokens = permit.MaxOutput
	}
	resp, err := c.stack.Router.StreamComplete(ctx, rr, req, onChunk)
	if err != nil {
		if resp.Usage.Total() > 0 {
			cost, priced := c.charge(req, resp)
			settleNextPermit(permit, req, resp, cost, priced)
		} else if permit != nil {
			permit.Release()
		}
		return err
	}
	cost, priced := c.charge(req, resp)
	settleNextPermit(permit, req, resp, cost, priced)
	return nil
}

// ModelIDs 返回已启用模型 ID（排序，供管理中心展示）。
func (s *LLMStack) ModelIDs() []string {
	var out []string
	for _, m := range s.Registry.List() {
		out = append(out, m.ID)
	}
	sort.Strings(out)
	return out
}

// --- Provider 重试/并发（8.8：永久错误不无限重试） ---

// retrySleep 可注入以便测试不真实等待。
var retrySleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// completeWithRetry 在并发门内执行一次补全，瞬时错误指数退避重试。
func (a *HTTPAdapter) completeWithRetry(ctx context.Context, req Request,
	do func(context.Context) (Response, error)) (Response, error) {
	if a.sem != nil {
		select {
		case a.sem <- struct{}{}:
			defer func() { <-a.sem }()
		case <-ctx.Done():
			return Response{}, ctx.Err()
		}
	}
	maxRetries := a.cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// Cap before shifting: large retry budgets must not overflow the
			// duration into a negative/zero value and turn backoff into a hot loop.
			backoff := 5 * time.Second
			if attempt <= 5 {
				backoff = time.Duration(1<<uint(attempt-1)) * 200 * time.Millisecond
			}
			if err := retrySleep(ctx, backoff); err != nil {
				return Response{}, err
			}
		}
		resp, err := do(ctx)
		if err == nil {
			resp.RetryCount = attempt
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil || !Retryable(ClassifyError(err)) {
			return Response{}, err
		}
	}
	return Response{}, lastErr
}
