// LLM 管理中心后端 API（V4.0 第九章）：配置持久化 + 真实连接测试 +
// 用量/成本查询。作者：火柴(huocai250)，AGPL-3.0。
// Key 只存环境变量名；保存配置后经 OnChange 热重建 Registry/Router。
package next

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// LLMConfigStore 配置持久化接口（PG 实现见 pgstore.go）。
type LLMConfigStore interface {
	LoadLLMConfig(ctx context.Context) (LLMConfig, bool, error)
	SaveLLMConfig(ctx context.Context, cfg LLMConfig) error
}

// MemoryLLMConfigStore 无 PG 时的内存配置存储（明确标注不持久）。
type MemoryLLMConfigStore struct {
	mu  sync.Mutex
	cfg LLMConfig
	set bool
}

func (m *MemoryLLMConfigStore) LoadLLMConfig(ctx context.Context) (LLMConfig, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg, m.set, nil
}
func (m *MemoryLLMConfigStore) SaveLLMConfig(ctx context.Context, cfg LLMConfig) error {
	m.mu.Lock()
	m.cfg, m.set = cfg, true
	m.mu.Unlock()
	return nil
}

// LLMAdminAPI 管理中心 API。Stack 可热替换（mu 保护）。
type LLMAdminAPI struct {
	mu       sync.RWMutex
	Stack    *LLMStack
	Store    LLMConfigStore
	Usage    *UsageTracker
	Logger   *Logger
	Fallback Client // 旧 llmpool 兜底，重建时保留
	// OnChange 配置保存并重建成功后回调（server 更新各 Agent 的 Client）。
	OnChange func(*LLMStack)
	// OnSave 用户经管理中心保存配置后回调（server 双向同步回模型接入）。
	// 程序化 ReplaceConfig 不触发，避免同步回环。
	OnSave func(LLMConfig)
	// OnGet 读取配置前回调（server 先把模型接入激活状态镜像进来，
	// 保证管理中心默认模型与模型接入激活配置一致，不显示旧状态）。
	OnGet func()
}

func (api *LLMAdminAPI) CurrentStack() *LLMStack {
	api.mu.RLock()
	defer api.mu.RUnlock()
	return api.Stack
}

func (api *LLMAdminAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	api.Register(mux)
	return mux
}

func (api *LLMAdminAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/next/llm/config", api.getConfig)
	mux.HandleFunc("PUT /api/next/llm/config", api.putConfig)
	mux.HandleFunc("POST /api/next/llm/test", api.testConnection)
	mux.HandleFunc("GET /api/next/llm/usage", api.usage)
	mux.HandleFunc("GET /api/next/llm/models", api.models)
}

func (api *LLMAdminAPI) getConfig(w http.ResponseWriter, r *http.Request) {
	if api.OnGet != nil {
		api.OnGet() // 先同步模型接入激活状态，再返回，避免默认模型显示旧值
	}
	stack := api.CurrentStack()
	if stack == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "LLM 未接线")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config": stack.Config, "models": stack.ModelIDs(),
	})
}

func (api *LLMAdminAPI) putConfig(w http.ResponseWriter, r *http.Request) {
	var cfg LLMConfig
	if !decodeJSON(w, r, &cfg, 1<<20) {
		return
	}
	if err := cfg.Validate(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	stack, err := BuildLLMStack(cfg, api.Usage, api.Logger, api.Fallback)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if api.Store != nil {
		if err := api.Store.SaveLLMConfig(r.Context(), cfg); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "internal", "配置落库失败: "+err.Error())
			return
		}
	}
	api.mu.Lock()
	api.Stack = stack
	api.mu.Unlock()
	if api.OnChange != nil {
		api.OnChange(stack)
	}
	if api.OnSave != nil {
		api.OnSave(cfg)
	}
	if api.Logger != nil {
		api.Logger.WithCategory(LogSystem).Info(r.Context(), "llm config updated",
			"providers", len(cfg.Providers), "models", len(cfg.Models))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": stack.ModelIDs()})
}

type llmTestRequest struct {
	Provider string     `json:"provider,omitempty"` // 已配置 provider 名
	Model    string     `json:"model,omitempty"`    // 模型 ID 或上游名
	Config   *LLMConfig `json:"config,omitempty"`   // 临时配置（不落库）测试
	// Mode quick（默认，含空值）：只发一次最小 completion 测真实
	// 延迟；detailed：逐项探活串行多请求（延迟为逐项之和，曾达
	// 45s），仅显式要求时跑。前端默认 quick。
	Mode string `json:"mode,omitempty"`
}

// testConnection 真实连接测试：默认 quick 只发一次最小 completion
// 测真实延迟（超时 30s）；mode=detailed 才逐项探活（超时 90s，
// latency_ms 为逐项之和）。失败显示实际原因不伪造成功。
func (api *LLMAdminAPI) testConnection(w http.ResponseWriter, r *http.Request) {
	var req llmTestRequest
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "quick"
	}
	if mode != "quick" && mode != "detailed" {
		writeAPIError(w, http.StatusBadRequest, "bad_request",
			"mode 只支持 quick（默认）或 detailed")
		return
	}
	stack := api.CurrentStack()
	if req.Config != nil {
		// 临时配置密钥引用白名单（第三轮 H1）：api_key_env/env:/keyring:
		// 头与网关 auth_env 只能引用已配置 Provider/Gateway 已引用的
		// 变量名，且携带密钥的临时 Provider/Gateway 的 origin 必须与
		// 已配置同密钥引用的 origin 一致——防把服务器上的真实 Key
		// 发往任意 URL（密钥外送 SSRF）。无密钥的临时配置（本地网关
		// 测试）不受此限；新密钥先经 PUT /llm/config 保存再测试。
		if err := validateTempConfigSecrets(stack, *req.Config); err != nil {
			writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		built, err := BuildLLMStack(*req.Config, nil, api.Logger, nil)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		stack = built
	}
	if stack == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "LLM 未接线")
		return
	}
	// 选模型：指定模型 > 指定 provider 的首个模型 > 默认模型。
	modelID := req.Model
	if modelID == "" && req.Provider != "" {
		for _, m := range stack.Config.Models {
			if m.Provider == req.Provider && m.Enabled {
				modelID = m.ID
				break
			}
		}
	}
	if modelID == "" {
		modelID = stack.Config.DefaultModel
	}
	timeout := 30 * time.Second // quick 单请求
	if mode == "detailed" {
		timeout = 90 * time.Second // 逐项串行多请求
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	// 逐项测试直连指定 Provider（不经故障转移掩盖故障，8.10）。
	var prov ProviderEntry
	var model ModelEntry
	for _, m := range stack.Config.Models {
		if m.ID == modelID {
			model = m
		}
	}
	for _, p := range stack.Config.Providers {
		if p.Name == model.Provider || (req.Provider != "" && p.Name == req.Provider) {
			prov = p
		}
	}
	if model.ID == "" {
		model = ModelEntry{ID: modelID, UpstreamModel: modelID}
	}
	// 与生产路径一致：应用网关覆盖（BaseURL/APIPath/AuthEnv），
	// 测试结果才代表真实请求路径（第四轮中低）。
	prov, gatewayName := applyGatewayOverride(stack.Config, prov, model)
	var detailed DetailedConnectionTest
	latencyMS := int64(0)
	if mode == "detailed" {
		detailed = TestProviderDetailed(ctx, prov, model, nil)
		latencyMS = totalLatencyMS(detailed.Items) // 旧口径：逐项之和
	} else {
		detailed = TestProviderQuick(ctx, prov, model, nil)
		latencyMS = detailed.LatencyMS // 单次 completion 真实延迟
	}
	result := map[string]any{
		"provider": prov.Name, "model": modelID, "ok": detailed.OK,
		"mode":  mode,
		"items": detailed.Items, "usage": detailed.Usage, "latency_ms": latencyMS,
		"gateway": gatewayName, "effective_origin": urlOrigin(prov.BaseURL),
	}
	if detailed.Error != "" {
		result["error"] = detailed.Error
		result["error_kind"] = string(detailed.Kind)
	}
	writeJSON(w, http.StatusOK, result)
}
func (api *LLMAdminAPI) usage(w http.ResponseWriter, r *http.Request) {
	if api.Usage == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "用量统计未接线")
		return
	}
	sum := api.Usage.Summary(r.URL.Query().Get("task_id"))
	writeJSON(w, http.StatusOK, sum)
}

func (api *LLMAdminAPI) models(w http.ResponseWriter, r *http.Request) {
	stack := api.CurrentStack()
	if stack == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "LLM 未接线")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"models": stack.Registry.List(), "assignments": stack.Config.Assignments,
		"default_model": stack.Config.DefaultModel,
	})
}

// secretRefOrigins 收集配置中每个密钥引用（归一 env:NAME/keyring:NAME）
// 被允许发送到的 origin 集合（scheme://host）。
func secretRefOrigins(cfg LLMConfig) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(ref, baseURL string) {
		c := canonicalSecretRef(ref)
		if c == "" {
			return
		}
		if out[c] == nil {
			out[c] = map[string]bool{}
		}
		if o := urlOrigin(baseURL); o != "" {
			out[c][o] = true
		}
	}
	for _, g := range cfg.Gateways {
		add(g.AuthEnv, g.BaseURL)
	}
	for _, p := range cfg.Providers {
		add(p.APIKeyEnv, p.BaseURL)
		// 网关 auth 密钥实际发往其下 Provider 的入口，一并绑定。
		for _, g := range cfg.Gateways {
			if p.Gateway == g.Name {
				add(g.AuthEnv, p.BaseURL)
			}
		}
		for _, v := range p.CustomHeaders {
			if strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "keyring:") {
				add(v, p.BaseURL)
			}
		}
	}
	return out
}

func urlOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// validateTempConfigSecrets 临时配置密钥引用白名单+origin 绑定校验。
// current 为空（未接线）时任何带密钥引用的临时配置都拒绝。
func validateTempConfigSecrets(current *LLMStack, temp LLMConfig) error {
	var allowed map[string]map[string]bool
	if current != nil {
		allowed = secretRefOrigins(current.Config)
	}
	check := func(ref, baseURL, where string) error {
		c := canonicalSecretRef(ref)
		if c == "" {
			return nil
		}
		origins, ok := allowed[c]
		if !ok {
			return fmt.Errorf("next: 临时配置 %s 引用的密钥 %s 不在已配置 Provider 引用白名单内（先保存配置再测试，防密钥外送）", where, c)
		}
		if o := urlOrigin(baseURL); o == "" || !origins[o] {
			return fmt.Errorf("next: 临时配置 %s 携带密钥 %s 但目标 %s 与已配置 origin 不一致，拒绝发送（防密钥外送 SSRF）", where, c, baseURL)
		}
		return nil
	}
	for _, p := range temp.Providers {
		if err := check(p.APIKeyEnv, p.BaseURL, "provider "+p.Name+" api_key_env"); err != nil {
			return err
		}
		for k, v := range p.CustomHeaders {
			if strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "keyring:") {
				if err := check(v, p.BaseURL, "provider "+p.Name+" 请求头 "+k); err != nil {
					return err
				}
			}
		}
	}
	for _, g := range temp.Gateways {
		if canonicalSecretRef(g.AuthEnv) == "" {
			continue
		}
		// 网关密钥的实际发送目标：网关自身 BaseURL，或其下临时 Provider。
		targets := []string{g.BaseURL}
		for _, p := range temp.Providers {
			if p.Gateway == g.Name {
				targets = append(targets, p.BaseURL)
			}
		}
		ok := false
		var lastErr error
		for _, t := range targets {
			if t == "" {
				continue
			}
			if err := check(g.AuthEnv, t, "gateway "+g.Name+" auth_env"); err == nil {
				ok = true
				break
			} else {
				lastErr = err
			}
		}
		if !ok {
			if lastErr != nil {
				return lastErr
			}
			return fmt.Errorf("next: 临时配置 gateway %s auth_env 无可校验目标，拒绝", g.Name)
		}
	}
	return nil
}

// applyGatewayOverride 按 BuildLLMStack 同口径应用网关覆盖：
// 网关名取 model.Gateway 或 provider.Gateway；停用网关不覆盖。
func applyGatewayOverride(cfg LLMConfig, prov ProviderEntry, model ModelEntry) (ProviderEntry, string) {
	// 与 BuildLLMStack 一致：只有 provider.Gateway 触发入口覆盖，
	// model.Gateway 只是记账标签。
	gwName := prov.Gateway
	if gwName == "" {
		return prov, ""
	}
	for _, g := range cfg.Gateways {
		if g.Name != gwName || !g.Enabled {
			continue
		}
		if g.BaseURL != "" {
			prov.BaseURL = g.BaseURL
		}
		if g.APIPath != "" {
			prov.APIPath = g.APIPath
		}
		if g.AuthEnv != "" {
			prov.APIKeyEnv = g.AuthEnv
		}
		return prov, gwName
	}
	return prov, gwName
}

// ReplaceConfig 程序化替换配置（模型接入→NEXT 同步用）：校验、重建、
// 落库、热替换并回调 OnChange；不触发 OnSave，避免双向同步回环。
func (api *LLMAdminAPI) ReplaceConfig(ctx context.Context, cfg LLMConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	stack, err := BuildLLMStack(cfg, api.Usage, api.Logger, api.Fallback)
	if err != nil {
		return err
	}
	if api.Store != nil {
		if err := api.Store.SaveLLMConfig(ctx, cfg); err != nil {
			return err
		}
	}
	api.mu.Lock()
	api.Stack = stack
	api.mu.Unlock()
	if api.OnChange != nil {
		api.OnChange(stack)
	}
	return nil
}

// totalLatencyMS 连接测试总延迟（逐项延迟之和，前端显示用）。
func totalLatencyMS(items []ConnectionTestItem) int64 {
	var sum int64
	for _, it := range items {
		sum += it.LatencyMS
	}
	return sum
}
