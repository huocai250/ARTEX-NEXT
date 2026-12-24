package next

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ModelInfo 是 Model Registry 中的一条模型记录。
type ModelInfo struct {
	ID            string // 注册表 ID，如 gpt-main / claude-advisor
	Provider      string // 所属 provider 名
	UpstreamModel string // 发给上游的模型名
	ContextTokens int
	// 单价（每百万 token），用于成本统计与路由；PriceEstimated 时为估算。
	InputPricePerM      float64
	OutputPricePerM     float64
	CacheReadPricePerM  float64
	CacheWritePricePerM float64
	Currency            string
	PriceEstimated      bool
	Capabilities        []string // chat / reasoning / vision / tool-use 等
	CapabilityStates    map[string]CapabilityState
	Priority            int // 越大越优先
	Enabled             bool
}

// HasCapability 能力判定（8.9）：能力表中有且状态不是
// UNVERIFIED/UNSUPPORTED 才算支持；未验证能力不得当作已支持参与选路。
// 无状态记录时按能力表声明（管理中心录入即声明）。
func (m ModelInfo) HasCapability(c string) bool {
	if st, ok := m.CapabilityStates[c]; ok &&
		(st == CapUnverified || st == CapUnsupported) {
		return false
	}
	for _, x := range m.Capabilities {
		if x == c {
			return true
		}
	}
	return false
}

// InferCapability 从请求形态推导首要能力需求（兼容入口）。
// 能力门全查用 RequiredCapabilities（第六轮中2）。
func InferCapability(req Request) string {
	if caps := RequiredCapabilities(req); len(caps) > 0 {
		return caps[0]
	}
	return ""
}

// RequiredCapabilities 请求需要的全部能力（第六轮中2）：显式
// Capability 与请求形态推导（工具/音频/图片/结构化输出）取并集，
// 选路与插件门必须全查，不得只查一项放行其余静默丢失。
func RequiredCapabilities(req Request) []string {
	seen := map[string]bool{}
	var out []string
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	add(req.Capability)
	if len(req.Tools) > 0 {
		add("tool-use")
	}
	if len(req.Audios) > 0 {
		add("audio")
	}
	if len(req.Images) > 0 {
		add("vision")
	}
	if req.ResponseFormat != "" {
		add("json")
	}
	return out
}

// Cost 计算一次用量的成本（缓存读写分开计价，缓存价为 0 时按输入价）。
func (m ModelInfo) Cost(u Usage) float64 {
	cached := u.CachedTokens
	if cached > u.InputTokens {
		cached = u.InputTokens
	}
	if cached < 0 {
		cached = 0
	}
	write := u.CacheWriteTokens
	if write > u.InputTokens-cached {
		write = u.InputTokens - cached
	}
	if write < 0 {
		write = 0
	}
	plain := u.InputTokens - cached - write
	cacheRead := m.CacheReadPricePerM
	if cacheRead == 0 {
		cacheRead = m.InputPricePerM
	}
	cacheWrite := m.CacheWritePricePerM
	if cacheWrite == 0 {
		cacheWrite = m.InputPricePerM
	}
	return (float64(plain)*m.InputPricePerM + float64(cached)*cacheRead +
		float64(write)*cacheWrite + float64(u.OutputTokens)*m.OutputPricePerM) / 1e6
}

// ModelRegistry 管理模型目录，线程安全。
type ModelRegistry struct {
	mu     sync.RWMutex
	models map[string]ModelInfo
}

func NewModelRegistry() *ModelRegistry { return &ModelRegistry{models: map[string]ModelInfo{}} }

func (r *ModelRegistry) Register(m ModelInfo) error {
	if m.ID == "" || m.Provider == "" || m.UpstreamModel == "" {
		return errors.New("next: model id/provider/upstream_model 必填")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.models[m.ID] = m
	return nil
}

func (r *ModelRegistry) Get(id string) (ModelInfo, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.models[id]
	return m, ok
}

func (r *ModelRegistry) List() []ModelInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ModelInfo, 0, len(r.models))
	for _, m := range r.models {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Remove 删除模型（管理中心删模型）。
func (r *ModelRegistry) Remove(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.models[id]; !ok {
		return false
	}
	delete(r.models, id)
	return true
}

// SetEnabled 启用/禁用模型。
func (r *ModelRegistry) SetEnabled(id string, enabled bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.models[id]
	if !ok {
		return false
	}
	m.Enabled = enabled
	r.models[id] = m
	return true
}

// RouteRequest 描述一次路由需求。
type RouteRequest struct {
	PreferredModel string   // 指定模型（可空）
	Capability     string   // 需要的能力（可空，兼容单项）
	Capabilities   []string // 需要的全部能力（第六轮中2，全查）
	MinContext     int      // 最小上下文窗口
	Exclude        []string // 排除的模型 ID（故障转移时累积）
	Fallbacks      []string // Assignment 备用模型（按序排在首选之后）
	// Strict 严格选路（生产 AgentClient 恒开）：候选只含首选+Fallbacks，
	// 故障转移绝不发往未配置的任意模型（第二轮修复 H6）。
	Strict bool
	// 成本/速度路由（第四轮中低）：MaxInputPrice/Currency 硬过滤；
	// PreferCheap/PreferFast 只重排备用段，首选恒第一、Strict 集不变。
	MaxInputPrice float64
	Currency      string
	PreferCheap   bool
	PreferFast    bool
}

// GatewayRouter 在多 provider/网关间选路并做故障转移。
// 复用思路与旧 llmpool 一致：仅在未产出内容时切换（本层为非流式，天然满足）。
type GatewayRouter struct {
	registry  *ModelRegistry
	providers map[string]Client
	usage     *UsageTracker
	mu        sync.Mutex
	cooldown  map[string]time.Time     // 模型 ID -> 熔断到期
	latency   map[string]time.Duration // 模型 ID -> EWMA 延迟（PreferFast）
	Cooldown  time.Duration
	Logger    *Logger           // LLM 请求日志（脱敏）
	Gateways  map[string]string // provider -> gateway 名（9.2 记账）
	Prices    *PriceTable       // 生效时间价格表（优先于模型静态价）
}

func NewGatewayRouter(reg *ModelRegistry, providers map[string]Client, usage *UsageTracker) *GatewayRouter {
	return &GatewayRouter{registry: reg, providers: providers, usage: usage,
		cooldown: map[string]time.Time{}, latency: map[string]time.Duration{}, Cooldown: time.Minute}
}

// Candidates 返回按优先级排序的可用模型。
func (g *GatewayRouter) Candidates(rr RouteRequest) []ModelInfo {
	excl := map[string]bool{}
	for _, e := range rr.Exclude {
		excl[e] = true
	}
	g.mu.Lock()
	now := time.Now()
	cool := map[string]bool{}
	for id, until := range g.cooldown {
		if now.Before(until) {
			cool[id] = true
		}
	}
	g.mu.Unlock()
	allowed := map[string]bool{}
	if rr.Strict {
		if rr.PreferredModel != "" {
			allowed[rr.PreferredModel] = true
		}
		for _, fb := range rr.Fallbacks {
			allowed[fb] = true
		}
	}
	var out []ModelInfo
	for _, m := range g.registry.List() {
		if rr.Strict && !allowed[m.ID] {
			continue
		}
		if !m.Enabled || excl[m.ID] || cool[m.ID] {
			continue
		}
		if _, ok := g.providers[m.Provider]; !ok {
			continue
		}
		if !modelHasAllCapabilities(m, rr.Capability, rr.Capabilities) {
			continue
		}
		if rr.MinContext > 0 && m.ContextTokens > 0 && m.ContextTokens < rr.MinContext {
			continue
		}
		if rr.MaxInputPrice > 0 && m.InputPricePerM > rr.MaxInputPrice &&
			m.ID != rr.PreferredModel {
			continue // 价格上限过滤备用；首选是用户显式配置不静默丢弃
		}
		if rr.Currency != "" && m.Currency != "" &&
			!strings.EqualFold(m.Currency, rr.Currency) && m.ID != rr.PreferredModel {
			continue
		}
		out = append(out, m)
	}
	rank := func(id string) int {
		if id == rr.PreferredModel && rr.PreferredModel != "" {
			return 0
		}
		for i, fb := range rr.Fallbacks {
			if id == fb {
				return 1 + i
			}
		}
		return 1000
	}
	g.mu.Lock()
	lat := make(map[string]time.Duration, len(g.latency))
	for k, v := range g.latency {
		lat[k] = v
	}
	g.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := rank(out[i].ID), rank(out[j].ID)
		if ri == 0 || rj == 0 {
			return ri < rj // 首选恒第一
		}
		if rr.PreferCheap && out[i].InputPricePerM != out[j].InputPricePerM {
			return out[i].InputPricePerM < out[j].InputPricePerM
		}
		if rr.PreferFast {
			li, lj := lat[out[i].ID], lat[out[j].ID]
			if li != 0 && lj != 0 && li != lj {
				return li < lj
			}
			if (li == 0) != (lj == 0) {
				return li != 0 // 有实测延迟者优先于未知
			}
		}
		if ri != rj {
			return ri < rj
		}
		return out[i].Priority > out[j].Priority
	})
	return out
}

// Complete 选路执行，失败自动切下一个候选；成功与失败都记账+日志。
func (g *GatewayRouter) Complete(ctx context.Context, rr RouteRequest, req Request) (Response, error) {
	rr.Capabilities = mergeCapabilities(rr.Capability, rr.Capabilities, RequiredCapabilities(req))
	cands := g.Candidates(rr)
	if len(cands) == 0 {
		if len(rr.Capabilities) > 0 {
			return Response{}, fmt.Errorf("next: 无满足能力 %v 的可用模型（首选/备用均不具备或已熔断，拒绝静默降级）", rr.Capabilities)
		}
		return Response{}, errors.New("next: 无可用模型（检查注册表/provider/熔断）")
	}
	var lastErr error
	for _, m := range cands {
		r := req
		r.Model = m.UpstreamModel
		start := time.Now()
		resp, err := g.providers[m.Provider].Complete(ctx, r)
		dur := time.Since(start)
		g.recordLatency(m.ID, dur)
		gw := g.Gateways[m.Provider]
		if gw == "" {
			gw = m.Provider
		}
		if err != nil {
			lastErr = err
			kind := ClassifyError(err)
			if g.usage != nil {
				g.usage.Record(UsageRecord{
					TaskID: req.TaskID, Purpose: req.Purpose, Agent: req.Purpose,
					Model: m.ID, Provider: m.Provider, Gateway: gw,
					Duration: dur, Status: "error:" + string(kind), At: time.Now(),
				})
			}
			if g.Logger != nil {
				g.Logger.WithCategory(LogLLM).Warn(ctx, "llm request failed",
					"provider", m.Provider, "gateway", gw, "model", m.ID,
					"purpose", req.Purpose, "error_kind", string(kind),
					"error", Redact(err.Error()))
			}
			// 仅瞬时错误熔断；认证/模型不存在是配置问题，修好即可用。
			if kind == ErrKindRateLimit || kind == ErrKindUnavailable || kind == ErrKindTimeout {
				g.mu.Lock()
				g.cooldown[m.ID] = time.Now().Add(g.Cooldown)
				g.mu.Unlock()
			}
			if ctx.Err() != nil {
				return Response{}, ctx.Err()
			}
			continue
		}
		resp.Model = m.ID
		resp.Provider = m.Provider
		cost := m.Cost(resp.Usage)
		if g.Prices != nil {
			if c, ok := g.Prices.CostAtKnown(m.ID, resp.Usage, time.Now()); ok {
				cost = c
			}
		}
		if g.usage != nil {
			g.usage.Record(UsageRecord{
				TaskID: req.TaskID, Purpose: req.Purpose, Agent: req.Purpose,
				Model: m.ID, Provider: m.Provider, Gateway: gw,
				Usage: resp.Usage, Cost: cost, Duration: dur,
				RetryCount: resp.RetryCount, Status: "ok", At: time.Now(),
			})
		}
		if g.Logger != nil {
			g.Logger.WithCategory(LogLLM).Info(ctx, "llm request ok",
				"provider", m.Provider, "gateway", gw, "model", m.ID,
				"purpose", req.Purpose, "input_tokens", resp.Usage.InputTokens,
				"output_tokens", resp.Usage.OutputTokens, "cost", cost)
		}
		return resp, nil
	}
	return Response{}, fmt.Errorf("next: 全部候选模型失败: %w", lastErr)
}

// recordLatency EWMA 记录模型延迟（PreferFast 路由依据）。
func (g *GatewayRouter) recordLatency(modelID string, dur time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.latency == nil {
		g.latency = map[string]time.Duration{}
	}
	if old, ok := g.latency[modelID]; ok {
		g.latency[modelID] = (old*3 + dur) / 4
	} else {
		g.latency[modelID] = dur
	}
}

// Latency 返回模型 EWMA 延迟（0=无实测）。
func (g *GatewayRouter) Latency(modelID string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.latency[modelID]
}

// mergeCapabilities 能力并集（去重保序）。
func mergeCapabilities(single string, lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	add(single)
	for _, list := range lists {
		for _, c := range list {
			add(c)
		}
	}
	return out
}

// modelHasAllCapabilities 模型是否具备全部所需能力（全查）。
func modelHasAllCapabilities(m ModelInfo, single string, caps []string) bool {
	for _, c := range mergeCapabilities(single, caps) {
		if !m.HasCapability(c) {
			return false
		}
	}
	return true
}
