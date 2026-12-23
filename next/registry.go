package next

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// ModelInfo 是 Model Registry 中的一条模型记录。
type ModelInfo struct {
	ID            string // 注册表 ID，如 gpt-main / claude-advisor
	Provider      string // 所属 provider 名
	UpstreamModel string // 发给上游的模型名
	ContextTokens int
	// 单价（每百万 token，货币单位由部署方约定），用于成本统计与路由。
	InputPricePerM  float64
	OutputPricePerM float64
	Capabilities    []string // chat / reasoning / vision / tool-use 等
	Priority        int      // 越大越优先
	Enabled         bool
}

func (m ModelInfo) HasCapability(c string) bool {
	for _, x := range m.Capabilities {
		if x == c {
			return true
		}
	}
	return false
}

// Cost 计算一次用量的成本。
func (m ModelInfo) Cost(u Usage) float64 {
	return float64(u.InputTokens)/1e6*m.InputPricePerM + float64(u.OutputTokens)/1e6*m.OutputPricePerM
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

// RouteRequest 描述一次路由需求。
type RouteRequest struct {
	PreferredModel string   // 指定模型（可空）
	Capability     string   // 需要的能力（可空）
	MinContext     int      // 最小上下文窗口
	Exclude        []string // 排除的模型 ID（故障转移时累积）
}

// GatewayRouter 在多 provider/网关间选路并做故障转移。
// 复用思路与旧 llmpool 一致：仅在未产出内容时切换（本层为非流式，天然满足）。
type GatewayRouter struct {
	registry  *ModelRegistry
	providers map[string]Client
	usage     *UsageTracker
	mu        sync.Mutex
	cooldown  map[string]time.Time // 模型 ID -> 熔断到期
	Cooldown  time.Duration
}

func NewGatewayRouter(reg *ModelRegistry, providers map[string]Client, usage *UsageTracker) *GatewayRouter {
	return &GatewayRouter{registry: reg, providers: providers, usage: usage, cooldown: map[string]time.Time{}, Cooldown: time.Minute}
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
	var out []ModelInfo
	for _, m := range g.registry.List() {
		if !m.Enabled || excl[m.ID] || cool[m.ID] {
			continue
		}
		if _, ok := g.providers[m.Provider]; !ok {
			continue
		}
		if rr.Capability != "" && !m.HasCapability(rr.Capability) {
			continue
		}
		if rr.MinContext > 0 && m.ContextTokens > 0 && m.ContextTokens < rr.MinContext {
			continue
		}
		out = append(out, m)
	}
	if rr.PreferredModel != "" {
		sort.SliceStable(out, func(i, j int) bool { return out[i].ID == rr.PreferredModel && out[j].ID != rr.PreferredModel })
	}
	return out
}

// Complete 选路执行，失败自动切下一个候选；成功记账。
func (g *GatewayRouter) Complete(ctx context.Context, rr RouteRequest, req Request) (Response, error) {
	cands := g.Candidates(rr)
	if len(cands) == 0 {
		return Response{}, errors.New("next: 无可用模型（检查注册表/provider/熔断）")
	}
	var lastErr error
	for _, m := range cands {
		r := req
		r.Model = m.UpstreamModel
		resp, err := g.providers[m.Provider].Complete(ctx, r)
		if err != nil {
			lastErr = err
			g.mu.Lock()
			g.cooldown[m.ID] = time.Now().Add(g.Cooldown)
			g.mu.Unlock()
			continue
		}
		resp.Model = m.ID
		resp.Provider = m.Provider
		if g.usage != nil {
			g.usage.Record(UsageRecord{
				TaskID: req.TaskID, Purpose: req.Purpose, Model: m.ID, Provider: m.Provider,
				Usage: resp.Usage, Cost: m.Cost(resp.Usage), At: time.Now(),
			})
		}
		return resp, nil
	}
	return Response{}, fmt.Errorf("next: 全部候选模型失败: %w", lastErr)
}
