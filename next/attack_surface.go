// AI 自动攻击面（Phase 3）。作者：火柴(huocai250)
// 参考项目：ARTEX-Pro agent/autoassist.go（原型：前5资产GET拼上下文、≤2轮、不回写）；
// 本实现按 V4.0 §4.1 重写：全资产去重、证据锚定、资产回写、配额落库接口、独立 API。
// 安全：只分析授权范围内资产，空 Scope 全拒；不发真实扫描/攻击请求，
// 网络探测为可注入接口 Probe，默认 nil（不探测），测试用 mock。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// AssetKind 资产种类（V4.0 §4.1）。
type AssetKind string

const (
	AssetDomain    AssetKind = "domain"
	AssetSubdomain AssetKind = "subdomain"
	AssetIP        AssetKind = "ip"
	AssetPort      AssetKind = "port"
	AssetWeb       AssetKind = "web"
	AssetAPI       AssetKind = "api"
	AssetFile      AssetKind = "exposed-file"
	AssetLogin     AssetKind = "login-entry"
)

// Asset 是攻击面分析的输入资产。Evidence 为证据引用（发现来源/记录 ID），必填。
type Asset struct {
	ID       string            `json:"id"`
	Kind     AssetKind         `json:"kind"`
	Target   string            `json:"target"`          // host / URL / host:port
	Attrs    map[string]string `json:"attrs,omitempty"` // 技术栈/指纹/HTTP 头/认证机制等
	Evidence string            `json:"evidence"`
}

// Confidence 区分真实/疑似/信息不足/误报（V4.0 §4.1 强制）。
type Confidence string

const (
	ConfConfirmed    Confidence = "confirmed"
	ConfSuspected    Confidence = "suspected"
	ConfInsufficient Confidence = "insufficient"
	ConfFalsePos     Confidence = "false-positive"
)

// SurfaceEntry 是一条攻击面条目，必须锚定输入资产证据。
type SurfaceEntry struct {
	ID          string     `json:"id"`
	AssetID     string     `json:"asset_id"`
	Target      string     `json:"target,omitempty"` // 资产目标（策略编排/工具执行用）
	Category    string     `json:"category"`         // web/api/auth/exposure/tech/vuln-lead/relation
	Title       string     `json:"title"`
	Severity    string     `json:"severity"` // critical/high/medium/low/info
	Confidence  Confidence `json:"confidence"`
	EvidenceRef string     `json:"evidence_ref"`
	Rationale   string     `json:"rationale"`
	Priority    int        `json:"priority"` // 越小越优先
}

// ProbeFunc 是可注入的网络探测接口。实现方必须自行遵守授权范围；
// 本包调用前已做 Scope 校验。默认不配置 = 不探测。
type ProbeFunc func(ctx context.Context, asset Asset) (map[string]string, error)

// SurfaceStore 资产回写与历史持久化接口（落库由上层实现，见 migrations/0002）。
type SurfaceStore interface {
	SaveEntries(ctx context.Context, taskID string, entries []SurfaceEntry) error
	SaveHistory(ctx context.Context, taskID string, assets []Asset, at time.Time) error
}

// QuotaStore 配额落库接口（解决 Pro 配额只在内存的问题）。
type QuotaStore interface {
	// Consume 原子消耗一次配额，超限返回 ErrQuotaExceeded。
	Consume(ctx context.Context, taskID string, kind AgentKind, limit int) (used int, err error)
}

var ErrQuotaExceeded = errors.New("next: 子系统配额超限")

// ErrSystemDisabled 三大 AI 子系统被开关关闭（POST /api/next/systems/{id}/toggle）。
var ErrSystemDisabled = errors.New("next: 子系统已被开关关闭")

// AttackSurface 是 AI 自动攻击面分析器。
type AttackSurface struct {
	LLM        Client // 可空：为空或调用失败时降级为规则分析
	Model      string
	Probe      ProbeFunc // 可空
	Store      SurfaceStore
	Quota      QuotaStore
	QuotaLimit int            // 每任务攻击面运行次数上限，<=0 不限（仍记录）
	MaxAssets  int            // 单轮资产上限，默认 200
	Prompts    *PromptManager // 模板优先（attack_surface.md），空用兜底
	Logger     *Logger
	// ProbeEnabled/ProbeRate/ProbeConcurrent：探测接线门控（默认关，
	// 授权范围+限速+并发上限经 DiscoverAssets 强制，见 probe.go）。
	ProbeEnabled    bool
	ProbeRate       int
	ProbeConcurrent int
	disabled        atomic.Bool // 三大 AI 开关（零值=开启，兼容既有构造）
	probeOn         atomic.Bool // 六项开关 UI（第九轮 M2 五项默认开）：探测运行时开关
	probeSet        atomic.Bool // probeOn 是否已被 UI/接线显式设置
}

// SetProbeEnabled 探测运行时开关（六项开关之一（默认开），UI 可切换；
// 开启后仍经 DiscoverAssets 范围/限速门控）。
func (a *AttackSurface) SetProbeEnabled(on bool) {
	a.probeOn.Store(on)
	a.probeSet.Store(true)
}

// IsProbeEnabled 探测当前状态（显式设置优先于构造字段）。
func (a *AttackSurface) IsProbeEnabled() bool {
	if a.probeSet.Load() {
		return a.probeOn.Load()
	}
	return a.ProbeEnabled
}

// SetEnabled 三大 AI 开关：关闭后 Analyze 直接拒绝（API/Coordinator 同门控）。
func (a *AttackSurface) SetEnabled(on bool) { a.disabled.Store(!on) }

// IsEnabled 读开关状态。
func (a *AttackSurface) IsEnabled() bool { return !a.disabled.Load() }

// Result 是一轮分析结果。
type Result struct {
	Entries   []SurfaceEntry `json:"entries"`
	Degraded  bool           `json:"degraded"`           // LLM 不可用，规则降级
	Rejected  []string       `json:"rejected,omitempty"` // 被拒条目原因（证据缺失等）
	AssetUsed int            `json:"asset_used"`
	Truncated int            `json:"truncated,omitempty"` // 第八轮截断回告：超 MaxAssets 被截断的资产数（0=未截断）
}

// Analyze 执行完整链：范围校验→去重→探测(可选)→上下文→LLM→证据校验→排序→回写。
func (a *AttackSurface) Analyze(ctx context.Context, task *Task, assets []Asset) (*Result, error) {
	if !a.IsEnabled() {
		return nil, ErrSystemDisabled
	}
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	// 1. 范围校验（执行层）：任一资产越界整轮拒绝，不做部分分析。
	for _, as := range assets {
		if as.ID == "" || as.Evidence == "" {
			return nil, fmt.Errorf("next: 资产 %q 缺 ID/证据，拒绝", as.Target)
		}
		if !task.Scope.Allows(as.Target) {
			return nil, fmt.Errorf("%w: 资产 %s -> %s", ErrOutOfScope, as.ID, as.Target)
		}
	}
	// 2. 配额落库消耗。
	if a.Quota != nil && a.QuotaLimit > 0 {
		if _, err := a.Quota.Consume(ctx, task.ID, AgentAttackSurface, a.QuotaLimit); err != nil {
			return nil, err
		}
	}
	// 3. 去重（kind+target），避免重复分析。
	seen := map[string]bool{}
	uniq := make([]Asset, 0, len(assets))
	for _, as := range assets {
		k := string(as.Kind) + "|" + strings.ToLower(as.Target)
		if seen[k] {
			continue
		}
		seen[k] = true
		uniq = append(uniq, as)
	}
	maxA := a.MaxAssets
	if maxA <= 0 {
		maxA = 200
	}
	truncatedAssets := 0
	if len(uniq) > maxA {
		truncatedAssets = len(uniq) - maxA // 第八轮截断回告，不静默丢弃
		uniq = uniq[:maxA]
	}
	// 4. 可选探测：经 DiscoverAssets 门控（开关/范围/限速/并发），
	// 默认关；失败不中断，记入 attrs。
	if a.Probe != nil && a.IsProbeEnabled() {
		rate := a.ProbeRate
		if task.Scope.RatePerSec > 0 && (rate <= 0 || task.Scope.RatePerSec < rate) {
			rate = task.Scope.RatePerSec
		}
		conc := a.ProbeConcurrent
		if task.Scope.MaxConcurrent > 0 && (conc <= 0 || task.Scope.MaxConcurrent < conc) {
			conc = task.Scope.MaxConcurrent
		}
		results, derr := DiscoverAssets(ctx, DiscoverConfig{
			Enabled: true, Scope: task.Scope, RatePerSec: rate, MaxConcurrent: conc,
		}, uniq, a.Probe)
		if derr == nil {
			byID := map[string]DiscoveryResult{}
			for _, r := range results {
				byID[r.AssetID] = r
			}
			for i := range uniq {
				if r, ok := byID[uniq[i].ID]; ok && r.Error == "" && len(r.Attrs) > 0 {
					if uniq[i].Attrs == nil {
						uniq[i].Attrs = map[string]string{}
					}
					for k, v := range r.Attrs {
						uniq[i].Attrs[k] = v
					}
				}
			}
		} else if a.Logger != nil {
			a.Logger.WithCategory(LogAgent).Warn(ctx, "attack-surface probe skipped", "error", derr.Error())
		}
	}
	// 5. LLM 分析；失败降级规则分析。
	res := &Result{AssetUsed: len(uniq), Truncated: truncatedAssets}
	entries, err := a.llmAnalyze(ctx, task, uniq)
	if err != nil {
		res.Degraded = true
		entries = ruleAnalyze(uniq)
	}
	// 6. 证据校验：条目必须锚定输入资产 ID 或其证据引用，否则拒绝该条目。
	valid := map[string]bool{}
	for _, as := range uniq {
		valid[as.ID] = true
		valid[as.Evidence] = true
	}
	assetTarget := map[string]string{}
	for _, as := range uniq {
		assetTarget[as.ID] = as.Target
	}
	for _, e := range entries {
		if t, ok := assetTarget[e.AssetID]; ok {
			e.Target = t
		}
		if e.EvidenceRef == "" || !valid[e.EvidenceRef] || !valid[e.AssetID] {
			res.Rejected = append(res.Rejected, fmt.Sprintf("条目 %q 证据缺失/不匹配，已拒绝", e.Title))
			continue
		}
		if e.Confidence == "" {
			e.Confidence = ConfInsufficient
		}
		res.Entries = append(res.Entries, e)
	}
	if len(res.Entries) == 0 && len(entries) > 0 {
		return res, errors.New("next: 全部条目证据校验失败")
	}
	// 7. 风险优先级排序。
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(res.Entries, func(i, j int) bool {
		if sevRank[res.Entries[i].Severity] != sevRank[res.Entries[j].Severity] {
			return sevRank[res.Entries[i].Severity] < sevRank[res.Entries[j].Severity]
		}
		return res.Entries[i].Priority < res.Entries[j].Priority
	})
	for i := range res.Entries {
		res.Entries[i].Priority = i + 1
		if res.Entries[i].ID == "" {
			res.Entries[i].ID = fmt.Sprintf("surface-%s-%d", task.ID, i+1)
		}
	}
	// 8. 回写资产条目 + 历史。
	if a.Store != nil {
		if err := a.Store.SaveEntries(ctx, task.ID, res.Entries); err != nil {
			return res, fmt.Errorf("next: 攻击面回写失败: %w", err)
		}
		if err := a.Store.SaveHistory(ctx, task.ID, uniq, time.Now()); err != nil {
			return res, fmt.Errorf("next: 资产历史保存失败: %w", err)
		}
	}
	return res, nil
}

func (a *AttackSurface) llmAnalyze(ctx context.Context, task *Task, assets []Asset) ([]SurfaceEntry, error) {
	if a.LLM == nil {
		return nil, errors.New("next: LLM 未配置")
	}
	ctxJSON, _ := json.Marshal(assets)
	system := renderPrompt(a.Prompts, "attack_surface", PromptData{
		Title: task.Title, Scope: scopeSummary(task.Scope), Input: string(ctxJSON),
	}, "你是授权安全评估的攻击面分析器。只分析给定资产，输出 JSON 数组，元素字段: asset_id,category,title,severity,confidence(confirmed|suspected|insufficient|false-positive),evidence_ref,rationale。evidence_ref 必须等于输入资产的 id 或 evidence，禁止编造资产与漏洞。")
	resp, err := a.LLM.Complete(ctx, Request{
		Capability: "json", Model: a.Model,
		Purpose: string(AgentAttackSurface),
		TaskID:  task.ID,
		Messages: []Message{
			{Role: RoleSystem, Content: system},
			{Role: RoleUser, Content: string(ctxJSON)},
		},
	})
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(resp.Text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimSuffix(strings.TrimSpace(text), "```")
	var entries []SurfaceEntry
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &entries); err != nil {
		return nil, fmt.Errorf("next: LLM 输出非结构化 JSON: %w", err)
	}
	return entries, nil
}

// ruleAnalyze 是 LLM 不可用时的降级：按资产种类生成信息不足级条目，不冒充漏洞确认。
func ruleAnalyze(assets []Asset) []SurfaceEntry {
	out := make([]SurfaceEntry, 0, len(assets))
	for _, as := range assets {
		cat, sev := "exposure", "info"
		switch as.Kind {
		case AssetLogin:
			cat, sev = "auth", "medium"
		case AssetAPI:
			cat, sev = "api", "low"
		case AssetFile:
			cat, sev = "exposure", "medium"
		case AssetWeb:
			cat, sev = "web", "low"
		}
		out = append(out, SurfaceEntry{
			AssetID: as.ID, Target: as.Target, Category: cat, Severity: sev, Confidence: ConfInsufficient,
			Title:       fmt.Sprintf("%s %s 待深入分析", as.Kind, as.Target),
			EvidenceRef: as.Evidence, Rationale: "LLM 不可用，规则降级生成，未做漏洞判定",
		})
	}
	return out
}

// Handler 挂载到 Coordinator：input["assets"] 为 []Asset。
func (a *AttackSurface) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		assets, _ := input["assets"].([]Asset)
		res, err := a.Analyze(ctx, task, assets)
		if err != nil {
			return nil, err
		}
		events := make([]AgentEvent, 0, len(res.Entries)+1)
		for _, e := range res.Entries {
			events = append(events, AgentEvent{
				Type: "surface-entry", EvidenceRef: e.EvidenceRef,
				Payload: map[string]any{"entry": e, "degraded": res.Degraded},
			})
		}
		// 反馈给自动参谋的汇总 note（V4.0 §4.1 工作流末步）。
		events = append(events, AgentEvent{Type: "note", Payload: map[string]any{
			"summary": fmt.Sprintf("攻击面 %d 条，资产 %d，降级=%v，拒绝 %d", len(res.Entries), res.AssetUsed, res.Degraded, len(res.Rejected)),
		}})
		return events, nil
	}
}
