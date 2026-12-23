package next

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// RiskLevel 是工具风险等级。CRITICAL 默认关闭，需显式开启+审批。
type RiskLevel int

const (
	RiskLow RiskLevel = iota
	RiskMedium
	RiskHigh
	RiskCritical
)

func (r RiskLevel) String() string {
	return []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}[r]
}

// Scope 是授权范围：允许的主机/域名后缀/CIDR。空 Scope 表示未授权，工具一律拒绝。
type Scope struct {
	Hosts   []string `json:"hosts,omitempty"`   // 精确主机名/IP
	Domains []string `json:"domains,omitempty"` // 域名后缀，如 example.com（含子域）
	CIDRs   []string `json:"cidrs,omitempty"`
}

func (s Scope) Empty() bool { return len(s.Hosts)+len(s.Domains)+len(s.CIDRs) == 0 }

// Allows 判断目标（URL 或 host[:port]）是否在授权范围内。执行层校验，不信任上层。
func (s Scope) Allows(target string) bool {
	if s.Empty() || target == "" {
		return false
	}
	host := target
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		host = u.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, h := range s.Hosts {
		if host == strings.ToLower(h) {
			return true
		}
	}
	for _, d := range s.Domains {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range s.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// ToolSpec 描述一个注册工具。
type ToolSpec struct {
	Name        string
	Description string
	Risk        RiskLevel
	// Targets 从参数中提取目标列表做范围校验；无目标工具（如本地计算）返回 nil。
	Targets func(args map[string]any) []string
	Run     func(ctx context.Context, args map[string]any) (any, error)
}

// Approver 是高风险审批回调（复用旧 guard/intercept 时在此桥接）。
type Approver func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error)

var (
	ErrOutOfScope   = errors.New("next: 目标不在授权范围内，拒绝执行")
	ErrCriticalOff  = errors.New("next: CRITICAL 工具默认关闭")
	ErrNotApproved  = errors.New("next: 高风险工具未获审批")
	ErrToolNotFound = errors.New("next: 工具未注册")
)

// ToolRegistry 是工具注册表 + 执行层门控。
type ToolRegistry struct {
	mu             sync.RWMutex
	tools          map[string]ToolSpec
	Approver       Approver
	EnableCritical bool      // 默认 false
	ApproveFrom    RiskLevel // >= 此等级需审批，默认 HIGH
}

func NewToolRegistry() *ToolRegistry {
	return &ToolRegistry{tools: map[string]ToolSpec{}, ApproveFrom: RiskHigh}
}

func (r *ToolRegistry) Register(t ToolSpec) error {
	if t.Name == "" || t.Run == nil {
		return errors.New("next: tool name/run 必填")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools[t.Name] = t
	return nil
}

func (r *ToolRegistry) List() []ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Execute 执行工具，顺序：存在性 → CRITICAL 开关 → 范围校验 → 审批 → 运行。
func (r *ToolRegistry) Execute(ctx context.Context, scope Scope, name string, args map[string]any) (any, error) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrToolNotFound, name)
	}
	if t.Risk == RiskCritical && !r.EnableCritical {
		return nil, fmt.Errorf("%w: %s", ErrCriticalOff, name)
	}
	if t.Targets != nil {
		for _, target := range t.Targets(args) {
			if !scope.Allows(target) {
				return nil, fmt.Errorf("%w: %s -> %s", ErrOutOfScope, name, target)
			}
		}
	}
	if t.Risk >= r.ApproveFrom {
		if r.Approver == nil {
			return nil, fmt.Errorf("%w: %s（未配置审批器）", ErrNotApproved, name)
		}
		ok, err := r.Approver(ctx, name, t.Risk, args)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrNotApproved, name)
		}
	}
	return t.Run(ctx, args)
}
