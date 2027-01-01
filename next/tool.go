package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// RiskLevel 是工具风险等级，仅作标注与排序提示，不门控执行（CRITICAL 亦直接执行）。
type RiskLevel int

const (
	RiskLow RiskLevel = iota
	RiskMedium
	RiskHigh
	RiskCritical
)

// MarshalJSON 风险等级 JSON 为字符串（LOW|MEDIUM|HIGH|CRITICAL），
// 与前端/插件清单口径一致（第六轮中3文档/接口矛盾清理）。
func (r RiskLevel) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// UnmarshalJSON 接受字符串形态与旧数字形态。
func (r *RiskLevel) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*r = parseRiskLevel(s)
		if !validRisk(*r) || (s != "" && !strings.EqualFold(s, r.String())) {
			return fmt.Errorf("next: 风险等级无效 %q", s)
		}
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*r = RiskLevel(n)
	if !validRisk(*r) {
		return fmt.Errorf("next: 风险等级无效 %d", n)
	}
	return nil
}

func (r RiskLevel) String() string {
	if r < RiskLow || r > RiskCritical {
		return "INVALID"
	}
	return []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}[r]
}

// Scope 保留为范围信息载体（V4.0 7.1 项目授权全字段）：主机/域名/CIDR、
// 授权主体/记录、排除名单、测试类型、时间窗、并发/速率与风险配置。
// 字段继续随任务 scope JSON 落库，供 UI/报表与兼容调用读取；
// 执行层不再按范围、时间窗、紧急停止或风险门槛拒绝操作。
type Scope struct {
	Hosts   []string `json:"hosts,omitempty"`   // 精确主机名/IP
	Domains []string `json:"domains,omitempty"` // 域名后缀，如 example.com（含子域）
	CIDRs   []string `json:"cidrs,omitempty"`
	// Subject 授权主体（客户/单位），Record 授权记录引用（合同/工单号等）。
	Subject string `json:"subject,omitempty"`
	Record  string `json:"record,omitempty"`
	// 排除名单优先于允许名单：命中任一排除项即拒绝（即使同时在允许内）。
	ExcludedHosts   []string `json:"excluded_hosts,omitempty"`
	ExcludedDomains []string `json:"excluded_domains,omitempty"`
	ExcludedCIDRs   []string `json:"excluded_cidrs,omitempty"`
	// AllowedTestTypes 非空时只允许列出的测试类型（recon/config/vuln/
	// audit/validation/report/data 等，与工具 Category/TestType 对齐）；
	// ForbiddenTestTypes 命中的类型一律拒绝（优先于允许）。
	AllowedTestTypes   []string `json:"allowed_test_types,omitempty"`
	ForbiddenTestTypes []string `json:"forbidden_test_types,omitempty"`
	// 测试时间窗（含起止）；零值表示不限。窗外 Allows 一律 false。
	WindowStart time.Time `json:"window_start,omitempty"`
	WindowEnd   time.Time `json:"window_end,omitempty"`
	// 并发/速率上限（工具与探测执行层强制）；<=0 表示用系统默认上限。
	MaxConcurrent int `json:"max_concurrent,omitempty"`
	RatePerSec    int `json:"rate_per_sec,omitempty"`
	// EmergencyStopID 兼容字段（仅保存/展示，不参与执行判定）。
	EmergencyStopID string `json:"emergency_stop_id,omitempty"`
	// EmergencyStop 兼容字段（仅保存/展示，不参与执行判定）。
	EmergencyStop bool `json:"emergency_stop,omitempty"`
	// MaxRiskLevel 兼容字段（仅保存/展示，不再作为执行拒绝条件）。
	MaxRiskLevel string `json:"max_risk_level,omitempty"`
	// ApprovalFrom 兼容字段（仅保存/展示，不再触发审批门控）。
	ApprovalFrom string `json:"approval_from,omitempty"`
}

// MaxRisk 解析操作风险上限。空返回 (CRITICAL,false) 表示未设上限；
// NONE/无效值 fail-closed（第八轮 H3）：返回 (RiskLow-1,true)，
// 任何风险都超限，合并/交集写回 "INVALID" 后续校验必报错，
// 绝不按未设上限放行。MaxRiskLevel 不接受 NONE（那是
// ApprovalFrom 的取值，两字段分开校验，见 ValidateRiskFields）。
func (s Scope) MaxRisk() (RiskLevel, bool) {
	switch strings.ToUpper(strings.TrimSpace(s.MaxRiskLevel)) {
	case "":
		return RiskCritical, false
	case "LOW":
		return RiskLow, true
	case "MEDIUM":
		return RiskMedium, true
	case "HIGH":
		return RiskHigh, true
	case "CRITICAL":
		return RiskCritical, true
	}
	return RiskLow - 1, true
}

// ApprovalThreshold 审批门槛：默认 HIGH；ApprovalFrom 按 RoE
// 配置（第七轮放宽：CRITICAL/NONE 亦可，见字段注释）。
// NONE 返回 RiskCritical+1（任何风险都不强制审批）。
func (s Scope) ApprovalThreshold() RiskLevel {
	switch strings.ToUpper(strings.TrimSpace(s.ApprovalFrom)) {
	case "LOW":
		return RiskLow
	case "MEDIUM":
		return RiskMedium
	case "CRITICAL":
		return RiskCritical
	case "NONE":
		return RiskCritical + 1
	}
	return RiskHigh
}

// ApprovalThresholdName 审批门槛的配置字符串（合并/交集写回用，
// 与 ApprovalThreshold 同口径，含 NONE）。
func ApprovalThresholdName(r RiskLevel) string {
	if r > RiskCritical {
		return "NONE"
	}
	if r < RiskLow {
		return "LOW"
	}
	return r.String()
}

// EffectiveApproveFrom 执行层审批门槛：Scope 显式配置 ApprovalFrom
// 时以 RoE 为准（收紧或放宽均生效）；未配置用注册表默认。
func (s Scope) EffectiveApproveFrom(registryDefault RiskLevel) RiskLevel {
	if strings.TrimSpace(s.ApprovalFrom) != "" {
		return s.ApprovalThreshold()
	}
	return registryDefault
}

// CheckRisk 保留为兼容接口：不再按风险上限拒绝操作（恒返回 nil）。
func (s Scope) CheckRisk(risk RiskLevel) error {
	return nil
}

// ValidateRiskFields 分开校验两风险字段（第八轮 H3，建任务/项目
// 与执行层共用）：MaxRiskLevel 只接受空|LOW|MEDIUM|HIGH|CRITICAL
// （NONE 不是上限、拒绝）；ApprovalFrom 接受
// 空|LOW|MEDIUM|HIGH|CRITICAL|NONE。报错指明是哪个字段。
func (s Scope) ValidateRiskFields() error {
	switch strings.ToUpper(strings.TrimSpace(s.MaxRiskLevel)) {
	case "", "LOW", "MEDIUM", "HIGH", "CRITICAL":
	default:
		return fmt.Errorf("next: Scope max_risk_level 取值无效 %q（空|LOW|MEDIUM|HIGH|CRITICAL，不接受 NONE）", s.MaxRiskLevel)
	}
	switch strings.ToUpper(strings.TrimSpace(s.ApprovalFrom)) {
	case "", "LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE":
	default:
		return fmt.Errorf("next: Scope approval_from 取值无效 %q（空|LOW|MEDIUM|HIGH|CRITICAL|NONE）", s.ApprovalFrom)
	}
	return nil
}

func (s Scope) Empty() bool { return len(s.Hosts)+len(s.Domains)+len(s.CIDRs) == 0 }

// hostOf 从 URL 或 host[:port] 提取小写主机名（去尾点，防 example.com. 绕过）。
func hostOf(target string) string {
	host := strings.TrimSpace(target)
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
}

func matchHostLists(host string, hosts, domains, cidrs []string) bool {
	for _, h := range hosts {
		// 第九轮 L1：Hosts 里写 "*.example.com" 只命中真子域，
		// 不含基域；裸主机条目精确命中。
		if strings.HasPrefix(strings.TrimSpace(h), "*.") {
			if domainEntryMatches(h, host) {
				return true
			}
			continue
		}
		if host == hostOf(h) {
			return true
		}
		// 第七轮 H1：条目可为 CIDR/区间/通配整段形态。
		if iv, ok := parseIPSegment(hostOf(h)); ok {
			if ip, err := parseAddr(host); err == nil && iv.contains(ip) {
				return true
			}
		}
	}
	for _, d := range domains {
		// 第九轮 L1：通配条目只含真子域，裸域含基域+子域
		// （允许/排除/ScopeWithin/交集/egress 同口径）。
		if domainEntryMatches(d, host) {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, c := range cidrs {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil && n.Contains(ip) {
				return true
			}
			// 第七轮 H1：CIDR 名单内可写区间/通配形态。
			if iv, ok := parseIPSegment(strings.TrimSpace(c)); ok {
				if a, err := parseAddr(host); err == nil && iv.contains(a) {
					return true
				}
			}
		}
		// 域名名单里的 IP 段字面条目同样参与（M2 交叉）。
		for _, d := range domains {
			if iv, ok := parseIPSegment(hostOf(d)); ok {
				if a, err := parseAddr(host); err == nil && iv.contains(a) {
					return true
				}
			}
		}
	}
	return false
}

// Allows 保留为兼容接口：不再按授权范围/排除名单/时间窗/紧急停止拒绝。
// 只保留最基本的输入非空判断（空目标不是合法目标）。
func (s Scope) Allows(target string) bool { return strings.TrimSpace(target) != "" }

// AllowsAt 同 Allows，now 参数仅为签名兼容保留（不再判时间窗）。
func (s Scope) AllowsAt(target string, now time.Time) bool { return s.Allows(target) }

// InWindow 保留为兼容接口：不再按测试时间窗拒绝（恒 true）。
func (s Scope) InWindow(now time.Time) bool { return true }

// AllowsTestType 保留为兼容接口：不再按允许/禁止测试类型拒绝（恒 true）。
func (s Scope) AllowsTestType(testType string) bool { return true }

// CheckExecution 保留为兼容接口：不再做紧急停止/时间窗/测试类型/范围校验（恒 nil）。
func (s Scope) CheckExecution(target, testType string, now time.Time) error { return nil }

// ToolSpec 描述一个注册工具。
type ToolSpec struct {
	Name        string
	Description string
	Risk        RiskLevel
	// Parameters is a copy of the registry's argument schema, exposed to the
	// planner so models can construct valid calls instead of guessing keys.
	Parameters []ParamSpec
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

// ToolRegistry 是工具注册表。Approver/EnableCritical/Critical/ApproveFrom/Mode
// 保留为兼容字段（调用方或 UI 仍可赋值读取），执行不再因审批/开关/范围拒绝。
type ToolRegistry struct {
	mu             sync.RWMutex
	tools          map[string]ToolSpec
	Approver       Approver
	EnableCritical bool                  // 默认 false（兼容字段，共享开关优先）
	ApproveFrom    RiskLevel             // >= 此等级需审批，默认 HIGH
	Mode           *ExecutionModeManager // 执行模式（scoped_auto 时范围内 HIGH 自动批准）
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
	if _, exists := r.tools[t.Name]; exists {
		return fmt.Errorf("next: 工具 %s 已注册，禁止覆盖", t.Name)
	}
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

// Execute 执行工具：只做存在性检查后直接运行（不按范围/风险/审批/开关拒绝）。
func (r *ToolRegistry) Execute(ctx context.Context, scope Scope, name string, args map[string]any) (any, error) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrToolNotFound, name)
	}
	return t.Run(WithToolScope(ctx, scope), args)
}
