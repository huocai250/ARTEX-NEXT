package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 本文件按 V4.0 第五/八/九/十/十一/十八章补齐 Phase 2 基础架构细节。
// 作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro / 内网扩展版 / wpsec。

// CapabilityState 是能力标记（V4.0 8.9）：未验证不得当作已支持。
type CapabilityState string

const (
	CapDocumented  CapabilityState = "DOCUMENTED"
	CapVerified    CapabilityState = "VERIFIED"
	CapUnverified  CapabilityState = "UNVERIFIED"
	CapUnsupported CapabilityState = "UNSUPPORTED"
)

// GatewayConfig 是实际请求入口（与 Provider/Model/AgentAssignment 分离，V4.0 8.2）。
type GatewayConfig struct {
	Name          string
	Kind          string // openai | anthropic | gemini
	BaseURL       string // 官方/中转站/本地/企业网关均可，不硬编码官方域名
	APIPath       string // 自定义 API 路径，空用协议默认值
	APIKeyEnv     string // 只存环境变量名（V4.0 9.1），密钥不落库不落日志
	CustomHeaders map[string]string
	Timeout       time.Duration
	MaxRetries    int
	MaxConcurrent int
}

// AgentAssignment 将模型分配给某个 Agent 或任务类型（V4.0 8.2/8.7）。
type AgentAssignment struct {
	AgentKind AgentKind
	ModelID   string
	Fallbacks []string
}

// ErrorKind 是统一错误映射（V4.0 8.3/8.8），永久错误不无限重试。
type ErrorKind string

const (
	ErrKindAuth        ErrorKind = "auth"
	ErrKindRateLimit   ErrorKind = "rate_limit"
	ErrKindTimeout     ErrorKind = "timeout"
	ErrKindUnavailable ErrorKind = "unavailable"
	ErrKindBadResponse ErrorKind = "bad_response"
	ErrKindModelAbsent ErrorKind = "model_not_found"
	ErrKindBadRequest  ErrorKind = "bad_request"
	ErrKindUnknown     ErrorKind = "unknown"
)

// ClassifyError 按错误文本/状态映射类别，决定重试/切换策略。
// 第十三轮 M4：永久错误扩围——400/404/405/409/422 等客户端
// 错误、本地校验/能力未声明/映射无效重试结果不变，不重试
// （此前归 unknown 被 Retryable 放行，白白退避重试满次数）。
func ClassifyError(err error) ErrorKind {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "401") || strings.Contains(s, "403") || strings.Contains(s, "unauthorized"):
		return ErrKindAuth
	case strings.Contains(s, "429") || strings.Contains(s, "rate limit") ||
		strings.Contains(s, "rate_limit"):
		return ErrKindRateLimit
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return ErrKindTimeout
	case strings.Contains(s, "404") && strings.Contains(s, "model"):
		return ErrKindModelAbsent
	case strings.Contains(s, "http 400") || strings.Contains(s, "http 404") ||
		strings.Contains(s, "http 405") || strings.Contains(s, "http 409") ||
		strings.Contains(s, "http 413") || strings.Contains(s, "http 422") ||
		strings.Contains(s, "bad request") || strings.Contains(s, "invalid") ||
		strings.Contains(s, "未声明") || strings.Contains(s, "不支持") ||
		strings.Contains(s, "拒绝静默") || strings.Contains(s, "无效") ||
		strings.Contains(s, "必填") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "too long"):
		return ErrKindBadRequest
	case strings.Contains(s, "502") || strings.Contains(s, "503") ||
		strings.Contains(s, "504") || strings.Contains(s, "connection") ||
		strings.Contains(s, "http 500") || strings.Contains(s, "http 502") ||
		strings.Contains(s, "http 503"):
		return ErrKindUnavailable
	default:
		return ErrKindUnknown
	}
}

// Retryable 判断是否值得重试（认证/模型不存在/请求错误为
// 永久错误，不重试；限流/超时/不可用/未知可重试）。
func Retryable(k ErrorKind) bool {
	return k != ErrKindAuth && k != ErrKindModelAbsent &&
		k != ErrKindBadRequest
}

// ConnectionTestResult 是 Provider 连接测试结果（V4.0 8.10），失败显示实际原因不伪造成功。
type ConnectionTestResult struct {
	Provider string
	OK       bool
	Latency  time.Duration
	Usage    Usage
	Error    string
	Kind     ErrorKind
}

// TestConnection 发一条最小文本请求验证连通/认证/模型存在。
func TestConnection(ctx context.Context, name string, c Client, model string) ConnectionTestResult {
	start := time.Now()
	resp, err := c.Complete(ctx, Request{Model: model, MaxTokens: 1, Purpose: "connection-test",
		Messages: []Message{{Role: RoleUser, Content: "ping"}}})
	r := ConnectionTestResult{Provider: name, Latency: time.Since(start)}
	if err != nil {
		r.Error = Redact(err.Error())
		r.Kind = ClassifyError(err)
		return r
	}
	if resp.Text == "" && len(resp.ToolCalls) == 0 {
		r.Error = "连接成功但模型无任何输出（模型名/配额可能有误）"
		r.Kind = ErrKindBadResponse
		return r
	}
	r.OK = true
	r.Usage = resp.Usage
	return r
}

// Budget 是按 Agent/任务/项目的 Token 预算（V4.0 9.3），超限暂停/降级不无限调用。
type Budget struct {
	Scope     string // agent:<kind> | task:<id> | project:<id>
	MaxTokens int
	MaxCost   float64
	// OnExceed: pause | degrade | confirm
	OnExceed string
}

// BudgetGuard 校验预算。
type BudgetGuard struct {
	mu      sync.Mutex
	budgets map[string]Budget
	spent   map[string]UsageRecord
}

func NewBudgetGuard() *BudgetGuard {
	return &BudgetGuard{budgets: map[string]Budget{}, spent: map[string]UsageRecord{}}
}

// Get 返回某 scope 预算配置。
func (g *BudgetGuard) Get(scope string) (Budget, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.budgets[scope]
	return b, ok
}

func (g *BudgetGuard) Set(b Budget) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.budgets[b.Scope] = b
}

func (g *BudgetGuard) Charge(scope string, r UsageRecord) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.spent[scope]
	s.Usage.InputTokens += r.Usage.InputTokens
	s.Usage.OutputTokens += r.Usage.OutputTokens
	s.Cost += r.Cost
	g.spent[scope] = s
	b, ok := g.budgets[scope]
	if !ok {
		return nil
	}
	if b.MaxTokens > 0 && s.Usage.Total() > b.MaxTokens {
		return fmt.Errorf("next: 预算 %s token 超限 %d/%d，策略 %s", scope, s.Usage.Total(), b.MaxTokens, b.OnExceed)
	}
	if b.MaxCost > 0 && s.Cost > b.MaxCost {
		return fmt.Errorf("next: 预算 %s 成本超限 %.4f/%.4f，策略 %s", scope, s.Cost, b.MaxCost, b.OnExceed)
	}
	return nil
}

// Fact 是上下文事实条目：已确认事实与模型推测严格分离（V4.0 第十章）。
type Fact struct {
	Text      string
	Source    string // 来源（证据/资产/工具输出引用）
	Confirmed bool   // false = 模型推测，单独标记
}

// ContextLayers 是分层上下文（短期/项目/资产/Agent记忆/历史/证据）。
type ContextLayers struct {
	ShortTerm []Message
	Project   []Fact
	Asset     []Fact
	AgentMem  []Fact
	History   []Fact
	Evidence  []Fact
}

// ConfirmedFacts 只返回有来源的已确认事实。
func (c ContextLayers) ConfirmedFacts() []Fact {
	var out []Fact
	for _, layer := range [][]Fact{c.Project, c.Asset, c.AgentMem, c.History, c.Evidence} {
		for _, f := range layer {
			if f.Confirmed && f.Source != "" {
				out = append(out, f)
			}
		}
	}
	return out
}

// ValidateJSONOutput 校验结构化输出并尝试 JSON 修复（去代码围栏/截取首个对象）。
func ValidateJSONOutput(s string) (map[string]any, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err == nil {
		return out, nil
	}
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i >= 0 && j > i {
		if err := json.Unmarshal([]byte(s[i:j+1]), &out); err == nil {
			return out, nil
		}
	}
	return nil, errors.New("next: 输出不是合法 JSON 对象")
}

// LoadPromptDir 从 prompts/ 目录加载模板（V4.0 第十章目录约定）。
func LoadPromptDir(pm *PromptManager, dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var loaded []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return loaded, err
		}
		name := strings.TrimSuffix(e.Name(), ".md")
		if _, err := pm.Register(name, string(raw)); err != nil {
			return loaded, err
		}
		loaded = append(loaded, name)
	}
	return loaded, nil
}

// ToolResult 是工具统一输出（V4.0 第十一章），保留原始输出便于复核。
type ToolResult struct {
	ToolName    string    `json:"tool_name"`
	ToolVersion string    `json:"tool_version"`
	Target      string    `json:"target"`
	Action      string    `json:"action"`
	StartTime   time.Time `json:"start_time"`
	EndTime     time.Time `json:"end_time"`
	ExitCode    int       `json:"exit_code"`
	RawOutput   string    `json:"raw_output"`
	// 第十二轮截断回告：原始输出被 MaxOutput 截断时明示
	// 标志与原始字节数，不静默丢弃。
	OutputTruncated bool     `json:"output_truncated,omitempty"`
	OutputBytes     int      `json:"output_bytes,omitempty"`
	ParsedOutput    any      `json:"parsed_output,omitempty"`
	Findings        []any    `json:"findings,omitempty"`
	Evidence        []string `json:"evidence,omitempty"`
	Error           string   `json:"error,omitempty"`
	ExecutionStatus string   `json:"execution_status"` // ok | error | denied | timeout
}

// LogCategory 是日志分类（V4.0 第十八章）。
type LogCategory string

const (
	LogSystem   LogCategory = "system"
	LogAPI      LogCategory = "api"
	LogAgent    LogCategory = "agent"
	LogLLM      LogCategory = "llm"
	LogTool     LogCategory = "tool"
	LogTask     LogCategory = "task"
	LogApproval LogCategory = "approval"
	LogAudit    LogCategory = "audit"
	LogDeploy   LogCategory = "deploy"
)

// AgentKind 补全（V4.0 5.2-5.8）：与 coordinator.go 中三大系统并列。
const (
	AgentIntranet AgentKind = "intranet"
	AgentEvidence AgentKind = "evidence"
	AgentReview   AgentKind = "review"
	AgentReport   AgentKind = "report"
	AgentStrategy AgentKind = "strategy" // 参谋的 V4.0 命名，与 advisor 同义保留
)
