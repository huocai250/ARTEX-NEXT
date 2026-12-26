// 工具系统（Phase 7）。作者：火柴(huocai250)
// 参考项目：ARTEX（旧工具/MCP/Skills 执行层）、ARTEX-Pro、
// artex-Intranet-Extended-Edition、ARTEX-Pro-wpsec。许可证：AGPL-3.0。
// 按 V4.0 第十一章：统一 Tool Registry，每个工具注册名称/类别/版本/路径/
// 参数 Schema/平台/架构/执行方式/超时/风险/适用目标/输出格式/权限/错误处理；
// Agent 不得直接拼接任意系统命令，执行前只做参数 Schema 校验
// （无范围/审批/风险门控，风险等级仅作标注）；
// 输出统一 ToolResult 并保留原始输出（脱敏截断后）。
// 执行器可注入，默认无执行器时明确报不可用不假装成功；命令以参数数组
// 构建不用 shell；风险等级以注册表为准，仅用于展示区分。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ParamType 参数类型。target 类型额外做格式校验与 flag 注入防护（不做范围拒绝）。
type ParamType string

const (
	ParamString ParamType = "string"
	ParamInt    ParamType = "int"
	ParamBool   ParamType = "bool"
	ParamEnum   ParamType = "enum"
	ParamTarget ParamType = "target"
	ParamText   ParamType = "text" // 长文本（仅适配器消费，永不进 argv，免 shell 字符误杀）
)

// ParamSpec 单个参数 Schema。
type ParamSpec struct {
	Name     string    `json:"name"`
	Type     ParamType `json:"type"`
	Required bool      `json:"required,omitempty"`
	Enum     []string  `json:"enum,omitempty"`
	Pattern  string    `json:"pattern,omitempty"` // 正则，string/target 生效
	MaxLen   int       `json:"max_len,omitempty"`
	Min      *int      `json:"min,omitempty"`
	Max      *int      `json:"max,omitempty"`
	Default  any       `json:"default,omitempty"`
}

// ToolDef 工具完整注册定义（V4.0 第十一章字段）。
type ToolDef struct {
	Name              string        `json:"name"`
	Category          string        `json:"category"`
	Description       string        `json:"description"`
	Version           string        `json:"version"`
	Path              string        `json:"path,omitempty"` // 可执行文件路径/名，空=未安装
	Params            []ParamSpec   `json:"params,omitempty"`
	Platforms         []string      `json:"platforms,omitempty"` // 空=全平台
	Arch              []string      `json:"arch,omitempty"`
	ExecMode          string        `json:"exec_mode"` // adapter | command | mock
	Timeout           time.Duration `json:"timeout_ns,omitempty"`
	Risk              RiskLevel     `json:"risk"`
	ApplicableTargets string        `json:"applicable_targets,omitempty"`
	OutputFormat      string        `json:"output_format"` // json | lines | kv | text
	Permissions       string        `json:"permissions,omitempty"`
	ErrorHandling     string        `json:"error_handling,omitempty"`
	// Argv 命令模板，{param} 占位符替换为单个参数元素，永不经 shell。
	Argv []string `json:"argv,omitempty"`
	// Parse 自定义输出解析；为空按 OutputFormat 通用解析。
	Parse func(raw string) (any, []any, error) `json:"-"`
	// Adapter 进程内真实适配器；配置 Path+Runner 时优先外部命令。
	Adapter ToolAdapter `json:"-"`
	// TestType 授权测试类型（空用 Category），仅作分类标注。
	TestType string `json:"test_type,omitempty"`
}

// CommandRunner 可注入执行器。测试用 mock；生产用 ExecRunner（参数数组，无 shell）。
type CommandRunner interface {
	Run(ctx context.Context, argv []string) (stdout string, exitCode int, err error)
}

// ExecRunner 真实执行器：exec.CommandContext 参数数组，禁止 shell 拼接。
// MaxOutput 捕获上限字节（第十三轮 L1 真可配）：<=0 时读
// ARTEX_NEXT_EXEC_MAX_OUTPUT，未设取 max(1MiB,
// ARTEX_NEXT_TOOL_MAX_OUTPUT)，保留上限调大时捕获同步调大。
type ExecRunner struct {
	MaxOutput int
}

func (r ExecRunner) Run(ctx context.Context, argv []string) (string, int, error) {
	// 输出上限 + 进程组清理见 exec_runner.go。
	return runCommandLimit(ctx, argv, r.MaxOutput)
}

// ToolAuditRecord 执行审计记录（含被拒尝试）。参数只记键名与脱敏摘要。
type ToolAuditRecord struct {
	TaskID     string    `json:"task_id"`
	ToolName   string    `json:"tool_name"`
	Source     string    `json:"source,omitempty"` // attack-surface|advisor|followup|intranet|manual
	Target     string    `json:"target,omitempty"`
	Risk       string    `json:"risk"`
	Status     string    `json:"status"` // ok|error|denied|timeout|unavailable
	Reason     string    `json:"reason,omitempty"`
	Evidence   []string  `json:"evidence,omitempty"`
	ArgKeys    []string  `json:"arg_keys,omitempty"`
	ExitCode   int       `json:"exit_code"`
	DurationMS int64     `json:"duration_ms"`
	RawOutput  string    `json:"raw_output,omitempty"` // 原始输出（凭据脱敏，证据完整）
	At         time.Time `json:"at"`
}

// ToolAuditStore 审计持久化接口（落库见 migrations/0006）。
type ToolAuditStore interface {
	SaveToolAudit(ctx context.Context, rec ToolAuditRecord) error
}

var (
	ErrParamInvalid    = errors.New("next: 工具参数校验失败")
	ErrToolUnavailable = errors.New("next: 工具不可用（未安装或未配置执行器）")
	ErrEvidenceMissing = errors.New("next: 工具建议缺少证据锚定，拒绝执行")
)

// shellMeta 参数注入字符集：出现即拒（参数数组本已防 shell，纵深防御）。
const shellMeta = ";|&$`\\\n\r<>\"'"

var targetPattern = regexp.MustCompile(`^[A-Za-z0-9._\-:/\[\]]+$`)

// ToolSystem 工具注册/适配/执行层，包装 Phase 2 ToolRegistry（建议校验共用）。
type ToolSystem struct {
	Registry  *ToolRegistry
	Runner    CommandRunner // 可空：无适配器工具执行明确报 unavailable
	MaxOutput int           // 原始输出保留上限字节，默认 64KiB，超出截断并标注
	Now       func() time.Time
	Logger    *Logger

	mu       sync.RWMutex
	runnerMu sync.RWMutex // 外部执行器开关（五项开关之一，默认开）
	// AuditStore 工具执行审计落库（可空：为空时只走 Logger，
	// 不落库；生产接线注入 PGStore 后每次执行/拒绝都记一条）。
	AuditStore ToolAuditStore
	defs       map[string]ToolDef
}

// SetExecEnabled 外部二进制执行器运行时开关（五项开关之一，
// 默认开）：关=Runner 置空——无适配器的外部命令工具报
// unavailable，但 10 个内置进程内适配器照常执行（这不是
// 工具执行总开关）；开=ExecRunner（外部命令优先于适配器）。
func (s *ToolSystem) SetExecEnabled(on bool) {
	s.runnerMu.Lock()
	if on {
		s.Runner = ExecRunner{MaxOutput: s.effectiveMaxOutput()}
	} else {
		s.Runner = nil
	}
	s.runnerMu.Unlock()
}

// ExecEnabled 外部二进制执行器当前状态（不代表适配器是否可执行，适配器恒可执行）。
func (s *ToolSystem) ExecEnabled() bool { return s.currentRunner() != nil }

func (s *ToolSystem) currentRunner() CommandRunner {
	s.runnerMu.RLock()
	defer s.runnerMu.RUnlock()
	return s.Runner
}

func NewToolSystem(reg *ToolRegistry) *ToolSystem {
	if reg == nil {
		reg = NewToolRegistry()
	}
	// 第十三轮 L1：构造即读 ARTEX_NEXT_TOOL_MAX_OUTPUT
	// （此前只有主服务接线处赋值，Worker 等其它构造点
	// 恒为硬编码 64KiB，上限并非真可配）。
	return &ToolSystem{Registry: reg,
		MaxOutput: ToolMaxOutputFromEnv(nil), Now: time.Now,
		defs: map[string]ToolDef{}}
}

// builtinToolNames 内置工具名集合：外部注册禁止占用/覆盖（第四轮 S1，
// 防把 port_scan 等内置名换成任意二进制借已批准计划执行）。
func builtinToolNames() map[string]bool {
	out := map[string]bool{}
	for _, d := range BuiltinTools() {
		out[d.Name] = true
	}
	return out
}

// RegisterDef 注册外部/扩展工具定义（插件目录、代码注入）。禁止覆盖
// 已注册工具与占用内置工具名；内置注册走 registerBuiltinDef。
func (s *ToolSystem) RegisterDef(d ToolDef) error {
	if builtinToolNames()[d.Name] {
		return fmt.Errorf("next: 工具名 %s 为内置工具，禁止外部注册覆盖", d.Name)
	}
	return s.registerDef(d)
}

// registerBuiltinDef 内置工具注册（RegisterBuiltins 专用）。
func (s *ToolSystem) registerBuiltinDef(d ToolDef) error {
	return s.registerDef(d)
}

func (s *ToolSystem) registerDef(d ToolDef) error {
	if d.Name == "" || d.Category == "" {
		return errors.New("next: 工具 name/category 必填")
	}
	if !validRisk(d.Risk) {
		return fmt.Errorf("next: 工具 %s 风险等级无效", d.Name)
	}
	seen := map[string]bool{}
	for _, p := range d.Params {
		if p.Name == "" || seen[p.Name] {
			return fmt.Errorf("next: 工具 %s 参数名为空或重复", d.Name)
		}
		seen[p.Name] = true
		if p.Pattern != "" {
			if _, err := regexp.Compile(p.Pattern); err != nil {
				return fmt.Errorf("next: 工具 %s 参数 %s 正则无效", d.Name, p.Name)
			}
		}
	}
	if err := validateArgvTemplate(d); err != nil {
		return err
	}
	s.mu.Lock()
	if _, exists := s.defs[d.Name]; exists {
		s.mu.Unlock()
		return fmt.Errorf("next: 工具 %s 已注册，禁止覆盖（先重启或换名注册）", d.Name)
	}
	s.defs[d.Name] = d
	s.mu.Unlock()
	def := d
	return s.Registry.Register(ToolSpec{
		Name: d.Name, Description: d.Description, Risk: d.Risk,
		Targets: func(args map[string]any) []string { return targetArgs(def, args) },
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			// 无范围/审批门控；此处做参数校验后直接执行。
			res, err := s.execute(ctx, nil, "manual", def, args, nil)
			return res, err
		},
	})
}

func targetArgs(d ToolDef, args map[string]any) []string {
	var out []string
	for _, p := range d.Params {
		if p.Type == ParamTarget {
			if v, ok := args[p.Name].(string); ok && v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// Defs 返回全部工具定义（按名排序），供前端/API 展示。
func (s *ToolSystem) Defs() []ToolDef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ToolDef, 0, len(s.defs))
	for _, d := range s.defs {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *ToolSystem) def(name string) (ToolDef, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.defs[name]
	return d, ok
}

// Health 工具安装/平台健康检查。缺失不崩溃，明确报 unavailable。
// 口径与 execute 一致：
//   - 有进程内适配器且未配外部 Path：恒健康（纯 Go 实现，
//     平台/架构声明只约束外部二进制，Android/Termux 上
//     适配器照常跑，不整表误报不健康）。
//   - 配了外部 Path：执行器开时外部命令优先且失败不回退
//     适配器，Path 坏即不健康并明说；执行器关时走适配器，
//     健康但标注外部 Path 无效被忽略。
//   - 无适配器：须平台/架构匹配 + Path 可执行 + 执行器开，
//     否则执行必然 unavailable，健康检查如实报不健康。
func (s *ToolSystem) Health(name string) (bool, string) {
	d, ok := s.def(name)
	if !ok {
		return false, "未注册"
	}
	runnerOn := s.currentRunner() != nil
	if d.Adapter != nil && d.Path == "" {
		return true, "ok (in-process adapter)"
	}
	if d.Path != "" {
		if _, err := exec.LookPath(d.Path); err != nil {
			if d.Adapter != nil && !runnerOn {
				return true, "ok (in-process adapter; 外部路径 " + d.Path + " 无效，执行器关时忽略)"
			}
			if d.Adapter != nil {
				return false, "未找到可执行文件 " + d.Path + "（执行器开时外部命令优先且不回退适配器；修路径或关 ARTEX_NEXT_TOOL_EXEC 走适配器）"
			}
			return false, "未找到可执行文件 " + d.Path
		}
		if !runnerOn {
			if d.Adapter != nil {
				return true, "ok (in-process adapter; 外部执行器关，路径 " + d.Path + " 未使用)"
			}
			return false, "外部执行器关（ARTEX_NEXT_TOOL_EXEC=off）且无内置适配器，执行将报 unavailable"
		}
		if IsKnownBinary(d) {
			return true, "ok (known binary, real argv)"
		}
		return true, "ok (custom binary, template contract)"
	}
	// 无适配器、无路径。
	if len(d.Platforms) > 0 && !containsStr(d.Platforms, runtime.GOOS) {
		return false, "不支持当前平台 " + runtime.GOOS
	}
	if len(d.Arch) > 0 && !containsStr(d.Arch, runtime.GOARCH) {
		return false, "不支持当前架构 " + runtime.GOARCH
	}
	return false, "未安装（无路径且无内置适配器）"
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ValidateArgs 参数 Schema 校验：未知参数拒、必填、类型、枚举、正则、范围、注入字符。
func ValidateArgs(d ToolDef, args map[string]any) (map[string]any, error) {
	specs := map[string]ParamSpec{}
	for _, p := range d.Params {
		specs[p.Name] = p
	}
	out := map[string]any{}
	for k, v := range args {
		p, ok := specs[k]
		if !ok {
			return nil, fmt.Errorf("%w: 未知参数 %s", ErrParamInvalid, k)
		}
		cv, err := validateParam(p, v)
		if err != nil {
			return nil, err
		}
		out[k] = cv
	}
	for _, p := range d.Params {
		if _, ok := out[p.Name]; !ok {
			if p.Default != nil {
				// 默认值同样过 Schema 校验，防非法默认值直达命令模板。
				cv, err := validateParam(p, p.Default)
				if err != nil {
					return nil, err
				}
				out[p.Name] = cv
			} else if p.Required {
				return nil, fmt.Errorf("%w: 缺必填参数 %s", ErrParamInvalid, p.Name)
			}
		}
	}
	return out, nil
}

func validateParam(p ParamSpec, v any) (any, error) {
	switch p.Type {
	case ParamInt:
		var n int
		switch x := v.(type) {
		case int:
			n = x
		case int64:
			n = int(x)
		case float64:
			if x != float64(int(x)) {
				return nil, fmt.Errorf("%w: %s 须为整数", ErrParamInvalid, p.Name)
			}
			n = int(x)
		case string:
			parsed, err := strconv.Atoi(x)
			if err != nil {
				return nil, fmt.Errorf("%w: %s 须为整数", ErrParamInvalid, p.Name)
			}
			n = parsed
		default:
			return nil, fmt.Errorf("%w: %s 类型错误", ErrParamInvalid, p.Name)
		}
		if p.Min != nil && n < *p.Min {
			return nil, fmt.Errorf("%w: %s 小于下限 %d", ErrParamInvalid, p.Name, *p.Min)
		}
		if p.Max != nil && n > *p.Max {
			return nil, fmt.Errorf("%w: %s 大于上限 %d", ErrParamInvalid, p.Name, *p.Max)
		}
		return n, nil
	case ParamBool:
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("%w: %s 须为布尔", ErrParamInvalid, p.Name)
		}
		return b, nil
	default: // string / enum / target
		str, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s 须为字符串", ErrParamInvalid, p.Name)
		}
		if p.MaxLen > 0 && len(str) > p.MaxLen {
			return nil, fmt.Errorf("%w: %s 超长", ErrParamInvalid, p.Name)
		}
		if p.Type != ParamText && strings.ContainsAny(str, shellMeta) {
			return nil, fmt.Errorf("%w: %s 含注入字符", ErrParamInvalid, p.Name)
		}
		if p.Type == ParamTarget {
			if str == "" || strings.HasPrefix(str, "-") || !targetPattern.MatchString(str) {
				return nil, fmt.Errorf("%w: %s 目标格式无效", ErrParamInvalid, p.Name)
			}
		}
		// 第六轮中1：string 参数 flag 注入拦截——值以 - 开头会
		// 在 argv 中被工具当选项解析（如 ports=-oX、script=-c）。
		// enum 由白名单约束、text 不进 argv、pattern 显式声明
		// 以 - 开头形态时以 pattern 为准，其余 string 一律拒。
		if p.Type == ParamString && strings.HasPrefix(str, "-") &&
			!strings.HasPrefix(p.Pattern, "^-") && !strings.HasPrefix(p.Pattern, "^\\-") {
			return nil, fmt.Errorf("%w: %s 值以 - 开头，疑似 flag 注入", ErrParamInvalid, p.Name)
		}
		if p.Type == ParamEnum && !containsStr(p.Enum, str) {
			return nil, fmt.Errorf("%w: %s 不在枚举内", ErrParamInvalid, p.Name)
		}
		if p.Pattern != "" && !regexp.MustCompile(p.Pattern).MatchString(str) {
			return nil, fmt.Errorf("%w: %s 不匹配模式", ErrParamInvalid, p.Name)
		}
		return str, nil
	}
}

// BuildArgv 以参数数组构建命令：占位符替换为单个元素，永不 shell 拼接。
func BuildArgv(d ToolDef, args map[string]any) ([]string, error) {
	if argv, ok := realArgv(d, args); ok {
		return argv, nil
	}
	if len(d.Argv) == 0 {
		return nil, fmt.Errorf("%w: %s 无命令模板", ErrToolUnavailable, d.Name)
	}
	specs := map[string]ParamSpec{}
	for _, p := range d.Params {
		specs[p.Name] = p
	}
	argv := make([]string, len(d.Argv))
	for i, tok := range d.Argv {
		// 第七轮放宽：占位符可嵌入 token（--url={target}、
		// {target}:443、https://{target}/），逐个替换；整 token
		// 占位符为其特例。string/target 值以 - 开头仍拒（flag
		// 注入纵深防御，第六轮中1），嵌入形态同样校验。
		expanded := tok
		for _, name := range argvPlaceholderNames(tok) {
			v, ok := args[name]
			if !ok {
				return nil, fmt.Errorf("%w: 命令模板缺参数 %s", ErrParamInvalid, name)
			}
			if spec, ok := specs[name]; ok &&
				(spec.Type == ParamString || spec.Type == ParamTarget) &&
				strings.HasPrefix(fmt.Sprint(v), "-") {
				return nil, fmt.Errorf("%w: %s 值以 - 开头，疑似 flag 注入", ErrParamInvalid, name)
			}
			expanded = strings.ReplaceAll(expanded, "{"+name+"}", fmt.Sprint(v))
		}
		argv[i] = expanded
	}
	if d.Path != "" {
		argv[0] = d.Path
	}
	return argv, nil
}

// ParseOutput 通用输出解析：json / lines / kv / text。
func ParseOutput(format, raw string) (any, []any, error) {
	switch format {
	case "json":
		var v any
		if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &v); err != nil {
			return nil, nil, fmt.Errorf("next: 工具输出非合法 JSON: %w", err)
		}
		var findings []any
		if m, ok := v.(map[string]any); ok {
			if f, ok := m["findings"].([]any); ok {
				findings = f
			}
		}
		return v, findings, nil
	case "lines":
		var lines []string
		for _, l := range strings.Split(raw, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		return lines, nil, nil
	case "kv":
		kv := map[string]string{}
		for _, l := range strings.Split(raw, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return kv, nil, nil
	default:
		return raw, nil, nil
	}
}

// ToolSuggestion 子系统工具建议（攻击面/参谋/续跳/内网统一入口）。
type ToolSuggestion struct {
	Source       string         `json:"source"`
	Tool         string         `json:"tool"`
	Target       string         `json:"target,omitempty"`
	Args         map[string]any `json:"args,omitempty"`
	EvidenceRefs []string       `json:"evidence_refs"`
	ClaimedRisk  string         `json:"claimed_risk,omitempty"` // 仅记录，执行以注册表为准
	ApprovalID   string         `json:"approval_id,omitempty"`  // 兼容字段：审批门控已移除，不校验
	PlanID       string         `json:"plan_id,omitempty"`
}

// ExecuteSuggestion 建议→参数校验→直接执行→结构化结果。风险以注册表为准（仅标注，不门控）。
func (s *ToolSystem) ExecuteSuggestion(ctx context.Context, task *Task, sug ToolSuggestion) (ToolResult, error) {
	d, ok := s.def(sug.Tool)
	if !ok {
		err := fmt.Errorf("%w: %s", ErrToolNotFound, sug.Tool)
		return s.denied(task, sug, RiskLow, err), err
	}
	args := map[string]any{}
	for k, v := range sug.Args {
		args[k] = v
	}
	if sug.Target != "" {
		for _, p := range d.Params {
			if p.Type == ParamTarget {
				if _, exists := args[p.Name]; !exists {
					args[p.Name] = sug.Target
				}
			}
		}
	}
	if err := s.gate(ctx, task, d, args, sug.ApprovalID, sug.PlanID); err != nil {
		return s.denied(task, sug, d.Risk, err), err
	}
	res, err := s.execute(ctx, task, sug.Source, d, args, sug.EvidenceRefs)
	return res, err
}

// ExecutePlan 执行参谋/续跳的 PlanTask（Tool/Target/Parameters/Evidence）。
func (s *ToolSystem) ExecutePlan(ctx context.Context, task *Task, plan PlanTask, source string) (ToolResult, error) {
	return s.ExecuteApprovedPlan(ctx, task, plan, source, "")
}

// ExecuteApprovedPlan 执行计划（兼容旧调用方的 approvalID 参数，已不再校验审批）。
func (s *ToolSystem) ExecuteApprovedPlan(ctx context.Context, task *Task, plan PlanTask, source, approvalID string) (ToolResult, error) {
	return s.ExecuteSuggestion(ctx, task, ToolSuggestion{
		Source: source, Tool: plan.Tool, Target: plan.Target,
		Args: plan.Parameters, EvidenceRefs: plan.Evidence, ClaimedRisk: plan.RiskLevel,
		PlanID: plan.TaskID, ApprovalID: approvalID,
	})
}

// gate 执行前参数校验与规范化。
func (s *ToolSystem) gate(ctx context.Context, task *Task, d ToolDef, args map[string]any, approvalID, planID string) error {
	clean, err := ValidateArgs(d, args)
	if err != nil {
		return err
	}
	for k := range args {
		delete(args, k)
	}
	for k, v := range clean {
		args[k] = v
	}
	return nil
}

func (s *ToolSystem) denied(task *Task, sug ToolSuggestion, risk RiskLevel, err error) ToolResult {
	now := s.Now()
	res := ToolResult{
		ToolName: sug.Tool, Target: sug.Target, Action: "execute",
		StartTime: now, EndTime: now, ExitCode: -1,
		Evidence: sug.EvidenceRefs, Error: err.Error(), ExecutionStatus: "denied",
	}
	s.auditToolResult(context.Background(), task, sug.Source, risk, sug.Args, res)
	return res
}

// auditToolResult 工具执行审计：Logger 结构化日志 + AuditStore
// 落库（生产接线注入 PGStore）。落库失败只记日志不影响执行
// 结果，但不静默吞掉。参数只记键名，不记值。
func (s *ToolSystem) auditToolResult(ctx context.Context, task *Task, source string, risk RiskLevel, args map[string]any, res ToolResult) {
	taskID := ""
	if task != nil {
		taskID = task.ID
	}
	if s.Logger != nil {
		s.Logger.WithCategory(LogAudit).Info(ctx, "tool execution",
			"task_id", taskID, "tool", res.ToolName, "source", source,
			"target", res.Target, "risk", risk.String(),
			"status", res.ExecutionStatus, "exit_code", res.ExitCode)
	}
	if s.AuditStore == nil {
		return
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rec := ToolAuditRecord{
		TaskID: taskID, ToolName: res.ToolName, Source: source,
		Target: res.Target, Risk: risk.String(), Status: res.ExecutionStatus,
		Reason: res.Error, Evidence: res.Evidence, ArgKeys: keys,
		ExitCode:   res.ExitCode,
		DurationMS: res.EndTime.Sub(res.StartTime).Milliseconds(),
		RawOutput:  res.RawOutput, At: res.EndTime,
	}
	if err := s.AuditStore.SaveToolAudit(ctx, rec); err != nil && s.Logger != nil {
		s.Logger.WithCategory(LogAudit).Warn(ctx, "tool audit save failed",
			"tool", res.ToolName, "error", err.Error())
	}
}

// execute 实际运行：超时、解析、脱敏截断。
func (s *ToolSystem) execute(ctx context.Context, task *Task, source string, d ToolDef, args map[string]any, evidence []string) (ToolResult, error) {
	start := s.Now()
	target := ""
	if ts := targetArgs(d, args); len(ts) > 0 {
		target = ts[0]
	}
	res := ToolResult{
		ToolName: d.Name, ToolVersion: d.Version, Target: target, Action: "execute",
		StartTime: start, Evidence: evidence,
	}
	finish := func(status string, err error) (ToolResult, error) {
		res.EndTime = s.Now()
		res.ExecutionStatus = status
		if err != nil {
			res.Error = Redact(err.Error())
		}
		s.auditToolResult(ctx, task, source, d.Risk, args, res)
		return res, err
	}
	clean, err := ValidateArgs(d, args)
	if err != nil {
		res.ExitCode = -1
		return finish("denied", err)
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	if task != nil {
		runCtx = WithToolScope(runCtx, task.Scope)
	}
	// 在途注册：任务取消时取消正在执行的工具。
	taskKey := "global"
	if task != nil && task.ID != "" {
		taskKey = task.ID
	}
	defer RegisterInflight(taskKey, cancelRun)()
	defer RegisterInflight("global", cancelRun)()
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, d.Timeout)
		defer cancel()
	}
	// 外部命令优先（Path 已配置且有 Runner），否则进程内适配器，
	// 两者皆无明确 unavailable，绝不假装成功。
	var raw string
	var code int
	var runErr error
	runner := s.currentRunner()
	if runner != nil && (d.Path != "" || d.Adapter == nil) {
		var argv []string
		argv, err = BuildArgv(d, clean)
		if err != nil {
			res.ExitCode = -1
			return finish("unavailable", err)
		}
		raw, code, runErr = runner.Run(runCtx, argv)
	} else if d.Adapter != nil {
		var parsed any
		var findings []any
		parsed, findings, runErr = d.Adapter(runCtx, clean)
		if runErr == nil {
			raw = marshalAdapterResult(parsed)
			res.ParsedOutput = redactAny(parsed)
			res.Findings = redactFindings(findings)
			res.ExitCode = 0
			res.RawOutput, res.OutputTruncated, res.OutputBytes = s.capOutputReport(Redact(raw))
			return finish("ok", nil)
		}
		code = -1
		if errors.Is(runErr, ErrToolUnavailable) {
			res.ExitCode = -1
			return finish("unavailable", runErr)
		}
	} else {
		res.ExitCode = -1
		return finish("unavailable", fmt.Errorf("%w: %s", ErrToolUnavailable, d.Name))
	}
	res.ExitCode = code
	res.RawOutput, res.OutputTruncated, res.OutputBytes = s.capOutputReport(Redact(raw))
	if runCtx.Err() == context.DeadlineExceeded {
		return finish("timeout", fmt.Errorf("next: 工具 %s 超时", d.Name))
	}
	if runErr != nil {
		return finish("error", runErr)
	}
	var parsed any
	var findings []any
	if p, f, ok := realParse(d, Redact(raw)); ok {
		parsed, findings = p, f
	} else if d.Parse != nil {
		parsed, findings, err = d.Parse(Redact(raw))
	} else {
		parsed, findings, err = ParseOutput(d.OutputFormat, Redact(raw))
	}
	if err != nil {
		return finish("error", err)
	}
	res.ParsedOutput = redactAny(parsed)
	res.Findings = redactFindings(findings)
	return finish("ok", nil)
}

// effectiveMaxOutput 实际保留上限：显式字段优先，未设
// （<=0，结构体字面构造）读 env/默认，不再无上限。
func (s *ToolSystem) effectiveMaxOutput() int {
	if s.MaxOutput > 0 {
		return s.MaxOutput
	}
	return ToolMaxOutputFromEnv(nil)
}

// capOutputReport 截断并回告（第十二轮）：返回保留文本、
// 是否截断、原始字节数；截断点回退到 UTF-8 边界。
func (s *ToolSystem) capOutputReport(raw string) (string, bool, int) {
	if limit := s.effectiveMaxOutput(); limit > 0 && len(raw) > limit {
		cut := raw[:limit]
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
		return cut + "\n...[truncated]", true, len(raw)
	}
	return raw, false, len(raw)
}

// BuiltinTools 内置工具定义清单：10 个工具均带进程内适配器
// （含 HIGH/CRITICAL 风险标注的 vuln_scan/credential_audit/
// lateral_validation，风险只标注不门控）；Path 为空走适配器，
// 配了外部 Path 且执行器开时外部命令优先。
func BuiltinTools() []ToolDef {
	target := ParamSpec{Name: "target", Type: ParamTarget, Required: true, MaxLen: 255}
	// 平台/架构声明只约束外部二进制；进程内适配器为纯 Go
	// 实现，Health 对适配器路径不按平台误报（如 Termux）。
	platforms := []string{"linux", "darwin", "windows"}
	arch := []string{"amd64", "arm64"}
	defs := []ToolDef{
		{Name: "dns_lookup", Category: "recon", Description: "DNS 记录查询", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "record_type", Type: ParamEnum, Enum: []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}, Default: "A"}},
			ExecMode: "adapter", Timeout: 15 * time.Second, Risk: RiskLow,
			ApplicableTargets: "域名", OutputFormat: "json", Argv: []string{"dns_lookup", "{record_type}", "{target}"}},
		{Name: "http_probe", Category: "recon", Description: "HTTP 服务探测（状态/标题/指纹）", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(60), Default: 10}},
			ExecMode: "adapter", Timeout: 30 * time.Second, Risk: RiskMedium,
			ApplicableTargets: "URL/主机", OutputFormat: "json", Argv: []string{"http_probe", "{target}"}},
		{Name: "port_scan", Category: "recon", Description: "端口扫描", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "ports", Type: ParamString, Pattern: `^(top100|[0-9,\-]+)$`, MaxLen: 128, Default: "top100"}, {Name: "concurrency", Type: ParamInt, Min: intPtr(1), Default: 16}},
			ExecMode: "adapter", Timeout: 5 * time.Minute, Risk: RiskMedium,
			ApplicableTargets: "IP/主机", OutputFormat: "json", Argv: []string{"port_scan", "{target}", "{ports}"}},
		{Name: "tls_check", Category: "config", Description: "TLS 证书与配置检查", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 30 * time.Second, Risk: RiskLow,
			ApplicableTargets: "域名:443", OutputFormat: "json", Argv: []string{"tls_check", "{target}"}},
		{Name: "service_fingerprint", Category: "recon", Description: "服务版本指纹识别", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 2 * time.Minute, Risk: RiskMedium,
			ApplicableTargets: "IP:端口", OutputFormat: "json", Argv: []string{"service_fingerprint", "{target}"}},
		{Name: "vuln_scan", Category: "vuln", Description: "漏洞扫描", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "profile", Type: ParamEnum, Enum: []string{"safe", "standard"}, Default: "safe"}},
			ExecMode: "adapter", Timeout: 15 * time.Minute, Risk: RiskHigh,
			ApplicableTargets: "目标主机/URL", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"vuln_scan", "{profile}", "{target}"}},
		{Name: "credential_audit", Category: "audit", Description: "凭据暴露审计（只查位置不收集明文）", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: 5 * time.Minute, Risk: RiskHigh,
			ApplicableTargets: "目标主机", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"credential_audit", "{target}"}},
		{Name: "lateral_validation", Category: "validation", Description: "横向移动验证", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 10 * time.Minute, Risk: RiskCritical,
			ApplicableTargets: "内网目标", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"lateral_validation", "{target}"}},
		{Name: "asset_import", Category: "data", Description: "资产清单导入整理", Version: "1.0",
			Params:   []ParamSpec{{Name: "source", Type: ParamEnum, Enum: []string{"manual", "file", "api"}, Default: "manual"}, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: time.Minute, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"asset_import", "{source}"}},
		{Name: "report_generate", Category: "report", Description: "报告生成", Version: "1.0",
			Params:   []ParamSpec{{Name: "format", Type: ParamEnum, Enum: []string{"md", "html", "json"}, Default: "md"}, {Name: "title", Type: ParamText, MaxLen: 512}, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: 2 * time.Minute, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"report_generate", "{format}"}},
	}
	for i := range defs {
		defs[i].Platforms = platforms
		defs[i].Arch = arch
		if defs[i].Permissions == "" {
			defs[i].Permissions = "直接执行（风险仅标注）"
		}
		if defs[i].ErrorHandling == "" {
			defs[i].ErrorHandling = "失败返回结构化错误与原始输出，不假装成功"
		}
	}
	return defs
}

func intPtr(n int) *int { return &n }

// RegisterBuiltins 注册全部内置工具定义（含进程内适配器）。
func (s *ToolSystem) RegisterBuiltins() error {
	return s.registerDefs(BuiltinTools())
}

// RegisterBuiltinsFromEnv 注册内置工具并消费 ARTEX_NEXT_TOOL_<NAME>_PATH
// 环境变量覆盖 Path（部署填了路径即生效，健康检查随之变化）。
func (s *ToolSystem) RegisterBuiltinsFromEnv(getenv func(string) string) error {
	return s.registerDefs(ApplyToolPathsFromEnv(BuiltinTools(), getenv))
}

func (s *ToolSystem) registerDefs(defs []ToolDef) error {
	for _, d := range defs {
		if d.Adapter == nil {
			d.Adapter = builtinAdapters[d.Name]
		}
		if err := s.registerBuiltinDef(d); err != nil {
			return err
		}
	}
	return nil
}

// redactAny 递归脱敏解析后输出中的字符串（防密钥经 parsed_output 泄露）。
func redactAny(v any) any {
	switch x := v.(type) {
	case string:
		return Redact(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redactAny(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redactAny(val)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, val := range x {
			out[i] = Redact(val)
		}
		return out
	default:
		return v
	}
}

func redactFindings(in []any) []any {
	if in == nil {
		return nil
	}
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = redactAny(v)
	}
	return out
}
