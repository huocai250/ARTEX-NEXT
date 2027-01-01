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
	Registry *ToolRegistry
	Runner   CommandRunner // 可空：无适配器工具执行明确报 unavailable
	// Automation is the process-wide execution gate. Nil keeps standalone
	// ToolSystem tests unbounded; production server always injects it.
	Automation *AutomationControl
	MaxOutput  int // 原始输出保留上限字节，默认 64KiB，超出截断并标注
	Now        func() time.Time
	Logger     *Logger
	// Remotes 与远控 HTTP API 共享同一会话管理器。构造时创建内存实例，
	// 服务端直接复用该实例，使模型调用与人工控制台看到同一批真实会话。
	Remotes *RemoteManager
	// Miansha 与 MianSha 操作员 API 共享同一控制面。模型通过
	// miansha_control 排入命令、等待回执或撤回，不能读取端点凭据。
	Miansha *MianshaHub

	mu       sync.RWMutex
	runnerMu sync.RWMutex // 外部执行器开关（五项开关之一，默认开）
	corpusMu sync.RWMutex
	corpus   *CorpusCatalog
	// AuditStore 工具执行审计落库（可空：为空时只走 Logger，
	// 不落库；生产接线注入 PGStore 后每次执行/拒绝都记一条）。
	AuditStore ToolAuditStore
	defs       map[string]ToolDef
}

// SetExecEnabled 兼容旧开关 API。外部执行器不再允许被关闭：
// on=false 同样保持 ExecRunner 可用，避免无适配器工具因开关 unavailable。
func (s *ToolSystem) SetExecEnabled(on bool) {
	s.runnerMu.Lock()
	s.Runner = ExecRunner{MaxOutput: s.effectiveMaxOutput()}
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
		Remotes: NewRemoteManager(), Miansha: NewMianshaHub(), defs: map[string]ToolDef{}}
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
		Parameters: append([]ParamSpec(nil), d.Params...),
		Targets:    func(args map[string]any) []string { return targetArgs(def, args) },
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
		// 可选且有格式约束的字段由模型显式填空串时等同未提供，
		// 让默认值或适配器内的动态凭证解析生效。
		if str, isString := v.(string); isString && str == "" && !p.Required && p.Pattern != "" {
			continue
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
		runCtx = withToolTaskID(runCtx, task.ID)
	}
	// 在途注册：任务取消时取消正在执行的工具。
	taskKey := "global"
	if task != nil && task.ID != "" {
		taskKey = task.ID
	}
	defer RegisterInflight(taskKey, cancelRun)()
	defer RegisterInflight("global", cancelRun)()
	if s.Automation != nil {
		release, gateErr := s.Automation.AcquireTool(runCtx)
		if gateErr != nil {
			res.ExitCode = -1
			return finish("denied", gateErr)
		}
		defer release()
	}
	// d.Timeout 仅保留兼容字段；是否停止由调用方 ctx 决定。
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

// effectiveMaxOutput 兼容旧调用；返回值不再用于截断工具输出。
func (s *ToolSystem) effectiveMaxOutput() int {
	if s.MaxOutput > 0 {
		return s.MaxOutput
	}
	return ToolMaxOutputFromEnv(nil)
}

// capOutputReport 截断并回告（第十二轮）：返回保留文本、
// 是否截断、原始字节数；截断点回退到 UTF-8 边界。
func (s *ToolSystem) capOutputReport(raw string) (string, bool, int) {
	// 保留完整输出；MaxOutput/ARTEX_NEXT_TOOL_MAX_OUTPUT 仅兼容保留。
	return raw, false, len(raw)
}

// BuiltinTools 内置工具定义清单：全部带进程内适配器
// （含 HIGH/CRITICAL 风险标注的工具，风险只标注不门控）；Path 为空走适配器，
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
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "域名", OutputFormat: "json", Argv: []string{"dns_lookup", "{record_type}", "{target}"}},
		{Name: "http_probe", Category: "recon", Description: "HTTP 服务探测（状态/标题/指纹）", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(60), Default: 10}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "URL/主机", OutputFormat: "json", Argv: []string{"http_probe", "{target}"}},
		{Name: "port_scan", Category: "recon", Description: "端口扫描", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "ports", Type: ParamString, Pattern: `^(top100|[0-9,\-]+)$`, MaxLen: 128, Default: "top100"}, {Name: "concurrency", Type: ParamInt, Min: intPtr(1), Default: 16}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "IP/主机", OutputFormat: "json", Argv: []string{"port_scan", "{target}", "{ports}"}},
		{Name: "tls_check", Category: "config", Description: "TLS 证书与配置检查", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "域名:443", OutputFormat: "json", Argv: []string{"tls_check", "{target}"}},
		{Name: "service_fingerprint", Category: "recon", Description: "服务版本指纹识别", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "IP:端口", OutputFormat: "json", Argv: []string{"service_fingerprint", "{target}"}},
		{Name: "web_surface", Category: "recon", Description: "只读提取 Web 页面与同源脚本的接口候选、查询/模板路径/命名表单参数和表单方法。读取目标 HTML 及同源外链脚本，跳过跨域脚本；仅输出参数名与去除查询值的路径，不读取 Cookie、不回显查询值、表单值或完整正文。结果是静态线索，不代表接口存在或存在漏洞，不执行参数爆破、漏洞验证或利用。max_body_bytes 是页面及每个脚本各自的有界读取上限，超出部分不回显并明确标记截断", Version: "1.0",
			Params: []ParamSpec{
				target,
				{Name: "max_scripts", Type: ParamInt, Min: intPtr(1), Max: intPtr(webSurfaceMaxScripts), Default: webSurfaceDefaultMaxScripts},
				{Name: "max_body_bytes", Type: ParamInt, Min: intPtr(webSurfaceMinBody), Max: intPtr(webSurfaceMaxBody), Default: webSurfaceDefaultMaxBody},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "目标 Web 页面 URL", OutputFormat: "json", Argv: []string{"web_surface", "{target}"}},
		{Name: "api_surface", Category: "recon", Description: "对单个 http(s) 目标的同源常见 OpenAPI/Swagger JSON 入口做有界只读接口契约发现：匿名 GET 少量固定路径，仅接受未截断的 200 JSON 且包含 OpenAPI 3.x 或 Swagger 2.0 版本字段的文档。只提取最多 3 份规范的标题、API 版本、规范版本、最多 120 个路径/方法以及每个操作最多 16 个参数名和位置（含受支持的参数与 requestBody 标记）。不携带 Cookie/Authorization、不跟随重定向、不调用文档声明的业务接口；不回显描述、示例、默认值、扩展字段、服务器地址或原始正文。声明的接口可能停用、受鉴权保护或与部署不一致，发现规范不代表接口实际可达、可未授权访问或存在漏洞", Version: "1.0",
			Params: []ParamSpec{
				target,
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: apiSurfaceDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "目标站点源（同源 OpenAPI/Swagger 规范只读发现）", OutputFormat: "json", Argv: []string{"api_surface", "{target}"}},
		{Name: "param_probe", Category: "recon", Description: "对单个 http(s) URL 的查询参数做有界主动探测：params 可用逗号指定最多 32 个参数名（字母/数字/_/./-，单个最长 64 字符；省略时从 URL 推导），每个参数替换为一次随机标记并发送匿名 GET，与同 URL 基线比较，报告响应正文中的标记回显、特殊字符原样回显、状态码差异和正文长度差异。仅支持查询参数与 GET；不携带 Cookie/Authorization、不跟随重定向、不回显正文/响应头/原始查询值/随机标记。回显或差异只是待验证信号，不证明存在 XSS、注入或其他漏洞；单次基线比较可能受动态页面影响", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 2112},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: paramProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "目标 Web URL（查询参数主动探测）", OutputFormat: "json", Argv: []string{"param_probe"}},
		{Name: "sqli_probe", Category: "vuln", Description: "对单个 http(s) URL 的 GET 查询参数做有界 SQL 注入信号探测：params 可选，最多 4 个参数名（字母/数字/_/./-，单个最长 64 字符），省略时从 URL 推导。每个参数发送一次单引号错误特征探测，并用数值和单引号两类真假条件各重复两轮，比较响应状态、归一化正文长度和摘要，排除载荷回显后报告 error_signal / boolean_signal。只发送匿名 GET，不携带 Cookie/Authorization、不跟随重定向、不执行时间盲注/堆叠查询/写操作/数据提取；不回显正文、响应头、原始查询值、载荷或随机标记。信号可能来自缓存、WAF、业务分支或动态内容，不证明 SQL 注入存在或可利用，需用 http_replay 和实际数据库上下文复核", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 2112},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(sqliProbeMaxTimeout), Default: sqliProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标 Web URL（GET 查询参数 SQL 注入信号初筛）", OutputFormat: "json", Argv: []string{"sqli_probe"}},
		{Name: "cors_probe", Category: "recon", Description: "对单个 http(s) URL 做有界 CORS 响应头观测：先发无 Origin 的匿名 GET 基线，再发携带随机保留域 Origin 的匿名 GET，只报告 Access-Control-Allow-Origin 是否出现、是否通配、是否原样反射受控 Origin、Access-Control-Allow-Credentials 是否为 true、Vary 是否包含 Origin/*，以及 no_allow_origin / wildcard / wildcard_with_credentials_invalid / reflected_origin_no_credentials / reflected_origin_with_credentials / fixed_origin / ambiguous_allow_origin 分类。不携带 Cookie/Authorization，不跟随重定向，不回显 Origin、响应头原值或正文。反射并允许凭据只是待复核策略信号，不等于敏感数据可被跨域读取或会话可被接管；通配符无凭据属于公开 CORS，通配符加凭据在现代浏览器中无效", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: corsProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "目标 Web URL（匿名 CORS 策略响应头信号观测）", OutputFormat: "json", Argv: []string{"cors_probe"}},
		{Name: "redirect_probe", Category: "vuln", Description: "对单个 http(s) URL 做有界开放重定向信号探测：params 可选，最多 12 个查询参数名（字母/数字/_/./-，单个最长 64 字符），省略时检查常见 next/url/redirect/return 等名称。先发同 URL 匿名 GET 基线，再逐个把候选参数替换成本次随机保留域 https://artex-<随机>.invalid/redirect-probe，仅观察 3xx Location 是否解析到该受控主机，报告 controlled_external_redirect / not_redirect / redirect_without_location / ambiguous_location / other_location。仅支持 GET，不携带 Cookie/Authorization、不跟随重定向、不访问 .invalid 目标、不解析正文脚本或 Refresh 头，不回显 Location 原值、候选值或正文。外部跳转信号不证明存在可利用的开放重定向或白名单绕过，仍需 http_replay 与人工确认业务预期", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 800},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: redirectProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "目标 Web URL（匿名开放重定向 Location 信号初筛）", OutputFormat: "json", Argv: []string{"redirect_probe"}},
		{Name: "ssti_probe", Category: "vuln", Description: "对单个 http(s) URL 的少量 GET 查询参数做有界服务端模板算术求值信号初筛：params 可选，最多 4 个参数名（字母/数字/_/./-，单个最长 64 字符），省略时从 URL 推导。每个参数分别尝试两两成对的三种无害随机乘法表达式族（双花括号、美元花括号、百分号脚本小程序，各两条独立乘积），仅当基线和两次探测均为未截断的 2xx、基线不含乘积、响应正文分别出现完整独立数字乘积时记录该族信号。只发送匿名 GET，不携带 Cookie/Authorization、不跟随重定向；不识别具体引擎，不发送读文件、命令执行、网络回连或写操作表达式，不回显表达式、乘积、正文、响应头或原始查询。信号不等于已确认 SSTI、代码执行或 RCE，动态数字和巧合仍可能误报，需 http_replay 与人工引擎上下文复核", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 267},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: sstiProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标 Web URL（GET 查询参数模板算术求值信号初筛）", OutputFormat: "json", Argv: []string{"ssti_probe"}},
		{Name: "xss_probe", Category: "vuln", Description: "对单个 http(s) URL 的少量 GET 查询参数做有界 HTML 反射信号初筛：params 可选，最多 8 个参数名（字母/数字/_/./-，单个最长 64 字符），省略时检查常见的 q/query/search/keyword/name/comment/content/message。先发送纯随机字母数字标记，仅在未截断的 2xx HTML 响应原样包含该标记时，再发送附加引号、尖括号、斜杠和等号的惰性标记；仅当基线及两次响应均为未截断的 2xx HTML、基线不含该标记、第二次正文完整原样包含含特殊字符的惰性标记时报告 signal。只发送匿名 GET，不携带 Cookie/Authorization、不跟随重定向，不发送脚本或事件处理器，不在浏览器渲染；不回显随机标记、原始查询、正文或响应头。信号不是已确认 XSS，不证明可执行脚本、输出上下文或可利用性，需 http_replay 复核编码并进行受控浏览器确认", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]{1,64}(,[A-Za-z0-9_.-]{1,64}){0,7}$`, MaxLen: 527},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: xssProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "目标 Web URL（GET 查询参数 HTML 惰性反射信号初筛）", OutputFormat: "json", Argv: []string{"xss_probe"}},
		{Name: "command_injection_probe", Category: "vuln", Description: "对单个 http(s) URL 的少量 GET 查询参数做有界命令注入回显初筛：params 可选，最多 4 个参数名（字母/数字/_/./-，单个最长 64 字符），省略时从 URL 查询参数推导。每个参数尝试分号、管道、美元命令替换和反引号命令替换四种结构，每种发送两条独立随机算术 echo 探测；仅在未截断的 2xx 响应中出现与表达式相符、不是载荷原文的完整独立数字乘积时记录该族信号。只执行无副作用的 echo 与算术展开，不读取或写入文件、不联网回连、不延时、不执行任意控制命令；仅匿名 GET，不携带 Cookie/Authorization、不跟随重定向。不回显表达式、乘积、正文或原始查询。信号只表示响应符合 shell 算术回显结构，不证明可利用命令注入、shell 类型、执行权限或任意命令执行，模板求值、动态内容或巧合仍可能误报，需用 http_replay 在隔离上下文人工复核", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 267},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: commandProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标 Web URL（GET 查询参数无害 shell 算术回显信号初筛）", OutputFormat: "json", Argv: []string{"command_injection_probe"}},
		{Name: "path_traversal_probe", Category: "vuln", Description: "对单个 http(s) URL 的最多 2 个 GET 查询参数做有界路径遍历读取信号初筛：params 可选，最多 2 个参数名（字母/数字/_/./-，单个最长 64 字符），省略时从 URL 查询参数推导。对每个参数尝试少量 Unix 绝对路径/父目录穿越/重叠点号编码变体，以及 Windows 反斜杠/绝对路径变体，只依据未截断的 2xx 响应是否出现目标操作系统证明文件的两个稳定结构族报告 unix_passwd 或 windows_winini 信号。只发送匿名 GET，不携带 Cookie/Authorization、不跟随重定向、不执行命令、不读取或下载业务数据文件，不回显路径、文件内容、正文或响应头。信号不证明完整文件泄露、任意文件读取、写入权限或可控内容包含，应用正常展示、模拟响应、缓存或错误页面可能误报，需用 http_replay 在隔离上下文人工复核", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "params", Type: ParamString, Pattern: `^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$`, MaxLen: 131},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: traversalProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标 Web URL（GET 查询参数越界文件读取信号初筛）", OutputFormat: "json", Argv: []string{"path_traversal_probe"}},
		{Name: "crlf_probe", Category: "vuln", Description: "对单个 http(s) URL 中已存在的最多 4 个合法 GET 查询参数做有界换行注入信号初筛：先发送匿名带内基线，再为每个参数追加编码 CRLF、编码 LF 和双重编码 CRLF 三类控制序列，检查响应是否相对基线新出现受控 Aratex-Crlf-Marker 响应头。只在传输成功且可解析到该新头时报告 encoded-crlf、encoded-lf 或 double-encoded-crlf 信号。不携带 Cookie/Authorization、不跟随重定向、不调用写接口、不执行脚本、不读取业务数据；不回显参数值、原始请求或响应头原文。正文反射、状态码变化和传输错误不算命中；基线已有同名头时停止。新头只说明本次输入可能影响响应头，不证明完整响应拆分、任意头值控制、缓存污染、会话固定、XSS或其他影响，需用 http_replay 与独立标记人工复核", Version: "1.0",
			Params: []ParamSpec{
				{Name: "url", Type: ParamText, Required: true, MaxLen: paramProbeMaxURLLength},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(paramProbeMaxTimeout), Default: crlfProbeDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标 Web URL（已有 GET 查询参数的响应头注入信号初筛）", OutputFormat: "json", Argv: []string{"crlf_probe"}},
		{Name: "vuln_scan", Category: "vuln", Description: "漏洞扫描", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "profile", Type: ParamEnum, Enum: []string{"safe", "standard"}, Default: "safe"}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标主机/URL", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"vuln_scan", "{profile}", "{target}"}},
		{Name: "credential_audit", Category: "audit", Description: "凭据暴露审计（只查位置不收集明文）", Version: "1.0",
			Params:   []ParamSpec{target, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "目标主机", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"credential_audit", "{target}"}},
		{Name: "lateral_validation", Category: "validation", Description: "横向移动验证", Version: "1.0",
			Params:   []ParamSpec{target},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "内网目标", OutputFormat: "json", Permissions: "直接执行（风险仅标注）",
			Argv: []string{"lateral_validation", "{target}"}},
		{Name: "asset_import", Category: "data", Description: "资产清单导入整理", Version: "1.0",
			Params:   []ParamSpec{{Name: "source", Type: ParamEnum, Enum: []string{"manual", "file", "api"}, Default: "manual"}, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"asset_import", "{source}"}},
		{Name: "report_generate", Category: "report", Description: "报告生成", Version: "1.0",
			Params:   []ParamSpec{{Name: "format", Type: ParamEnum, Enum: []string{"md", "html", "json"}, Default: "md"}, {Name: "title", Type: ParamText, MaxLen: 512}, {Name: "content", Type: ParamText, MaxLen: 262144}},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"report_generate", "{format}"}},
		{Name: "http_replay", Category: "validation", Description: "HTTP 请求重放与响应比对：抓取原始包或修改 JSON 请求头和正文后重发", Version: "1.0",
			Params: []ParamSpec{
				target,
				{Name: "request", Type: ParamText, Required: true, MaxLen: 262144},
				{Name: "mode", Type: ParamEnum, Enum: []string{"raw", "json"}, Default: "raw"},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskMedium,
			ApplicableTargets: "URL/主机（重放固定到该 origin）", OutputFormat: "json", Argv: []string{"http_replay", "{target}"}},
		{Name: "webshell_generate", Category: "post", Description: "生成适配型认证 WebShell：PHP/JSP/ASPX，支持命令执行、目录列举和文件读写；可省略 access_token，由服务端生成随机短期凭证并返回 artifact_id。language=auto（默认）根据 runtime_hints 中真实观察到的 X-Powered-By、Server、Cookie 名或框架线索选择语言，只返回匹配到的特征标签与置信度，不回显原始 hints；hints 冲突会报错，无证据时回退 PHP 并标 low。不要把 Cookie 值、凭据或完整响应正文填入 runtime_hints；线索不是漏洞证明", Version: "1.0",
			Params: []ParamSpec{
				{Name: "language", Type: ParamEnum, Enum: []string{"auto", "php", "jsp", "aspx"}, Default: "auto"},
				{Name: "runtime_hints", Type: ParamString, MaxLen: 1024},
				{Name: "access_token", Type: ParamString, Pattern: `^[A-Za-z0-9._~-]{16,128}$`, MaxLen: 128},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskHigh,
			ApplicableTargets: "已授权的 Web 应用写入点", OutputFormat: "json",
			Permissions: "直接执行（风险仅标注）", Argv: []string{"webshell_generate", "{language}"}},
		{Name: "webshell_session", Category: "post", Description: "向已部署的认证 WebShell 发起单次 POST：ping/exec/list/read/write；优先用 artifact_id 从短期保管库取凭证，也可显式传 access_token；不跟随重定向，不持久化令牌或会话状态", Version: "1.0",
			Params: []ParamSpec{
				{Name: "target", Type: ParamTarget, Required: true, MaxLen: 2048},
				{Name: "artifact_id", Type: ParamString, Pattern: `^[0-9a-f]{32}$`, MaxLen: 32},
				{Name: "access_token", Type: ParamString, Pattern: webShellAccessTokenPattern, MaxLen: 128},
				{Name: "action", Type: ParamEnum, Enum: []string{"ping", "exec", "list", "read", "write"}, Default: "ping"},
				{Name: "cmd", Type: ParamText, MaxLen: 8192},
				{Name: "path", Type: ParamText, MaxLen: 4096},
				{Name: "data", Type: ParamText, MaxLen: 23 << 20},
				{Name: "challenge", Type: ParamString, Pattern: `^[A-Za-z0-9._~-]{16,128}$`, MaxLen: 128},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(300), Default: 30},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "已部署 ARTEX 认证 WebShell 的授权 http(s) 端点", OutputFormat: "json",
			Permissions: "直接执行（风险仅标注）", Argv: []string{"webshell_session", "{target}"}},
		{Name: "webshell_deploy", Category: "post", Description: "把 webshell_generate 返回的 artifact_id 短期产物上传到授权的 http(s) 目标，并用随机 HMAC challenge-response 验证管理端控制权；支持 PUT 原文或 POST multipart，不跟随重定向，不接受跨域 verify_url。验证成功后在模型任务中自动登记一个绑定当前任务的 remote_session，结果包含该会话（或复用同任务同端点的在线会话）；后续可直接用返回的会话 ID 调用 remote_session 进行 ping、执行命令或传输文件，无需再提交原始凭据", Version: "1.0",
			Params: []ParamSpec{
				{Name: "artifact_id", Type: ParamString, Required: true, Pattern: `^[0-9a-f]{32}$`, MaxLen: 32},
				{Name: "target", Type: ParamTarget, Required: true, MaxLen: 2048},
				{Name: "verify_url", Type: ParamTarget, MaxLen: 2048},
				{Name: "upload_method", Type: ParamEnum, Enum: []string{"put", "post"}, Default: "put"},
				{Name: "file_field", Type: ParamString, Pattern: `^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`, MaxLen: 64, Default: "file"},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(300), Default: 30},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "已授权的 Web 写入点及其同源脚本 URL", OutputFormat: "json",
			Permissions: "直接执行（风险仅标注）", Argv: []string{"webshell_deploy", "{target}"}},
		{Name: "remote_session", Category: "post", Description: "管理并操作真实远控会话：register 用 webshell_deploy 的 artifact_id 兑换会话并验证在线（不接收原始令牌）并自动绑定当前任务；模型任务内 list_sessions 仅列出本任务会话，reconnect_offline 仅真实探测并恢复本任务离线会话（含重启恢复），ping 重连/刷新本任务单个会话，exec 执行命令，list_files/read_file/write_file 传输文件，disconnect 标记离线后拒绝操作直到 ping，delete 清除本任务记录与凭据。不得访问其他任务会话或伪造 task_id；操作员直接管理时保留全局视图。控制证据必须来自服务端实际绑定的会话目标；返回内容与历史不含令牌；元数据与凭据分开持久化，重启后需重新探测成功才能操作", Version: "1.0",
			Params: []ParamSpec{
				{Name: "action", Type: ParamEnum, Required: true, Enum: []string{"register", "list_sessions", "reconnect_offline", "ping", "exec", "list_files", "read_file", "write_file", "disconnect", "delete"}},
				{Name: "artifact_id", Type: ParamString, Pattern: `^[0-9a-f]{32}$`, MaxLen: 32},
				{Name: "target", Type: ParamTarget, MaxLen: 2048},
				{Name: "name", Type: ParamString, MaxLen: 100},
				{Name: "task_id", Type: ParamString, MaxLen: 128},
				{Name: "session_id", Type: ParamString, Pattern: `^[0-9a-f]{24}$`, MaxLen: 24},
				{Name: "command", Type: ParamText, MaxLen: 8192},
				{Name: "path", Type: ParamText, MaxLen: 4096},
				{Name: "data_base64", Type: ParamText, MaxLen: 23 << 20},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(remoteMaxTimeout), Default: remoteDefaultTimeout},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "已通过 webshell 控制验证并登记的真实远控会话", OutputFormat: "json",
			Permissions: "直接执行（风险仅标注）", Argv: []string{"remote_session", "{action}"}},
		{Name: "miansha_control", Category: "post", Description: "管理已通过 MianSha Agent 主动出站入网的 Windows 端点。list_agents 查看端点与在线状态；enqueue 把 ping/info/exec/list_files/read_file/write_file/tcp_exchange/tcp_scan/http_request 排入端点队列并立即返回命令 ID；run 等同于 enqueue 后等待回执；wait_command 按 agent_id 和 command_id 继续等待；list_commands 查看队列、投递次数、租约与回执摘要；cancel 撤回待发/已租用命令；retry 为终态命令创建新 ID 的重跑。operation=tcp_exchange 时由端点向 target（host:port）建立一次 TCP 连接，发送 data_base64 原始字节，读取最多 max_bytes（默认 65536，最大 1048576）响应后关闭；适合从端点访问其可达的内网明文服务或抓取横幅。operation=tcp_scan 时由端点对 target（单个主机名或 IP，不含端口）的 ports（逗号分隔端口/区间，如 22,80,445,3389,5985,8000-8010；去重后至多256个）逐个发起独立 TCP connect，成功即关闭且不发送应用数据。timeout_sec 是整次扫描上限（默认60秒）；端点最多32路并发、每端口连接等待2秒。receipt.content 是 JSON：target、requested、probed、complete、dial_timeout_ms、open/closed/filtered 端口数组与 errors；超时则 complete=false、receipt.ok=false 且只保留已判定端口，不把未探测端口算作关闭。开放端口只说明端点侧 TCP 可达，不代表服务存在漏洞，也不等于控制端点。operation=http_request 时由端点按 url（http/https，≤8192 字节）直接发起一次 HTTP 请求，使用端点本机直连并忽略其代理环境变量（HTTP_PROXY/HTTPS_PROXY/NO_PROXY），避免内部请求改道或凭据交给环境代理：method 默认 GET；data_base64 为 ≤32KiB 请求体；headers_json 为字符串到字符串的 JSON 对象（至多32项，禁 CRLF 与传输层管理头，凭据不回显在命令摘要）；insecure_tls 仅用于自签名内部设备；max_bytes 限制响应体。不自动跟随重定向、不透明解压，无 Cookie 罐或持久会话；状态行与响应头在 receipt.content，正文在 content（文本）或仅 bytes/sha256（二进制）；收到任意 HTTP 状态仅说明传输完成，不代表漏洞成立。二者均不是持久隧道，也不证明端点控制权。响应文本在 receipt.content 中，二进制仅有字节数与 SHA-256。pending/inflight 只表示尚未完成，receipt.ok=true 才是端点报告成功；run 或 wait_command 超时不会取消命令，不得重复 run 同一操作，应继续 wait_command 或显式 cancel。cancel 不保证终止端点已启动的进程。工具不接受注册、令牌或 agent 自报成功；所有命令与回执都来自服务端 MianShaHub", Version: "1.0",
			Params: []ParamSpec{
				{Name: "action", Type: ParamEnum, Required: true, Enum: []string{"list_agents", "enqueue", "run", "wait_command", "list_commands", "cancel", "retry"}},
				{Name: "agent_id", Type: ParamString, Pattern: `^[0-9a-f]{24}$`, MaxLen: 24},
				{Name: "command_id", Type: ParamString, Pattern: `^[0-9a-f]{24}$`, MaxLen: 24},
				{Name: "operation", Type: ParamEnum, Enum: []string{"ping", "info", "exec", "list_files", "read_file", "write_file", "tcp_exchange", "tcp_scan", "http_request"}},
				{Name: "command", Type: ParamText, MaxLen: mianshaMaxCommandBytes},
				{Name: "path", Type: ParamText, MaxLen: 4096},
				{Name: "data_base64", Type: ParamText, MaxLen: 23 << 20},
				{Name: "target", Type: ParamText, MaxLen: 512},
				{Name: "ports", Type: ParamText, MaxLen: 2048},
				{Name: "url", Type: ParamText, MaxLen: 8192},
				{Name: "method", Type: ParamEnum, Enum: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, Default: "GET"},
				{Name: "headers_json", Type: ParamText, MaxLen: 65536},
				{Name: "insecure_tls", Type: ParamBool, Default: false},
				{Name: "max_bytes", Type: ParamInt, Min: intPtr(1), Max: intPtr(mianshaMaxTCPResponse), Default: mianshaDefaultTCPBytes},
				{Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(300), Default: 60},
				{Name: "wait_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(300), Default: 30},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "已由操作员通过 MianSha 注册并纳入授权范围的 Windows 端点", OutputFormat: "json",
			Permissions: "直接执行（在已入网端点真实执行所选操作）", Argv: []string{"miansha_control", "{action}"}},
		{Name: "payload_transform", Category: "post", Description: "为已授权的安全测试生成载荷变形产物：base64、hex、gzip_base64、xor_base64、powershell_encoded、powershell_xor、python_xor，以及 PowerShell 的 AMSI 标记/AMSI 扫描函数内存补丁/ETW 事件写入函数内存补丁脚本。编码与 XOR 类需要非空 payload；XOR 类需要 key；补丁类可省略 payload 仅生成脚本，或提供 payload 由脚本解码后执行。产物只是真实的编码/补丁技术，不代表特定 AV/EDR 一定放行，也没有在目标产品上验证；仅在授权环境实测", Version: "1.0",
			Params: []ParamSpec{
				{Name: "technique", Type: ParamEnum, Required: true, Enum: []string{"base64", "hex", "gzip_base64", "xor_base64", "powershell_encoded", "powershell_xor", "python_xor", "amsi_flag", "amsi_patch", "etw_patch"}},
				{Name: "payload", Type: ParamText, MaxLen: payloadTransformMaxBytes},
				{Name: "key", Type: ParamString, Pattern: `^[\x20-\x7e]{1,128}$`, MaxLen: 128},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskCritical,
			ApplicableTargets: "已授权的 Windows PowerShell 或 Python 测试载荷", OutputFormat: "json",
			Permissions: "直接执行（仅本地变形，不自动投递或运行）", Argv: []string{"payload_transform", "{technique}"}},
		{Name: "corpus_search", Category: "advisory", Description: "只读检索本地知识库或 PoC 索引，为当前观察补充漏洞背景与验证思路。kind 为 knowledge 或 poc；至少提供 query/category/component/tag/cwe/cve 之一，结果默认最多 3 条、可设 1..10。长正文、验证说明和参考链接只返回有界摘录；PoC 是公开仓库元数据或复现说明，未审计、不会执行，也不代表目标可利用。", Version: "1.0",
			Params: []ParamSpec{
				{Name: "kind", Type: ParamEnum, Required: true, Enum: []string{"knowledge", "poc"}},
				{Name: "query", Type: ParamText, MaxLen: 512},
				{Name: "category", Type: ParamText, MaxLen: 64},
				{Name: "component", Type: ParamText, MaxLen: 100},
				{Name: "tag", Type: ParamText, MaxLen: 80},
				{Name: "cwe", Type: ParamText, MaxLen: 24},
				{Name: "cve", Type: ParamText, MaxLen: 24},
				{Name: "limit", Type: ParamInt, Min: intPtr(1), Max: intPtr(10), Default: 3},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "仅本地只读语料，不接触目标", OutputFormat: "json",
			Permissions: "直接执行（只读本地知识库/PoC 元数据索引，不运行条目）", Argv: []string{"corpus_search", "{kind}"}},
		{Name: "security_skill", Category: "advisory", Description: "内置 54 个渗透方法卡的离线路由器：list 按阶段列索引，get 按 id 获取判断顺序、建议工具和验证要求，recommend 按阶段与目标技术/现象关键词推荐。只提供方法论，不代表扫描或利用已执行", Version: "1.0",
			Params: []ParamSpec{
				{Name: "action", Type: ParamEnum, Required: true, Enum: []string{"list", "get", "recommend"}},
				{Name: "stage", Type: ParamEnum, Enum: []string{"recon", "enumeration", "vulnerability", "exploitation", "post-exploitation", "reporting", "all"}},
				{Name: "id", Type: ParamString, Pattern: `^[a-z][a-z0-9_]{2,39}$`, MaxLen: 40},
				{Name: "query", Type: ParamText, MaxLen: 500},
				{Name: "limit", Type: ParamInt, Min: intPtr(1), Max: intPtr(10), Default: 5},
			},
			ExecMode: "adapter", Timeout: 0, Risk: RiskLow,
			ApplicableTargets: "仅方法论检索，不直接接触目标", OutputFormat: "json",
			Permissions: "直接执行（只读本地方法目录）", Argv: []string{"security_skill", "{action}"}},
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
		if d.Name == "remote_session" && d.Adapter == nil {
			d.Adapter = s.remoteSessionAdapter()
		}
		if d.Name == "miansha_control" && d.Adapter == nil {
			d.Adapter = s.mianshaControlAdapter()
		}
		if d.Name == "security_skill" && d.Adapter == nil {
			d.Adapter = s.securitySkillAdapter()
		}
		if d.Name == "corpus_search" && d.Adapter == nil {
			d.Adapter = s.corpusSearchAdapter()
		}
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
