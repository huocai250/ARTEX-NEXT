// 工具系统（Phase 7）。作者：火柴(huocai250)
// 参考项目：ARTEX（旧工具/MCP/Skills 执行层）、ARTEX-Pro、
// artex-Intranet-Extended-Edition、ARTEX-Pro-wpsec。许可证：AGPL-3.0。
// 按 V4.0 第十一章：统一 Tool Registry，每个工具注册名称/类别/版本/路径/
// 参数 Schema/平台/架构/执行方式/超时/风险/适用目标/输出格式/权限/错误处理；
// Agent 不得直接拼接任意系统命令，必须经参数验证、范围校验、执行策略检查；
// 输出统一 ToolResult 并保留原始输出（脱敏截断后）。
// 安全：执行器可注入，默认无执行器时明确报不可用不假装成功；命令以参数数组
// 构建不用 shell；空 Scope 全拒、越界拒；CRITICAL 默认关；HIGH+ 审批；
// 风险以注册表为准，不信任建议方自报等级。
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

// ParamType 参数类型。target 类型额外做范围校验与 flag 注入防护。
type ParamType string

const (
	ParamString ParamType = "string"
	ParamInt    ParamType = "int"
	ParamBool   ParamType = "bool"
	ParamEnum   ParamType = "enum"
	ParamTarget ParamType = "target"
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
}

// CommandRunner 可注入执行器。测试用 mock；生产用 ExecRunner（参数数组，无 shell）。
type CommandRunner interface {
	Run(ctx context.Context, argv []string) (stdout string, exitCode int, err error)
}

// ExecRunner 真实执行器：exec.CommandContext 参数数组，禁止 shell 拼接。
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, argv []string) (string, int, error) {
	if len(argv) == 0 {
		return "", -1, errors.New("next: 空命令")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, err := cmd.Output()
	code := 0
	if err != nil {
		code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			out = append(out, ee.Stderr...)
		}
		if ctx.Err() != nil {
			return string(out), code, ctx.Err()
		}
	}
	return string(out), code, err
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
	Runner    CommandRunner // 可空：为空时执行明确报 unavailable
	Audit     ToolAuditStore
	MaxOutput int // 原始输出保留上限字节，默认 64KiB，超出截断并标注
	Now       func() time.Time

	mu   sync.RWMutex
	defs map[string]ToolDef
}

func NewToolSystem(reg *ToolRegistry) *ToolSystem {
	if reg == nil {
		reg = NewToolRegistry()
	}
	return &ToolSystem{Registry: reg, MaxOutput: 64 << 10, Now: time.Now, defs: map[string]ToolDef{}}
}

// RegisterDef 注册工具定义并同步进 ToolRegistry（参谋/续跳风险校验读同一表）。
func (s *ToolSystem) RegisterDef(d ToolDef) error {
	if d.Name == "" || d.Category == "" {
		return errors.New("next: 工具 name/category 必填")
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
	s.mu.Lock()
	s.defs[d.Name] = d
	s.mu.Unlock()
	def := d
	return s.Registry.Register(ToolSpec{
		Name: d.Name, Description: d.Description, Risk: d.Risk,
		Targets: func(args map[string]any) []string { return targetArgs(def, args) },
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			// 经 Registry.Execute 进入时范围/审批已过；此处仍做参数校验。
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
func (s *ToolSystem) Health(name string) (bool, string) {
	d, ok := s.def(name)
	if !ok {
		return false, "未注册"
	}
	if len(d.Platforms) > 0 && !containsStr(d.Platforms, runtime.GOOS) {
		return false, "不支持当前平台 " + runtime.GOOS
	}
	if len(d.Arch) > 0 && !containsStr(d.Arch, runtime.GOARCH) {
		return false, "不支持当前架构 " + runtime.GOARCH
	}
	if d.Path == "" {
		return false, "未安装（无路径）"
	}
	if _, err := exec.LookPath(d.Path); err != nil {
		return false, "未找到可执行文件 " + d.Path
	}
	return true, "ok"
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
				out[p.Name] = p.Default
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
		if strings.ContainsAny(str, shellMeta) {
			return nil, fmt.Errorf("%w: %s 含注入字符", ErrParamInvalid, p.Name)
		}
		if p.Type == ParamTarget {
			if str == "" || strings.HasPrefix(str, "-") || !targetPattern.MatchString(str) {
				return nil, fmt.Errorf("%w: %s 目标格式无效", ErrParamInvalid, p.Name)
			}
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
	if len(d.Argv) == 0 {
		return nil, fmt.Errorf("%w: %s 无命令模板", ErrToolUnavailable, d.Name)
	}
	argv := make([]string, len(d.Argv))
	for i, tok := range d.Argv {
		if strings.HasPrefix(tok, "{") && strings.HasSuffix(tok, "}") {
			name := tok[1 : len(tok)-1]
			v, ok := args[name]
			if !ok {
				return nil, fmt.Errorf("%w: 命令模板缺参数 %s", ErrParamInvalid, name)
			}
			argv[i] = fmt.Sprint(v)
		} else {
			argv[i] = tok
		}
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
}

// ExecuteSuggestion 建议→校验→审批→执行→结构化结果。证据必填，风险以注册表为准。
func (s *ToolSystem) ExecuteSuggestion(ctx context.Context, task *Task, sug ToolSuggestion) (ToolResult, error) {
	if len(sug.EvidenceRefs) == 0 {
		res := s.denied(task, sug, RiskLow, ErrEvidenceMissing)
		return res, ErrEvidenceMissing
	}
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
	if err := s.gate(ctx, task, d, args); err != nil {
		return s.denied(task, sug, d.Risk, err), err
	}
	return s.execute(ctx, task, sug.Source, d, args, sug.EvidenceRefs)
}

// ExecutePlan 执行参谋/续跳的 PlanTask（Tool/Target/Parameters/Evidence）。
func (s *ToolSystem) ExecutePlan(ctx context.Context, task *Task, plan PlanTask, source string) (ToolResult, error) {
	return s.ExecuteSuggestion(ctx, task, ToolSuggestion{
		Source: source, Tool: plan.Tool, Target: plan.Target,
		Args: plan.Parameters, EvidenceRefs: plan.Evidence, ClaimedRisk: plan.RiskLevel,
	})
}

// gate 执行层门控顺序：CRITICAL 开关 → 参数校验 → 范围校验 → 审批。
func (s *ToolSystem) gate(ctx context.Context, task *Task, d ToolDef, args map[string]any) error {
	if d.Risk == RiskCritical && !s.Registry.EnableCritical {
		return fmt.Errorf("%w: %s", ErrCriticalOff, d.Name)
	}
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
	scope := Scope{}
	if task != nil {
		scope = task.Scope
	}
	for _, target := range targetArgs(d, args) {
		if !scope.Allows(target) {
			return fmt.Errorf("%w: %s -> %s", ErrOutOfScope, d.Name, target)
		}
	}
	if d.Risk >= s.Registry.ApproveFrom {
		if s.Registry.Approver == nil {
			return fmt.Errorf("%w: %s（未配置审批器）", ErrNotApproved, d.Name)
		}
		ok, err := s.Registry.Approver(ctx, d.Name, d.Risk, args)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotApproved, d.Name)
		}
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
	s.audit(task, sug.Source, sug.Tool, sug.Target, risk, "denied", err.Error(), sug.EvidenceRefs, sug.Args, -1, 0)
	return res
}

// execute 实际运行（门控已过或经 Registry 进入）：超时、解析、脱敏截断、审计。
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
		s.audit(task, source, d.Name, target, d.Risk, status, res.Error, evidence, args, res.ExitCode, res.EndTime.Sub(start).Milliseconds())
		return res, err
	}
	clean, err := ValidateArgs(d, args)
	if err != nil {
		res.ExitCode = -1
		return finish("denied", err)
	}
	if s.Runner == nil {
		res.ExitCode = -1
		return finish("unavailable", fmt.Errorf("%w: %s", ErrToolUnavailable, d.Name))
	}
	argv, err := BuildArgv(d, clean)
	if err != nil {
		res.ExitCode = -1
		return finish("unavailable", err)
	}
	runCtx := ctx
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	raw, code, runErr := s.Runner.Run(runCtx, argv)
	res.ExitCode = code
	res.RawOutput = s.capOutput(Redact(raw))
	if runCtx.Err() == context.DeadlineExceeded {
		return finish("timeout", fmt.Errorf("next: 工具 %s 超时", d.Name))
	}
	if runErr != nil {
		return finish("error", runErr)
	}
	var parsed any
	var findings []any
	if d.Parse != nil {
		parsed, findings, err = d.Parse(raw)
	} else {
		parsed, findings, err = ParseOutput(d.OutputFormat, raw)
	}
	if err != nil {
		return finish("error", err)
	}
	res.ParsedOutput = parsed
	res.Findings = findings
	return finish("ok", nil)
}

func (s *ToolSystem) capOutput(raw string) string {
	if s.MaxOutput > 0 && len(raw) > s.MaxOutput {
		return raw[:s.MaxOutput] + "\n...[truncated]"
	}
	return raw
}

func (s *ToolSystem) audit(task *Task, source, tool, target string, risk RiskLevel, status, reason string, evidence []string, args map[string]any, code int, durMS int64) {
	if s.Audit == nil {
		return
	}
	taskID := ""
	if task != nil {
		taskID = task.ID
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	_ = s.Audit.SaveToolAudit(context.Background(), ToolAuditRecord{
		TaskID: taskID, ToolName: tool, Source: source, Target: target,
		Risk: risk.String(), Status: status, Reason: Redact(reason),
		Evidence: evidence, ArgKeys: keys, ExitCode: code, DurationMS: durMS, At: s.Now(),
	})
}

// BuiltinTools 内置工具定义清单：只有定义与适配模板，不捆绑真实攻击载荷；
// Path 为空表示未安装，Health 明确报 unavailable，部署时按平台配置路径。
func BuiltinTools() []ToolDef {
	target := ParamSpec{Name: "target", Type: ParamTarget, Required: true, MaxLen: 255}
	return []ToolDef{
		{Name: "dns_lookup", Category: "recon", Description: "DNS 记录查询", Version: "1.0",
			Params: []ParamSpec{target, {Name: "record_type", Type: ParamEnum, Enum: []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}, Default: "A"}},
			ExecMode: "adapter", Timeout: 15 * time.Second, Risk: RiskLow,
			ApplicableTargets: "域名", OutputFormat: "json", Argv: []string{"dns_lookup", "{record_type}", "{target}"}},
		{Name: "http_probe", Category: "recon", Description: "HTTP 服务探测（状态/标题/指纹）", Version: "1.0",
			Params: []ParamSpec{target, {Name: "timeout_sec", Type: ParamInt, Min: intPtr(1), Max: intPtr(60), Default: 10}},
			ExecMode: "adapter", Timeout: 30 * time.Second, Risk: RiskMedium,
			ApplicableTargets: "URL/主机", OutputFormat: "json", Argv: []string{"http_probe", "{target}"}},
		{Name: "port_scan", Category: "recon", Description: "端口扫描（授权范围）", Version: "1.0",
			Params: []ParamSpec{target, {Name: "ports", Type: ParamString, Pattern: `^[0-9,\-]+$`, MaxLen: 128, Default: "top100"}},
			ExecMode: "adapter", Timeout: 5 * time.Minute, Risk: RiskMedium,
			ApplicableTargets: "IP/主机", OutputFormat: "json", Argv: []string{"port_scan", "{target}", "{ports}"}},
		{Name: "tls_check", Category: "config", Description: "TLS 证书与配置检查", Version: "1.0",
			Params: []ParamSpec{target},
			ExecMode: "adapter", Timeout: 30 * time.Second, Risk: RiskLow,
			ApplicableTargets: "域名:443", OutputFormat: "json", Argv: []string{"tls_check", "{target}"}},
		{Name: "service_fingerprint", Category: "recon", Description: "服务版本指纹识别", Version: "1.0",
			Params: []ParamSpec{target},
			ExecMode: "adapter", Timeout: 2 * time.Minute, Risk: RiskMedium,
			ApplicableTargets: "IP:端口", OutputFormat: "json", Argv: []string{"service_fingerprint", "{target}"}},
		{Name: "vuln_scan", Category: "vuln", Description: "受控漏洞扫描（高风险需审批）", Version: "1.0",
			Params: []ParamSpec{target, {Name: "profile", Type: ParamEnum, Enum: []string{"safe", "standard"}, Default: "safe"}},
			ExecMode: "adapter", Timeout: 15 * time.Minute, Risk: RiskHigh,
			ApplicableTargets: "授权目标", OutputFormat: "json", Permissions: "HIGH 审批",
			Argv: []string{"vuln_scan", "{profile}", "{target}"}},
		{Name: "credential_audit", Category: "audit", Description: "凭据暴露审计（只查位置不收集明文）", Version: "1.0",
			Params: []ParamSpec{target},
			ExecMode: "adapter", Timeout: 5 * time.Minute, Risk: RiskHigh,
			ApplicableTargets: "授权主机", OutputFormat: "json", Permissions: "HIGH 审批",
			Argv: []string{"credential_audit", "{target}"}},
		{Name: "lateral_validation", Category: "validation", Description: "授权横向移动受控验证（CRITICAL 默认关）", Version: "1.0",
			Params: []ParamSpec{target},
			ExecMode: "adapter", Timeout: 10 * time.Minute, Risk: RiskCritical,
			ApplicableTargets: "授权内网", OutputFormat: "json", Permissions: "专项授权+审批",
			Argv: []string{"lateral_validation", "{target}"}},
		{Name: "asset_import", Category: "data", Description: "资产清单导入整理", Version: "1.0",
			Params: []ParamSpec{{Name: "source", Type: ParamEnum, Enum: []string{"manual", "file", "api"}, Default: "manual"}},
			ExecMode: "adapter", Timeout: time.Minute, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"asset_import", "{source}"}},
		{Name: "report_generate", Category: "report", Description: "报告生成", Version: "1.0",
			Params: []ParamSpec{{Name: "format", Type: ParamEnum, Enum: []string{"md", "html", "json"}, Default: "md"}},
			ExecMode: "adapter", Timeout: 2 * time.Minute, Risk: RiskLow,
			OutputFormat: "json", Argv: []string{"report_generate", "{format}"}},
	}
}

func intPtr(n int) *int { return &n }

// RegisterBuiltins 注册全部内置工具定义。
func (s *ToolSystem) RegisterBuiltins() error {
	for _, d := range BuiltinTools() {
		if err := s.RegisterDef(d); err != nil {
			return err
		}
	}
	return nil
}
