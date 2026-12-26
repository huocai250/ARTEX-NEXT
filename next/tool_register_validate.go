// 第四轮修复 S1：外部工具注册校验。作者：火柴(huocai250)，AGPL-3.0。
// tools/register 已升 admin（api_common.requiredRole）；此处再降 RCE 面：
// 禁覆盖内置/已注册、Path 禁解释器与 shell、Argv 禁 shell 元字符与
// 执行类 flag、字面量 token 禁硬编码网络目标（防绕 Scope 把目标
// 写死在模板里）。
// 第五轮放宽：admin 可注册 ssh 类（ssh/scp/sftp）与无 target
// 参数的工具，风险下限 HIGH 审批兜底。
// 第六轮放宽：admin 经 tools/register 可注册解释器类
// （python/bash/node 等，含 -c/-e 执行类 flag 模板），风险
// 下限 HIGH、声明 CRITICAL 时受 CRITICAL 总开关+审批双门控；
// 第七轮放宽：插件目录为本地显式配置面，同样允许解释器类
// （风险下限 HIGH）；名称大小写/点/单字符、缺省类别 custom、
// 相对路径（拒 .. 穿越）、占位符嵌入 token 均可注册。
package next

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var externalToolNamePat = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.\-]{0,63}$`) // 第七轮放宽：大小写/点/单字符名

// interpreterBinaries 外部工具 Path 禁用的解释器/shell/包装器：
// 这类二进制配 -c/-e 等参数即任意命令执行，注册面直接拒绝。
var interpreterBinaries = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true,
	"ksh": true, "csh": true, "tcsh": true, "powershell": true, "pwsh": true,
	"cmd": true, "command": true, "env": true, "xargs": true, "eval": true,
	"python": true, "python2": true, "python3": true, "perl": true,
	"ruby": true, "node": true, "deno": true, "bun": true, "php": true,
	"lua": true, "tclsh": true, "rscript": true, "groovy": true,
	"osascript": true, "cscript": true, "wscript": true, "mshta": true,
	"rundll32": true, "regsvr32": true, "awk": true, "gawk": true,
	"mawk": true, "busybox": true, "su": true, "sudo": true, "doas": true,
	"docker": true, "podman": true, "kubectl": true,
}

// remoteShellBinaries ssh 类远程会话/传输二进制：admin 可注册
// （第五轮放宽），但风险下限 HIGH、执行须审批。
var remoteShellBinaries = map[string]bool{
	"ssh": true, "scp": true, "sftp": true, "sshpass": true,
}

// execFlags Argv 字面量禁用的执行类 flag（把工具变任意命令执行）。
var execFlags = map[string]bool{
	"-c": true, "-e": true, "--eval": true, "-exec": true,
	"--exec": true, "eval": true, "--command": true,
}

// ValidateExternalToolDef 校验外部注册的工具定义（非 admin
// 口径：解释器类拒绝；插件目录走 admin 口径，见 plugins.go）。
func ValidateExternalToolDef(d ToolDef) error {
	return validateExternalToolDef(d, false)
}

// ValidateExternalToolDefAdmin admin 注册口径（第六轮放宽）：
// 解释器类与执行类 flag 模板允许，风险下限见 ExternalToolRiskFloor。
func ValidateExternalToolDefAdmin(d ToolDef) error {
	return validateExternalToolDef(d, true)
}

func validateExternalToolDef(d ToolDef, allowInterpreter bool) error {
	if !externalToolNamePat.MatchString(d.Name) {
		return fmt.Errorf("next: 外部工具名 %q 无效（字母开头，字母数字_.-，1-64 位）", d.Name)
	}
	if builtinToolNames()[d.Name] {
		return fmt.Errorf("next: 工具名 %s 为内置工具，禁止外部注册覆盖", d.Name)
	}
	if d.Category == "" {
		d.Category = "custom" // 第七轮放宽：缺省类别不再拒绝注册
	}
	if !validRisk(d.Risk) {
		return fmt.Errorf("next: 外部工具 %s 风险等级无效", d.Name)
	}
	if d.Adapter != nil || d.Parse != nil {
		return fmt.Errorf("next: 外部工具 %s 不得携带进程内适配器/解析器", d.Name)
	}
	// Path：绝对路径或裸二进制名；禁相对目录穿越与 shell 元字符。
	path := strings.TrimSpace(d.Path)
	if path == "" {
		return fmt.Errorf("next: 外部工具 %s 必须声明 Path（外部二进制）", d.Name)
	}
	if strings.ContainsAny(path, ";|&$`\\<>\"'\n\r ") {
		return fmt.Errorf("next: 外部工具 %s Path 含非法字符", d.Name)
	}
	// 第七轮放宽：相对路径（./tools/x、tools/x）允许，仅拒
	// .. 穿越组件（插件目录内工具常见形态）。
	if strings.Contains(path, "/") && !filepath.IsAbs(path) {
		for _, part := range strings.Split(filepath.ToSlash(path), "/") {
			if part == ".." {
				return fmt.Errorf("next: 外部工具 %s Path 含 .. 穿越，拒绝 %q", d.Name, path)
			}
		}
	}
	base := binaryName(path)
	// python3.11 / python-3 等变体同样判定。
	baseStem := strings.TrimRight(base, "0123456789.-_")
	if (interpreterBinaries[base] || interpreterBinaries[baseStem]) && !allowInterpreter {
		return fmt.Errorf("next: 外部工具 %s Path %q 为解释器/shell/包装器，拒绝注册（任意命令执行面；admin 经 tools/register 可注册，风险下限 HIGH）", d.Name, path)
	}
	if len(d.Argv) == 0 {
		return fmt.Errorf("next: 外部工具 %s 必须声明 Argv 模板", d.Name)
	}
	// target 参数（若声明）占位符必须进 argv，目标才能逐次查 Scope；
	// 无 target 工具 admin 可注册（第五轮放宽），风险下限 HIGH 兜底。
	targetParams := map[string]bool{}
	for _, p := range d.Params {
		if p.Type == ParamTarget {
			targetParams[p.Name] = true
		}
	}
	targetInArgv := false
	for i, tok := range d.Argv {
		if tok == "" {
			return fmt.Errorf("next: 外部工具 %s argv[%d] 为空", d.Name, i)
		}
		if strings.ContainsAny(tok, ";|&$`\\<>\"'\n\r") {
			return fmt.Errorf("next: 外部工具 %s argv[%d] %q 含 shell 元字符", d.Name, i, tok)
		}
		if execFlags[strings.ToLower(tok)] && !allowInterpreter {
			return fmt.Errorf("next: 外部工具 %s argv 含执行类 flag %q，拒绝（admin 注册解释器类除外）", d.Name, tok)
		}
		// 第七轮放宽：占位符可嵌入 token（--url={target}、
		// {target}:443）；argv[0] 任意字面量（BuildArgv 以
		// Path 替换，不构成执行面）。
		names := argvPlaceholderNames(tok)
		for _, name := range names {
			if targetParams[name] {
				targetInArgv = true
			}
		}
		if i == 0 {
			continue
		}
		// 字面量部分禁硬编码网络目标，防把越界目标写死绕 Scope
		// （剥占位符后查，https://{target}/ 合法、https://evil.com/{target} 拒）。
		literal := tok
		for _, name := range names {
			literal = strings.ReplaceAll(literal, "{"+name+"}", "")
		}
		literal = strings.ReplaceAll(literal, "://", " ")
		if targets := ExtractTargets(literal); len(targets) > 0 {
			return fmt.Errorf("next: 外部工具 %s argv 字面量 %q 含硬编码目标 %v，目标必须经 target 参数传入并查 Scope", d.Name, tok, targets)
		}
	}
	if len(targetParams) > 0 && !targetInArgv {
		return fmt.Errorf("next: 外部工具 %s 的 target 占位符必须出现在 argv 中", d.Name)
	}
	return validateArgvTemplate(d)
}

// ExternalToolRiskFloor 外部工具风险下限：解释器类（第六轮）、
// ssh 类与无 target 工具至少 HIGH（执行须绑定审批）；声明
// CRITICAL 不降级，受 CRITICAL 总开关+审批双门控。其余按声明。
func ExternalToolRiskFloor(d ToolDef) RiskLevel {
	base := binaryName(d.Path)
	stem := strings.TrimRight(base, "0123456789.-_")
	hasTarget := false
	for _, p := range d.Params {
		if p.Type == ParamTarget {
			hasTarget = true
		}
	}
	if interpreterBinaries[base] || interpreterBinaries[stem] ||
		remoteShellBinaries[base] || remoteShellBinaries[stem] || !hasTarget {
		return RiskHigh
	}
	return RiskLow
}

// IsInterpreterToolDef 工具 Path 是否解释器类（admin 注册判定）。
func IsInterpreterToolDef(d ToolDef) bool {
	base := binaryName(d.Path)
	stem := strings.TrimRight(base, "0123456789.-_")
	return interpreterBinaries[base] || interpreterBinaries[stem]
}

// RegisterExternalDef 外部注册入口（非 admin）：解释器类拒绝。
func (s *ToolSystem) RegisterExternalDef(d ToolDef) error {
	return s.registerExternalDef(d, false)
}

// RegisterExternalDefAdmin admin 注册入口（tools/register 与
// 插件目录，第六/七轮放宽）：解释器类允许，风险下限 HIGH。
func (s *ToolSystem) RegisterExternalDefAdmin(d ToolDef) error {
	return s.registerExternalDef(d, true)
}

func (s *ToolSystem) registerExternalDef(d ToolDef, allowInterpreter bool) error {
	if d.Category == "" {
		d.Category = "custom"
	}
	if err := validateExternalToolDef(d, allowInterpreter); err != nil {
		return err
	}
	if floor := ExternalToolRiskFloor(d); d.Risk < floor {
		d.Risk = floor
	}
	if d.ExecMode == "" {
		d.ExecMode = "command"
	}
	return s.RegisterDef(d)
}
