// 第十三轮修复 S1（旧路径门）：作者：火柴(huocai250)，AGPL-3.0。
//   - 危险环境变量（LD_*/DYLD_*/PATH/BASH_ENV/ENV/NODE_OPTIONS/
//     PYTHONSTARTUP/RUBYOPT/PERL5OPT/JAVA_TOOL_OPTIONS/GIT_SSH*/
//     LESSOPEN/*PAGER 等）赋值按未知代码执行处理：命令前缀赋值、
//     export/declare/local/readonly/typeset、env/sudo 形态、
//     脚本内容内赋值同口径，须绑定 HIGH 审批或 Contained。
//     此前 LD_PRELOAD=/tmp/x.so ls / export PATH=/tmp:$PATH; ls
//     被当纯本地命令免审批放行，可劫持后续任意命令执行。
//   - git -c 危险键（core.sshCommand/core.pager/core.fsmonitor/
//     credential.helper/filter.*/diff.external/protocol.ext.allow
//     等）、--config-env、ext:: 传输、--upload-pack 按未知代码
//     执行；ssh/scp/sftp/rsync 的 ProxyCommand/LocalCommand/
//     KnownHostsCommand/Match exec（含 -F 配置文件内容）同口径。
//   - nmap --script 本地脚本文件（路径形态或工作目录内同名
//     .nse）扫内容：NSE 是 Lua 代码执行，文件内目标并入 Scope
//     校验；路径形态脚本不可读 fail-closed。内置脚本名
//     （vulners/http-*.nse 无本地文件）维持原口径。
//   - 未知命令取消纯字母/数据配置免审批（legacy_gate_listener.go
//     unknownCodeExec 第十三轮口径）。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// dangerousEnvNames 精确名单：赋值即改变后续命令的加载/执行
// 路径、启动文件、解释器选项或外部程序选择。
var dangerousEnvNames = map[string]bool{
	"PATH": true, "BASH_ENV": true, "ENV": true, "ZDOTDIR": true,
	"SHELLOPTS": true, "BASHOPTS": true, "IFS": true, "CDPATH": true,
	"NODE_OPTIONS": true, "NODE_PATH": true,
	"PYTHONSTARTUP": true, "PYTHONPATH": true, "PYTHONHOME": true,
	"PYTHONBREAKPOINT": true, "PYTHONINSPECT": true,
	"RUBYOPT": true, "RUBYLIB": true,
	"PERL5OPT": true, "PERL5LIB": true, "PERLLIB": true,
	"JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true,
	"JDK_JAVA_OPTIONS": true, "CLASSPATH": true,
	"LESSOPEN": true, "LESSCLOSE": true,
	"GIT_CONFIG_GLOBAL": true, "GIT_CONFIG_SYSTEM": true,
	"GIT_CONFIG_COUNT": true, "GIT_EXTERNAL_DIFF": true,
	"GIT_ASKPASS": true, "SSH_ASKPASS": true, "SUDO_ASKPASS": true,
	"OPENSSL_CONF": true, "OPENSSL_ENGINES": true,
	"GCONV_PATH": true, "LOCPATH": true, "NLSPATH": true,
	"HOSTALIASES": true, "RESOLV_HOST_CONF": true, "TZDIR": true,
	"PHPRC": true, "PHP_INI_SCAN_DIR": true,
	"LUA_PATH": true, "LUA_CPATH": true, "LUA_INIT": true,
	"GEM_PATH": true, "GEM_HOME": true, "BUNDLE_GEMFILE": true,
	"RUSTC_WRAPPER": true, "RUSTC_WORKSPACE_WRAPPER": true,
	"GOFLAGS": true, "MAKEFLAGS": true, "MFLAGS": true,
	"CC": true, "CXX": true, "AR": true, "LD": true,
	"EDITOR": true, "VISUAL": true, "BROWSER": true,
	"TERMINFO": true, "TERMINFO_DIRS": true, "TERMCAP": true,
	"MANPATH": true, "INFOPATH": true,
	"XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true,
	"HOME": true, "SHELL": true,
}

// dangerousEnvName 变量名是否危险：精确名单 + LD_*/DYLD_*
// 前缀 + GIT_SSH* 前缀 + *PAGER 后缀 + *_ASKPASS 后缀 +
// GIT_CONFIG_KEY_*/VALUE_*（-c 等价注入）。
func dangerousEnvName(name string) bool {
	n := strings.ToUpper(strings.TrimSpace(name))
	if dangerousEnvNames[n] {
		return true
	}
	if strings.HasPrefix(n, "LD_") || strings.HasPrefix(n, "DYLD_") ||
		strings.HasPrefix(n, "GIT_SSH") ||
		strings.HasPrefix(n, "GIT_CONFIG_KEY_") ||
		strings.HasPrefix(n, "GIT_CONFIG_VALUE_") {
		return true
	}
	if strings.HasSuffix(n, "PAGER") || strings.HasSuffix(n, "_ASKPASS") {
		return true
	}
	return false
}

var envAssignPat = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\+?=`)

// dangerousEnvAssign 词是否为危险变量赋值，返回变量名。
func dangerousEnvAssign(w string) (string, bool) {
	m := envAssignPat.FindStringSubmatch(strings.Trim(w, `"'`))
	if m == nil {
		return "", false
	}
	if dangerousEnvName(m[1]) {
		return strings.ToUpper(m[1]), true
	}
	return "", false
}

// dangerousEnvExec 命令文本危险环境变量赋值判定：只认命令位
// 形态（前缀赋值/export 类/env/sudo 赋值），echo "LD_PRELOAD=x"
// 等纯文本参数不误报。返回 (描述, 是否命中)。
func dangerousEnvExec(detail string) (string, bool) {
	for _, words := range quoteAwareSegments(detail) {
		if what, ok := dangerousEnvSegment(words); ok {
			return what, true
		}
		// env -S 'LD_PRELOAD=x ls'、bash -c 'export LD_PRELOAD=x; ls'、
		// eval "export ..."：拆分串词已平铺在段内，段首扫描
		// 覆盖不到，逐词补查 export/env/sudo 等词位后缀与
		// -c/eval 后的赋值词。
		for i, w := range words {
			switch baseCommand(strings.ReplaceAll(w, "\\", "/")) {
			case "env", "export", "declare", "local", "readonly",
				"typeset", "sudo", "doas", "setenv":
				if what, ok := dangerousEnvSegment(words[i:]); ok {
					return what, true
				}
			}
			if i > 0 && (words[i-1] == "-c" || words[i-1] == "eval" ||
				words[i-1] == "exec") {
				if name, ok := dangerousEnvAssign(w); ok {
					return name + " 危险环境变量赋值", true
				}
			}
		}
	}
	return "", false
}

// dangerousEnvSegment 单段判定：段首连续赋值、export 类、
// env/sudo 后赋值。
func dangerousEnvSegment(words []string) (string, bool) {
	i := 0
	// 段首连续赋值（含单独赋值段 export 等价持久化）。
	for i < len(words) {
		if name, ok := dangerousEnvAssign(words[i]); ok {
			return name + " 危险环境变量赋值", true
		}
		if envAssignPat.MatchString(words[i]) {
			i++
			continue
		}
		break
	}
	if i >= len(words) {
		return "", false
	}
	head := baseCommand(strings.ReplaceAll(words[i], "\\", "/"))
	switch head {
	case "export", "declare", "local", "readonly", "typeset":
		for _, a := range words[i+1:] {
			if a == "-p" || a == "--print" {
				continue // 只打印不赋值
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if name, ok := dangerousEnvAssign(a); ok {
				return name + " 危险环境变量赋值（" + head + "）", true
			}
			// export LD_PRELOAD（无值）：把已设值导出给子进程。
			if head == "export" && dangerousEnvName(a) {
				return strings.ToUpper(a) + " 危险环境变量导出", true
			}
		}
	case "env":
		return dangerousEnvArgs(words[i+1:])
	case "sudo", "doas":
		// sudo VAR=val cmd / sudo env VAR=val cmd。
		for _, a := range words[i+1:] {
			if name, ok := dangerousEnvAssign(a); ok {
				return name + " 危险环境变量赋值（sudo）", true
			}
			if baseCommand(a) == "env" {
				continue
			}
			if !strings.HasPrefix(a, "-") && !envAssignPat.MatchString(a) {
				break // 真命令已出现，其后是参数
			}
		}
	case "setenv":
		if i+1 < len(words) && dangerousEnvName(words[i+1]) {
			return strings.ToUpper(words[i+1]) + " 危险环境变量赋值（setenv）", true
		}
	}
	return "", false
}

// dangerousEnvArgs env 参数区判定：赋值在真命令之前；
// -u/--unset 解除危险变量是安全形态，不拦。
func dangerousEnvArgs(args []string) (string, bool) {
	for k := 0; k < len(args); k++ {
		a := args[k]
		if a == "--" {
			// env -- VAR=val cmd：-- 后赋值仍是 env 赋值。
			continue
		}
		if a == "-u" || a == "--unset" {
			k++ // 跳过被解除的变量名
			continue
		}
		if strings.HasPrefix(a, "--unset=") || strings.HasPrefix(a, "-u") && len(a) > 2 {
			continue
		}
		if name, ok := dangerousEnvAssign(a); ok {
			return name + " 危险环境变量赋值（env）", true
		}
		if envAssignPat.MatchString(a) || strings.HasPrefix(a, "-") {
			continue
		}
		break // 真命令出现，其后参数不算赋值
	}
	return "", false
}

// --- git -c 危险键 ---

// gitDangerousKey git 配置键是否可导致命令执行/传输劫持。
func gitDangerousKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case "core.sshcommand", "core.pager", "core.fsmonitor",
		"core.hookspath", "core.gitproxy", "core.editor",
		"core.askpass", "core.alternaterefscommand",
		"core.attributesfile", "core.excludesfile",
		"credential.helper", "protocol.ext.allow",
		"protocol.allow", "diff.external", "sequence.editor",
		"merge.conflictstyle", "include.path",
		"uploadpack.packobjectshook", "receive.fsckobjects",
		"http.proxy", "https.proxy", "core.sshvariant":
		return true
	}
	// pager.<cmd> / diff.<driver>.command|textconv /
	// merge.<driver>.driver / filter.<driver>.clean|smudge|process /
	// credential.<url>.helper / alias.*（! 外部命令）/
	// submodule.<name>.update（! 命令）/ includeIf.*.path。
	if strings.HasPrefix(k, "pager.") || strings.HasPrefix(k, "alias.") ||
		strings.HasPrefix(k, "includeif.") {
		return true
	}
	parts := strings.Split(k, ".")
	if len(parts) >= 3 {
		last := parts[len(parts)-1]
		switch parts[0] {
		case "diff":
			return last == "command" || last == "textconv"
		case "merge":
			return last == "driver"
		case "filter":
			return last == "clean" || last == "smudge" || last == "process"
		case "credential":
			return last == "helper"
		case "submodule":
			return last == "update"
		case "protocol":
			return last == "allow"
		}
	}
	return false
}

// gitDangerousExec git 段危险形态：-c key=val / -ckey=val /
// --config-env=key=ENV / --exec-path / ext:: 传输 /
// --upload-pack/--receive-pack/--config（clone）。
func gitDangerousExec(words []string, hi int) (string, bool) {
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		la := strings.ToLower(a)
		var kv string
		switch {
		case a == "-c" && k+1 < len(words):
			kv = words[k+1]
			k++
		case strings.HasPrefix(a, "-c") && len(a) > 2 && !strings.HasPrefix(a, "--"):
			kv = a[2:]
		case la == "--config" && k+1 < len(words):
			kv = words[k+1]
			k++
		case strings.HasPrefix(la, "--config="):
			kv = a[len("--config="):]
		case strings.HasPrefix(la, "--config-env="):
			kv = a[len("--config-env="):]
		case la == "--config-env" && k+1 < len(words):
			kv = words[k+1]
			k++
		case strings.HasPrefix(la, "--exec-path"):
			return "git --exec-path 执行路径劫持", true
		case la == "--upload-pack" || strings.HasPrefix(la, "--upload-pack=") ||
			la == "--receive-pack" || strings.HasPrefix(la, "--receive-pack=") ||
			(strings.HasPrefix(a, "-u") && len(a) > 2 && !strings.HasPrefix(a, "--") &&
				segmentHasWord(words, hi, "clone")):
			return "git --upload-pack/--receive-pack 执行命令", true
		case strings.HasPrefix(la, "ext::"):
			return "git ext:: 传输执行命令", true
		}
		if kv != "" {
			key := strings.SplitN(kv, "=", 2)[0]
			if gitDangerousKey(key) {
				return "git -c " + strings.ToLower(key) + " 危险配置键", true
			}
		}
	}
	return "", false
}

func segmentHasWord(words []string, hi int, want string) bool {
	for k := hi + 1; k < len(words); k++ {
		if strings.ToLower(words[k]) == want {
			return true
		}
	}
	return false
}

// --- ssh ProxyCommand/LocalCommand ---

var sshDangerousOpts = map[string]bool{
	"proxycommand": true, "localcommand": true,
	"knownhostscommand": true, "permitlocalcommand": true,
}

// sshDangerousExec ssh/scp/sftp/rsync 段危险选项：
// -oProxyCommand= / -o ProxyCommand=... / -F 配置文件
// （读内容查 ProxyCommand/LocalCommand/Match exec）。
func sshDangerousExec(words []string, hi int, workDir string) (string, bool) {
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		la := strings.ToLower(a)
		var opt string
		switch {
		case a == "-o" && k+1 < len(words):
			opt = words[k+1]
			k++
		case strings.HasPrefix(la, "-o") && len(a) > 2:
			opt = a[2:]
		case a == "-F" && k+1 < len(words):
			if what, ok := sshConfigDangerous(words[k+1], workDir); ok {
				return what, true
			}
			k++
		case strings.HasPrefix(a, "-F") && len(a) > 2 && !strings.HasPrefix(a, "--"):
			if what, ok := sshConfigDangerous(a[2:], workDir); ok {
				return what, true
			}
		case strings.Contains(la, "proxycommand=") ||
			strings.Contains(la, "localcommand="):
			// rsync -e 'ssh -oProxyCommand=...' 平铺形态。
			return "ssh ProxyCommand/LocalCommand 执行命令", true
		}
		if opt != "" {
			key := strings.ToLower(strings.TrimSpace(
				strings.FieldsFunc(opt, func(r rune) bool {
					return r == '=' || r == ' ' || r == '\t'
				})[0]))
			if sshDangerousOpts[key] {
				return "ssh -o " + key + " 执行命令", true
			}
		}
	}
	return "", false
}

// sshConfigDangerous 读 ssh 配置文件查危险指令；文件不可读
// 时 fail-closed（配置内容不可校验，ProxyCommand 可藏其中）。
func sshConfigDangerous(path, workDir string) (string, bool) {
	abs := resolveFullPath(path, workDir)
	data, err := os.ReadFile(abs)
	if err != nil {
		return "ssh -F 配置文件不可读（内容不可校验）", true
	}
	if what, ok := sshConfigContentDangerous(string(data)); ok {
		return what, true
	}
	return "", false
}

func sshConfigContentDangerous(content string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		key := strings.ToLower(strings.SplitN(f[0], "=", 2)[0])
		if sshDangerousOpts[key] {
			return "ssh 配置 " + key + " 执行命令", true
		}
		if key == "match" && strings.Contains(strings.ToLower(line), "exec") {
			return "ssh 配置 Match exec 执行命令", true
		}
		if key == "include" {
			return "ssh 配置 Include（内容不可全量校验）", true
		}
	}
	return "", false
}

// --- nmap --script 本地脚本文件 ---

// nmapScriptScan nmap 段 --script/--script-help/--datadir
// 本地文件判定：返回 (描述, 脚本内目标, 是否命中)。
// 内置脚本名/类别（无路径、本地无同名文件）不命中。
func nmapScriptScan(words []string, hi int, workDir string) (string, []string, bool) {
	var targets []string
	hit := ""
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		la := strings.ToLower(a)
		var val string
		switch {
		case la == "--script" || la == "--script-help" || la == "--datadir":
			if k+1 < len(words) {
				val = words[k+1]
				k++
			}
		case strings.HasPrefix(la, "--script="):
			val = a[len("--script="):]
		case strings.HasPrefix(la, "--script-help="):
			val = a[len("--script-help="):]
		case strings.HasPrefix(la, "--datadir="):
			val = a[len("--datadir="):]
		default:
			continue
		}
		if strings.HasPrefix(la, "--datadir") {
			// datadir 改变脚本/数据查找路径，可植入本地 NSE。
			if strings.Contains(val, "/") || strings.Contains(val, "\\") {
				hit = "nmap --datadir 本地目录脚本加载"
			}
			continue
		}
		for _, item := range strings.Split(val, ",") {
			item = strings.TrimSpace(item)
			if item == "" || strings.HasPrefix(item, "not ") {
				continue
			}
			// 类别/布尔表达式（default、vuln and not intrusive）
			// 取首词判文件形态。
			name := strings.Fields(item)[0]
			pathLike := strings.Contains(name, "/") ||
				strings.Contains(name, "\\") ||
				strings.HasSuffix(strings.ToLower(name), ".nse")
			abs := resolveFullPath(name, workDir)
			data, err := os.ReadFile(abs)
			if err != nil {
				if strings.Contains(name, "/") || strings.Contains(name, "\\") {
					// 路径形态脚本不可读：内容不可校验。
					hit = "nmap --script 本地脚本文件不可读"
				}
				continue // 裸名/.nse 名本地无文件=内置脚本
			}
			_ = pathLike // 本地同名文件存在即按本地脚本（无扩展名同理）
			// 本地 NSE 文件即 Lua 代码执行；内容目标并入校验。
			hit = "nmap --script 本地脚本文件 " + filepath.Base(name)
			targets = append(targets, ExtractTargets(string(data))...)
		}
	}
	return hit, targets, hit != ""
}

// dangerousExec13 第十三轮 S1 总判定（命令文本）：危险环境
// 变量/git/ssh/nmap。返回 (描述, nmap 脚本内目标, 是否命中)。
func dangerousExec13(detail, workDir string) (string, []string, bool) {
	if what, ok := dangerousEnvExec(detail); ok {
		return what, nil, true
	}
	for _, words := range quoteAwareSegments(detail) {
		_, head, hi, _ := parseSegmentHead(words)
		if hi < 0 || hi >= len(words) {
			continue
		}
		switch head {
		case "git":
			if what, ok := gitDangerousExec(words, hi); ok {
				return what, nil, true
			}
		case "ssh", "scp", "sftp", "rsync", "sshpass":
			if what, ok := sshDangerousExec(words, hi, workDir); ok {
				return what, nil, true
			}
		case "nmap":
			if what, targets, ok := nmapScriptScan(words, hi, workDir); ok {
				return what, targets, true
			}
		}
		// 段内任意位置的 git/ssh/nmap（bash -c 平铺、xargs 后等）：
		// parseSegmentHead 已消费 wrapper；此处补查段内词位。
		for k := hi + 1; k < len(words); k++ {
			switch baseCommand(strings.ReplaceAll(words[k], "\\", "/")) {
			case "git":
				if what, ok := gitDangerousExec(words, k); ok {
					return what, nil, true
				}
			case "ssh", "scp", "sftp":
				if what, ok := sshDangerousExec(words, k, workDir); ok {
					return what, nil, true
				}
			case "nmap":
				if what, targets, ok := nmapScriptScan(words, k, workDir); ok {
					return what, targets, true
				}
			}
		}
	}
	return "", nil, false
}

// dangerousContent13 脚本内容内危险形态（逐行同口径判定，
// 含 ssh 配置指令）；数据配置文件纯数据不走此路（调用方判）。
func dangerousContent13(content string) bool {
	if _, _, ok := dangerousExec13(content, ""); ok {
		return true
	}
	// 脚本内逐行赋值/export（行首形态，dangerousExec13 的
	// 段切分已覆盖 ; 与换行；此处补 python os.environ 形态）。
	lower := strings.ToLower(content)
	for _, marker := range []string{"environ[", "environ.update", "putenv("} {
		if strings.Contains(lower, marker) {
			for name := range dangerousEnvNames {
				if strings.Contains(content, `"`+name+`"`) ||
					strings.Contains(content, "'"+name+"'") {
					return true
				}
			}
			if strings.Contains(content, `"LD_`) || strings.Contains(content, "'LD_") ||
				strings.Contains(content, `"DYLD_`) || strings.Contains(content, "'DYLD_") {
				return true
			}
		}
	}
	return false
}
