// 第五轮修复 H1：旧路径门补漏 + 提示词外收紧放宽。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - 未知命令带已提取目标按网络相关处理：目标越界（或 Scope 未配置）
//     拒绝；localUtils 名单内纯本地命令（grep 域名串/echo URL）仍放行。
//   - 解释器/网络工具版本 stem 归一：python3.11/php8.2/curl7.88/
//     nmap7.94 等按 stem 判定，不再因版本号绕过分类。
//   - 间接目标（curl -K/--config、nmap -iL、wget/aria2 -i、dig -f、
//     httpx/nuclei -l、sqlmap -m/-r 等清单/配置文件）目标不在命令文本
//     内、无法逐个查 Scope，无真实出口管控（Contained）拒绝；审批
//     绑定的是命令哈希、看不到文件内容，故 HIGH 审批不替代 Contained。
//   - tar/sed exec 动作（--checkpoint-action=exec=/--to-command/-I、
//     sed e 命令与 s///e）按任意代码执行处理。
//   - 放宽（提示词外收紧两项之一）：网络相关解释器与 curl -L 等跟随
//     重定向，在 Scope 已配置、已提取目标全部在 Scope 内且有绑定
//     HIGH 审批（kind+目标+命令哈希、一次性消费）时可放行，不再
//     强制 Contained；无审批仍 fail-closed。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var versionSuffixPat = regexp.MustCompile(`[-_.]?v?\d+(\.\d+)*$`)

// knownCommand 命令名是否在任一已知分类名单内。
func knownCommand(base string) bool {
	return netTools[base] || interpreters[base] || localUtils[base] ||
		commandWrappers[base] || runnerHeads[base] || pkgHeads[base] ||
		base == "eval" ||
		base == "exec" || base == "source" || base == "git"
}

// commandStem 版本 stem 归一：已知命令原样返回；未知时剥版本后缀
// （python3.11->python、php8.2->php、node18->node、nc.openbsd->nc），
// stem 已知才归一，避免误伤 hping3/sha256sum 等本身带数字的命令。
func commandStem(base string) string {
	if knownCommand(base) {
		return base
	}
	if i := strings.Index(base, "."); i > 0 && knownCommand(base[:i]) {
		// nc.openbsd / python3.11（点前 stem 已知时优先）。
		if stem := commandStem(base[:i]); knownCommand(stem) {
			return stem
		}
	}
	stem := strings.TrimRight(versionSuffixPat.ReplaceAllString(base, ""), "-_.")
	if stem != "" && knownCommand(stem) {
		return stem
	}
	if stem2 := strings.TrimRight(base, "0123456789"); stem2 != base && knownCommand(stem2) {
		return stem2
	}
	return base
}

// segmentHead 取一段命令的真命令词，返回 (原始词, stem)。
// 第六轮 S1：wrapper 参数按各 wrapper 的真实语法逐个消费
// （timeout 的时长、sudo -u 的用户、xargs 的选项值等），消费完
// 的第一个词即真命令——未知命令不再被当 wrapper 参数无限跳过
// （sudo evilcmd host / timeout 5 evilcmd host 此前整段无命令头，
// 未知命令网络门被绕过）。
func segmentHead(words []string) (string, string) {
	w, base, _, _ := parseSegmentHead(words)
	return w, base
}

// parseSegmentHead 同 segmentHead，另返回真命令词下标与
// 「wrapper 本身即 shell」（sudo -s/-i、su 无 -c 等）标记。
func parseSegmentHead(words []string) (string, string, int, bool) {
	i := 0
	for i < len(words) {
		w := words[i]
		base := baseCommand(strings.ReplaceAll(w, "\\", "/"))
		// 环境赋值前缀 FOO=bar cmd（赋值后须还有命令词）。
		// 第十二轮：值可含 /（PIP_INDEX_URL=https://.../simple），
		// 以 = 前为合法环境变量名判定，不再误把 URL 尾段当命令头。
		if eq := strings.Index(w, "="); eq > 0 && i+1 < len(words) &&
			envNamePattern.MatchString(w[:eq]) {
			i++
			continue
		}
		if !commandWrappers[base] {
			return w, base, i, false
		}
		next, shell := consumeWrapper(words, i, base)
		if shell {
			return w, base, i, true
		}
		if next <= i {
			return w, base, i, false
		}
		i = next
	}
	return "", "", -1, false
}

// consumeWrapper 消费 words[i] 处的 wrapper 及其参数，返回真命令
// 词下标；shell=true 表示 wrapper 本身启动 shell（无内层命令词）。
// 无真命令（如 env 打印、timeout 只有时长）返回 len(words)。
func consumeWrapper(words []string, i int, base string) (int, bool) {
	j := i + 1
	// flagValue 消费一个带值短选项：-u root / -uroot 两种形态。
	// 返回 (新下标, 是否命中)。
	flagValue := func(letters string) (int, bool) {
		if j >= len(words) {
			return j, false
		}
		a := words[j]
		if len(a) == 2 && a[0] == '-' && strings.ContainsRune(letters, rune(a[1])) {
			if j+1 < len(words) {
				return j + 2, true
			}
			return j + 1, true
		}
		if len(a) > 2 && a[0] == '-' && a[1] != '-' &&
			strings.ContainsRune(letters, rune(a[1])) {
			return j + 1, true // -uroot 附着值
		}
		return j, false
	}
	longValue := func(names ...string) (int, bool) {
		if j >= len(words) {
			return j, false
		}
		a := strings.ToLower(words[j])
		for _, n := range names {
			if a == n {
				if j+1 < len(words) {
					return j + 2, true
				}
				return j + 1, true
			}
			if strings.HasPrefix(a, n+"=") {
				return j + 1, true
			}
		}
		return j, false
	}
	isFlag := func() bool {
		return j < len(words) && strings.HasPrefix(words[j], "-") && words[j] != "-"
	}
	switch base {
	case "sudo", "doas":
		shell := false
		for isFlag() {
			a := words[j]
			if a == "--" {
				j++
				break
			}
			if nj, ok := flagValue("ughpCTUD"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--user", "--group", "--host", "--prompt",
				"--close-from", "--command-timeout", "--other-user", "--chdir"); ok {
				j = nj
				continue
			}
			if a == "-s" || a == "-i" || a == "--shell" || a == "--login" {
				shell = true
			}
			j++
		}
		if j >= len(words) {
			return j, shell
		}
		return j, false
	case "env":
		for j < len(words) {
			a := words[j]
			if a == "--" {
				j++
				break
			}
			if nj, ok := flagValue("uC"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--unset", "--chdir"); ok {
				j = nj
				continue
			}
			if a == "-S" || strings.HasPrefix(a, "--split-string") {
				// env -S 'curl host'：拆分串的首词即真命令。
				if a == "-S" && j+1 < len(words) {
					return j + 1, false
				}
				return j, false
			}
			if isFlag() {
				j++
				continue
			}
			if strings.Contains(a, "=") && !strings.Contains(a, "/") {
				j++ // env 赋值
				continue
			}
			break
		}
		return j, false
	case "timeout":
		for isFlag() {
			if words[j] == "--" {
				j++
				break
			}
			if nj, ok := flagValue("ks"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--kill-after", "--signal"); ok {
				j = nj
				continue
			}
			j++
		}
		if j < len(words) {
			j++ // 时长（5 / 5s / 1m）
		}
		return j, false
	case "nice":
		for isFlag() {
			if nj, ok := flagValue("n"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--adjustment"); ok {
				j = nj
				continue
			}
			j++ // -10 等附着数值
		}
		return j, false
	case "stdbuf":
		for isFlag() {
			if nj, ok := flagValue("ioe"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--input", "--output", "--error"); ok {
				j = nj
				continue
			}
			j++
		}
		return j, false
	case "xargs":
		for isFlag() {
			if words[j] == "--" {
				j++
				break
			}
			if nj, ok := flagValue("ILlnPsEead"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--replace", "--max-lines", "--max-args",
				"--max-procs", "--max-chars", "--eof", "--arg-file",
				"--delimiter", "--process-slot-var"); ok {
				j = nj
				continue
			}
			j++
		}
		if j >= len(words) {
			return i, false // xargs 无命令默认 echo（本地），头记 xargs 本身
		}
		return j, false
	case "watch":
		for isFlag() {
			if nj, ok := flagValue("n"); ok {
				j = nj
				continue
			}
			if nj, ok := longValue("--interval", "--equexit"); ok {
				j = nj
				continue
			}
			j++
		}
		return j, false
	case "busybox":
		// busybox <applet> ...：applet 即真命令（busybox wget/sh/ls）。
		for isFlag() {
			j++
		}
		return j, false
	case "su", "runuser":
		// su [user] [-c cmd] / runuser -u user cmd / runuser user -c cmd。
		sawUser := false
		for j < len(words) {
			a := words[j]
			if a == "-c" || a == "--command" {
				if j+1 < len(words) {
					return j + 1, false // -c 后的首词为真命令
				}
				return j, true
			}
			if nj, ok := flagValue("ugGs"); ok {
				if a == "-u" || strings.HasPrefix(a, "-u") {
					sawUser = true
				}
				j = nj
				continue
			}
			if nj, ok := longValue("--user", "--group", "--supp-group", "--shell"); ok {
				if strings.HasPrefix(strings.ToLower(a), "--user") {
					sawUser = true
				}
				j = nj
				continue
			}
			if isFlag() || a == "-" {
				j++
				continue
			}
			if base == "runuser" && sawUser {
				return j, false // runuser -u user 后的首词即真命令
			}
			if base == "runuser" {
				// runuser user cmd... 形态（无 -u 时首个非 flag 是用户，
				// 其后为命令）。
				j++
				if j < len(words) && words[j] != "-c" {
					return j, false
				}
				continue
			}
			j++ // su 的用户名
		}
		return j, true // su 无 -c 即启动 shell
	case "command", "builtin":
		for isFlag() {
			j++ // command -v/-V/-p
		}
		return j, false
	case "conda", "mamba", "micromamba", "pdm", "hatch", "pixi", "rye",
		"systemd-run", "chroot", "flock", "taskset", "nsenter",
		"unshare", "bwrap", "firejail":
		// 第九轮 S1 包装器（legacy_gate_unknown_files.go）。
		return consumeWrapper9(words, i, base)
	default: // nohup / setsid / time
		for isFlag() {
			j++
		}
		return j, false
	}
}

var substitutionHeadPat = regexp.MustCompile("\\$\\(\\s*([^\\s;|&()]+)|`([^\\s;|&()]+)")

// unknownCommandHeads 未知命令头：段首命令与命令替换内的命令，
// 不在本地/网络/解释器/wrapper 名单、非脚本路径、非 shell 内建者。
// 这类命令带已提取目标时按网络相关处理（H1），纯本地无目标不拦。
func unknownCommandHeads(detail string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(w string) {
		if w == "" {
			return
		}
		base := baseCommand(strings.ReplaceAll(w, "\\", "/"))
		if knownCommand(base) || isScriptPath(w) || w == "." {
			return
		}
		if !seen[base] {
			seen[base] = true
			out = append(out, base)
		}
	}
	for _, words := range commandSegments(detail) {
		if w, _ := segmentHead(words); w != "" {
			add(w)
		}
	}
	for _, m := range substitutionHeadPat.FindAllStringSubmatch(detail, -1) {
		if m[1] != "" {
			add(m[1])
		} else {
			add(m[2])
		}
	}
	return out
}

// indirectTargetSource 间接目标来源：目标写在清单/配置文件里，
// 命令文本提取不到，无法逐目标查 Scope。返回命中描述。
func indirectTargetSource(detail string) (string, bool) {
	for _, words := range commandSegments(detail) {
		// 段内网络工具（命令位或 wrapper 后）。
		tool := ""
		toolIdx := -1
		for i, w := range words {
			if base := baseCommand(strings.ReplaceAll(w, "\\", "/")); netTools[base] {
				tool, toolIdx = base, i
				break
			}
		}
		if tool == "" {
			continue
		}
		for _, a := range words[toolIdx+1:] {
			la := strings.ToLower(a)
			switch tool {
			case "curl":
				// -K/--config 配置文件可含 url 等任意选项（-k 小写是
				// insecure，不算；簇内大写 K 如 -sK/-Kfile 才算）。
				if la == "--config" || strings.HasPrefix(la, "--config=") ||
					shortClusterHas(a, 'K') || a == "-K" {
					return "curl -K/--config 配置文件", true
				}
			case "wget", "wget2", "aria2c", "axel":
				if la == "-i" || la == "--input-file" || strings.HasPrefix(la, "--input-file=") ||
					la == "--conf-path" || strings.HasPrefix(la, "--conf-path=") ||
					shortClusterHas(la, 'i') {
					return tool + " -i/--input-file 清单", true
				}
			case "nmap", "masscan":
				if la == "-il" || strings.HasPrefix(la, "-il") && len(la) > 3 ||
					la == "-ir" || strings.HasPrefix(la, "-ir") && len(la) > 3 ||
					la == "--input-list" || strings.HasPrefix(la, "--input-list=") ||
					la == "--excludefile" || strings.HasPrefix(la, "--excludefile=") {
					return tool + " -iL/-iR/--input-list 清单/随机目标", true
				}
			case "dig", "host", "nslookup":
				if la == "-f" || strings.HasPrefix(la, "-f") && len(la) > 2 {
					return tool + " -f 批量文件", true
				}
			case "httpx", "nuclei", "naabu":
				if la == "-l" || la == "--list" || strings.HasPrefix(la, "--list=") ||
					(strings.HasPrefix(la, "-l") && len(la) > 2 && !strings.HasPrefix(la, "--")) {
					return tool + " -l 目标清单", true
				}
			case "sqlmap":
				if la == "-m" || la == "-r" || la == "-c" ||
					strings.HasPrefix(la, "--config-file") {
					return "sqlmap -m/-r/-c 清单/请求/配置", true
				}
			case "hydra":
				if a == "-M" {
					return "hydra -M 服务器清单", true
				}
			}
			// 通用清单类长选项（任意网络工具）。
			for _, pfx := range []string{"--input-list", "--input-file", "--target-file",
				"--targets-file", "--host-file", "--hosts-file"} {
				if la == pfx || strings.HasPrefix(la, pfx+"=") {
					return tool + " " + pfx + " 清单", true
				}
			}
		}
	}
	return "", false
}

// shortClusterHas 短选项簇是否含某字母（如 curl -sK、wget -qi）。
// 仅单横线簇；含 = 的长选项不算。字母大小写敏感（-k 与 -K 不同，
// curl -k 是 insecure 不是 config，调用方传大写 K 时只认大写）。
func shortClusterHas(arg string, letter byte) bool {
	if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	// 原始大小写在 la 已丢失时无法区分 -k/-K：本函数只在调用方
	// 传入小写化参数时用于 i 等无大小写歧义字母；K 走下方原样版。
	return strings.IndexByte(arg[1:], letter) >= 0
}

var (
	sedExecFlagPat = regexp.MustCompile(`s/[^/]*/[^/]*/[a-zA-Z0-9]*e\b|s\|[^|]*\|[^|]*\|[a-zA-Z0-9]*e\b|s#[^#]*#[^#]*#[a-zA-Z0-9]*e\b|s:[^:]*:[^:]*:[a-zA-Z0-9]*e\b`)
	sedExecCmdPat  = regexp.MustCompile(`(^|[;{}\s])([0-9]+|\$|/[^/]*/)?\s*e\s+\S`)
)

// execActionCommand tar/sed 的 exec 动作：本地工具外壳下的任意命令执行。
func execActionCommand(detail string) (string, bool) {
	for _, words := range commandSegments(detail) {
		_, head := segmentHead(words)
		// 第十二轮 S1：rg/fd/bat/sort/zip exec 参数同口径。
		if what, ok := execAction12(words, head); ok {
			return what, true
		}
		switch head {
		case "tar":
			for _, a := range words {
				la := strings.ToLower(a)
				switch {
				case strings.HasPrefix(la, "--checkpoint-action") && strings.Contains(la, "exec"):
					return "tar --checkpoint-action=exec", true
				case strings.HasPrefix(la, "--to-command"),
					strings.HasPrefix(la, "--use-compress-program"),
					strings.HasPrefix(la, "--rsh-command"),
					strings.HasPrefix(la, "--info-script"),
					strings.HasPrefix(la, "--new-volume-script"):
					return "tar " + strings.SplitN(la, "=", 2)[0], true
				case a == "-I" || (strings.HasPrefix(a, "-I") && len(a) > 2 && !strings.HasPrefix(a, "--")):
					return "tar -I 压缩程序", true
				}
			}
		case "sed":
			// 脚本引号在分词时已剥离，整段文本查 e 命令/s///e
			// （sed -n 'e id' -> "sed -n e id file"）。
			scriptText := strings.Join(words[1:], " ")
			if sedExecFlagPat.MatchString(scriptText) ||
				sedExecCmdPat.MatchString(scriptText) {
				return "sed e 执行命令", true
			}
		}
	}
	return "", false
}

// SubmitLegacyApproval 为一条旧路径命令提交绑定审批（HIGH 放宽路径
// 与 CRITICAL 专项共用）：批准后仅该 kind+目标+绑定哈希（命令 +
// 脚本/间接文件内容，第六轮）、且风险等级不低于提交等级时可
// 执行一次（gate 消费）。相对路径文件按进程 cwd 解析；命令在
// 其它工作目录执行时用 SubmitLegacyApprovalInDir 同口径提交。
func SubmitLegacyApproval(ctx context.Context, approvals *ApprovalManager, kind, detail, risk, requestedBy string) (*Approval, error) {
	return SubmitLegacyApprovalInDir(ctx, approvals, kind, detail, risk, requestedBy, legacyWorkDirFrom(ctx))
}

// SubmitLegacyApprovalInDir 同 SubmitLegacyApproval，脚本/间接
// 文件相对路径按 workDir 解析（与 gate 的 WithLegacyWorkDir 一致）。
func SubmitLegacyApprovalInDir(ctx context.Context, approvals *ApprovalManager, kind, detail, risk, requestedBy, workDir string) (*Approval, error) {
	if approvals == nil {
		return nil, fmt.Errorf("%w: 审批未接线", ErrNotApproved)
	}
	if parseRiskLevel(risk) < RiskHigh {
		risk = "HIGH"
	}
	target := legacyApprovalTarget(detail, workDir)
	hash := LegacyApprovalHash(detail, workDir)
	return approvals.SubmitPlan(ctx, "", PlanTask{
		TaskID: "legacy-" + hash[:16], Tool: "legacy:" + kind, Target: target,
		Action:     "旧路径 " + strings.ToUpper(risk) + " 命令（" + kind + "）",
		RiskLevel:  strings.ToUpper(risk),
		Parameters: map[string]any{"detail_hash": hash},
		Evidence:   []string{"legacy-gate:" + hash[:16]},
		Status:     PlanWaitingApproval,
	}, requestedBy)
}
