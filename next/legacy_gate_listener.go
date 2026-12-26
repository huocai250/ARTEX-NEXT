// 第十一轮修复 H1/H2/H3（旧路径门）：作者：火柴(huocai250)，AGPL-3.0。
//   - H1：本地脚本网络写操作不再无条件拒绝，绑定 HIGH 审批
//     （哈希含脚本内容，文件变更旧批准失效）可放行，与内联
//     解释器写操作同口径（目标逐个查 Scope+DNS 后才消费批准）。
//   - H2：监听模式（nc/ncat/netcat -l、socat *-LISTEN:）绑定
//     HIGH/CRITICAL 审批或 Contained 可放行并审计，不再硬拒；
//     无审批无管控仍 fail-closed。
//   - H3：未知代码执行（裸入口点未知命令、python -m 未知模块、
//     非系统路径二进制入口）须 HIGH 审批或 Contained；纯本地
//     已知工具、本地已扫描纯本地脚本、范围内字面/配置目标的
//     未知命令（第十轮口径）放行。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"os"
	"path/filepath"
	"strings"
)

// listenerMode 监听模式判定（逐段，只看真命令段）：返回
// (工具, 端口字面量, 是否监听)。nc -l/-lvp/--listen、
// ncat 同、socat TCP-LISTEN:4444/LISTEN:4444 等。
func listenerMode(detail string) (string, string, bool) {
	for _, words := range commandSegments(detail) {
		_, head, hi, _ := parseSegmentHead(words)
		switch head {
		case "nc", "ncat", "netcat":
			for k := hi + 1; k < len(words); k++ {
				w := words[k]
				lw := strings.ToLower(w)
				if lw == "--listen" || lw == "-l" ||
					(len(lw) > 2 && lw[0] == '-' && lw[1] != '-' &&
						strings.Contains(lw[1:], "l") &&
						!strings.ContainsAny(lw, "=:")) {
					port := ""
					// -p 4444 / --listen 4444 / 末尾裸端口。
					for j := hi + 1; j < len(words); j++ {
						if (words[j] == "-p" || words[j] == "--listen") && j+1 < len(words) {
							port = words[j+1]
						}
					}
					if port == "" {
						for j := len(words) - 1; j > hi; j-- {
							if isAllDigits(words[j]) {
								port = words[j]
								break
							}
						}
					}
					return head, port, true
				}
			}
		case "socat":
			for k := hi + 1; k < len(words); k++ {
				lw := strings.ToLower(words[k])
				if strings.HasPrefix(lw, "listen:") ||
					strings.Contains(lw, "-listen:") {
					port := ""
					if i := strings.Index(lw, "-listen:"); i >= 0 {
						port = strings.SplitN(words[k][i+8:], ",", 2)[0]
					} else if i := strings.Index(lw, "listen:"); i >= 0 {
						port = strings.SplitN(words[k][i+7:], ",", 2)[0]
					}
					return head, port, true
				}
			}
		}
	}
	return "", "", false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// knownLocalPyModules python -m 已知纯本地标准库模块（不联网、
// 不执行未知代码）：json.tool/py_compile 等。pip 走包拉取口径、
// http.server 是监听服务、venv/ensurepip 拉包，均不在此列。
var knownLocalPyModules = map[string]bool{
	"json.tool": true, "py_compile": true, "compileall": true,
	"base64": true, "zipfile": true, "tarfile": true,
	"calendar": true, "uuid": true, "platform": true,
	"sysconfig": true, "keyword": true, "tokenize": true,
	"ast": true, "dis": true, "pprint": true, "textwrap": true,
	"difflib": true, "hashlib": true, "hmac": true,
	"secrets": true, "statistics": true, "fractions": true,
}

// pyModuleLocalFile 模块在工作目录是否有本地文件（已由脚本
// 扫描覆盖内容）：mod.py / pkg/__init__.py / pkg/__main__.py。
func pyModuleLocalFile(workDir, mod string) bool {
	if workDir == "" || mod == "" {
		return false
	}
	rel := strings.ReplaceAll(mod, ".", string(filepath.Separator))
	for _, cand := range []string{rel + ".py",
		filepath.Join(rel, "__main__.py"),
		filepath.Join(rel, "__init__.py")} {
		if st, err := os.Stat(filepath.Join(workDir, cand)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// unknownCodeExec 未知代码执行判定（H3）：返回 (描述, 是否未知)。
// 放行面（不算未知）：已知命令（localUtils/netTools/解释器等）、
// 本地已扫描脚本文件（全路径）、--help 类纯信息调用、
// python -m 已知本地模块/本地模块文件/包拉取。未知命令带
// 目标（字面/配置文件）第十二轮起不免审批（S1）。
func unknownCodeExec(detail, workDir string, scripts scriptScan,
	targets []string, pkgFetch bool) (string, bool) {
	curDir := workDir // cd 段更新相对路径基准（全路径判定用）
	for _, words := range quoteAwareSegments(detail) {
		w, head, hi, shell := parseSegmentHead(words)
		if w == "" || shell {
			continue
		}
		if head == "cd" && hi+1 < len(words) {
			curDir = resolveFullPath(words[hi+1], curDir)
			continue
		}
		// exec/eval 内层才是真命令（exec evilcmd config.yml
		// 不得借 exec 已知命令身份免审批，第十二轮 S1）。
		for (head == "exec" || head == "eval") && hi+1 < len(words) {
			hi++
			for hi < len(words) && strings.HasPrefix(words[hi], "-") {
				if words[hi] == "-a" {
					hi++ // -a name
				}
				hi++
			}
			if hi >= len(words) {
				break
			}
			w = words[hi]
			head = baseCommand(strings.ReplaceAll(w, "\\", "/"))
		}
		if hi >= len(words) {
			continue
		}
		// python -m 模块：未知模块（本地无文件、非已知本地、
		// 非包拉取 pip）即未知代码执行。
		if head == "python" || head == "python3" {
			for k := hi + 1; k+1 < len(words); k++ {
				if words[k] != "-m" {
					continue
				}
				mod := strings.Trim(words[k+1], `"'`)
				if knownLocalPyModules[mod] || pyModuleAllowlisted(mod) ||
					pyModuleLocalFile(workDir, mod) {
					break
				}
				if mod == "pip" && pkgFetch {
					break // 包拉取口径（registry 放宽/审批另判）
				}
				return "python -m " + mod + " 未知模块", true
			}
			continue
		}
		if knownCommand(head) {
			continue
		}
		// 本地脚本/入口文件已被扫描（纯本地或网络脚本另判）：
		// 文件可读且在扫描清单内不算未知；不可读/二进制入口
		// （扫描未覆盖）算裸入口点未知代码。
		if isScriptPath(w) {
			// 第十二轮 S1：已扫按全路径（含 cd 基准），
			// basename 相同不算已扫。
			if scriptFileScannedFull(w, curDir, scripts) {
				continue
			}
			return w + " 裸入口点", true
		}
		// --help/--version 纯信息调用放行。
		infoOnly := len(words) > hi+1
		for k := hi + 1; k < len(words); k++ {
			switch strings.ToLower(words[k]) {
			case "--help", "-h", "--version", "-v", "-V", "help", "version":
			default:
				infoOnly = false
			}
		}
		if infoOnly {
			continue
		}
		// 第十二轮 S1：未知二进制/未知命令带目标不免审批。
		// 目标（字面参数或所引配置文件内目标）在 Scope 内
		// 只证明目标授权，不证明该未知二进制安全；须绑定
		// HIGH 审批或 Contained，目标仍在门内逐个查
		// Scope+DNS 后才消费批准。第十/十一轮“带范围内
		// 目标放行”口径废止。
		if len(targets) > 0 && (segmentHasTarget(words, targets) ||
			segmentRefsScannedFile(words, hi, curDir, scripts)) {
			return head + " 未知命令带目标", true
		}
		// 第十三轮 S1：取消纯字母/通用子命令/数据配置文件
		// 参数免审批（evilcmd foobar/build/local.yml 同样是
		// 未知二进制执行，参数形态不证明其安全）；须绑定
		// HIGH 审批或 Contained。--help 纯信息调用仍放行。
		return head + " 未知命令", true
	}
	return "", false
}

// scriptFileScanned 已由第十二轮 scriptFileScannedFull 取代（全路径判定）。

// segmentHasTarget 段内是否含已提取目标字面量（或其主机部分）。
func segmentHasTarget(words, targets []string) bool {
	joined := strings.ToLower(strings.Join(words, " "))
	// dword/数值 IP 参数归一后与目标比对（evilcmd 167772161）。
	for _, w := range words {
		if ip := normalizeNumericIP(w); ip != "" {
			joined += " " + ip
		}
	}
	for _, t := range targets {
		h := hostOf(t)
		if h != "" && strings.Contains(joined, strings.ToLower(h)) {
			return true
		}
		if strings.Contains(joined, strings.ToLower(t)) {
			return true
		}
	}
	return false
}

// filterNonTargets 第十一轮：目标提取误报过滤——python -m
// 模块名（json.tool 不是域名）、socat 地址关键词
// （TCP-LISTEN:4444 不是主机）不算网络目标。
func filterNonTargets(detail string, targets []string) []string {
	drop := map[string]bool{}
	for _, words := range commandSegments(detail) {
		_, head, hi, _ := parseSegmentHead(words)
		if head == "python" || head == "python3" {
			for k := hi + 1; k+1 < len(words); k++ {
				if words[k] == "-m" {
					drop[strings.ToLower(strings.Trim(words[k+1], `"'`))] = true
				}
			}
		}
		if head == "socat" {
			for k := hi + 1; k < len(words); k++ {
				if i := strings.Index(words[k], ":"); i > 0 {
					drop[strings.ToLower(words[k][:i])] = true
				}
			}
		}
	}
	if len(drop) == 0 {
		return targets
	}
	out := targets[:0]
	for _, t := range targets {
		if drop[strings.ToLower(hostOf(t))] {
			continue
		}
		out = append(out, t)
	}
	return out
}

// unknownArgsRelaxed 未知命令参数是否全为放宽形态：纯字母词、
// 通用子命令词、数据/配置文件名。flag/路径/URL/二进制文件
// 参数不放宽。
func unknownArgsRelaxed(words []string, hi int) bool {
	if hi+1 >= len(words) {
		return false // 裸入口点
	}
	for k := hi + 1; k < len(words); k++ {
		w := strings.Trim(words[k], `"'`)
		lw := strings.ToLower(w)
		if strings.HasPrefix(w, "-") || strings.Contains(w, "/") ||
			strings.Contains(w, "://") {
			return false
		}
		if genericCommandWords[lw] {
			continue
		}
		if i := strings.LastIndex(lw, "."); i > 0 {
			if dataConfigExts[lw[i+1:]] || dataConfigNames[lw] {
				continue
			}
			return false
		}
		// 纯字母单标签模式词（foobar/output/otherhost）。
		pureAlpha := true
		for _, r := range lw {
			if r < 'a' || r > 'z' {
				pureAlpha = false
			}
		}
		if !pureAlpha {
			return false
		}
	}
	return true
}
