// 第十二轮修复 S1（旧路径门）：作者：火柴(huocai250)，AGPL-3.0。
//   - 未知二进制/未知命令带目标（字面目标或配置文件内目标）
//     不再免审批：目标在 Scope 内只证明目标授权，不证明该
//     二进制安全；须绑定 HIGH 审批或 Contained（见
//     legacy_gate_listener.go unknownCodeExec 第十二轮口径）。
//   - rg/fd/bat/sort/zip 的 exec 类参数纳入 exec 动作判定
//     （本地工具外壳下的任意命令执行，与 tar/sed 同口径）。
//   - 脚本“已扫”按全路径判定，不再按 basename 匹配
//     （a/evil.sh 已扫不能证明 b/evil.sh 已扫）。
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

// execAction12 rg/fd/bat/sort/zip 的命令执行参数。
func execAction12(words []string, head string) (string, bool) {
	for k := 1; k < len(words); k++ {
		a := words[k]
		la := strings.ToLower(a)
		switch head {
		case "rg":
			// --pre <cmd>/--pre=<cmd> 预处理命令；--pre-glob
			// 只是匹配模式不是命令，不拦。--hostname-bin
			// 指定取主机名命令，同样执行。
			if la == "--pre" || strings.HasPrefix(la, "--pre=") ||
				la == "--hostname-bin" || strings.HasPrefix(la, "--hostname-bin=") {
				return "rg " + strings.SplitN(la, "=", 2)[0] + " 执行命令", true
			}
		case "fd":
			// -x/--exec、-X/--exec-batch 后接命令模板；
			// 短簇含 x/X（如 -Hx）同样执行。--exec= 形态。
			if la == "--exec" || strings.HasPrefix(la, "--exec=") ||
				la == "--exec-batch" || strings.HasPrefix(la, "--exec-batch=") {
				return "fd " + strings.SplitN(la, "=", 2)[0] + " 执行命令", true
			}
			if len(a) >= 2 && a[0] == '-' && a[1] != '-' &&
				strings.ContainsAny(a[1:], "xX") {
				return "fd -x/-X 执行命令", true
			}
		case "bat":
			// --pager <cmd>/--pager=<cmd> 指定分页命令执行；
			// --paging 本身只是开关不执行，不拦。
			if la == "--pager" || strings.HasPrefix(la, "--pager=") {
				return "bat --pager 执行命令", true
			}
		case "sort":
			if la == "--compress-program" ||
				strings.HasPrefix(la, "--compress-program=") {
				return "sort --compress-program 执行命令", true
			}
		case "zip":
			// -TT <cmd> / --unzip-command=<cmd> 指定测试命令；
			// -T 本身调用 unzip 程序测完整性，同样是执行
			// 外部程序。短簇含 T（如 -rT）同理，但 -TT 后
			// 的命令参数本身含 T 时已在首个命中返回。
			if la == "--unzip-command" ||
				strings.HasPrefix(la, "--unzip-command=") {
				return "zip --unzip-command 执行命令", true
			}
			if len(a) >= 2 && a[0] == '-' && a[1] != '-' &&
				strings.Contains(a[1:], "T") {
				return "zip -T/-TT 执行命令", true
			}
		}
	}
	return "", false
}

// resolveFullPath 路径归一为绝对全路径（相对路径按 baseDir，
// baseDir 为空按进程 cwd）；解析失败返回清理后的原路径。
func resolveFullPath(p, baseDir string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		base := baseDir
		if base == "" {
			base, _ = os.Getwd()
		}
		if base != "" {
			p = filepath.Join(base, p)
		}
	}
	return filepath.Clean(p)
}

// scriptFileScannedFull 脚本已扫判定（第十二轮）：只认全路径
// 相等，basename 相同不算已扫。
func scriptFileScannedFull(w, workDir string, scripts scriptScan) bool {
	want := resolveFullPath(w, workDir)
	if want == "" {
		return false
	}
	for _, f := range scripts.Files {
		if resolveFullPath(f, workDir) == want {
			return true
		}
	}
	return false
}

// segmentRefsScannedFile 段内参数是否引用已扫文件（全路径
// 或相对 workDir 的同一文件）：配置文件内目标即“带目标”。
func segmentRefsScannedFile(words []string, hi int, workDir string,
	scripts scriptScan) bool {
	for k := hi + 1; k < len(words); k++ {
		w := strings.Trim(words[k], `"'`)
		if i := strings.Index(w, "="); i > 0 && strings.HasPrefix(w, "-") {
			w = w[i+1:]
		}
		if w == "" || strings.HasPrefix(w, "-") {
			continue
		}
		if scriptFileScannedFull(w, workDir, scripts) {
			return true
		}
	}
	return false
}

// pyModuleAllowlisted 第十二轮中低项：python -m 模块
// allowlist 可配——部署方经 ARTEX_NEXT_PY_MODULE_ALLOWLIST
// （逗号分隔模块名）扩展已知纯本地模块名单；未声明模块
// 仍须 HIGH 审批或 Contained，不默认放行未知代码。
func pyModuleAllowlisted(mod string) bool {
	for _, m := range strings.Split(os.Getenv("ARTEX_NEXT_PY_MODULE_ALLOWLIST"), ",") {
		if strings.TrimSpace(m) == mod && mod != "" {
			return true
		}
	}
	return false
}

// quoteAwareSegments 按 shell 分隔符切段但不切引号内分隔符
// （python3 -c 'a;b' 的 b 是代码不是 shell 命令段）；
// 词表形态与 commandSegments 一致（剥引号）。
func quoteAwareSegments(detail string) [][]string {
	var segs [][]string
	var cur strings.Builder
	var quote rune
	flush := func() {
		words := strings.Fields(strings.NewReplacer(
			"'", "", "\"", "", "`", "").Replace(cur.String()))
		if len(words) > 0 {
			segs = append(segs, words)
		}
		cur.Reset()
	}
	runes := []rune(detail)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if quote != 0 {
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
			cur.WriteRune(r)
		case ';', '|', '&', '\n':
			// &&/|| 连续分隔符由空段过滤吸收。
			flush()
		case '(', ')':
			cur.WriteRune(' ')
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return segs
}
