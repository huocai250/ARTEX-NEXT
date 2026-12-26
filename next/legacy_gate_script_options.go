// 第七轮修复 S1/H2 + 放宽：脚本扫描补漏与只读一致性。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - 带值选项后脚本：python3 -W ignore evil.py / node -r preload
//     app.js / php -d x=1 evil.php 等，选项值不再被误认脚本、
//     真脚本不再漏扫；-m 模块、-r 预加载文件一并扫描。
//   - 重定向读代码：python3 < evil.py、bash -s < evil.sh、
//     cat evil.py | python3，stdin 代码文件内容扫描。
//   - 间接 exec 脚本：exec/eval/find -exec/tar --to-command/
//     awk·sed·make -f/命令替换内的脚本与解释器脚本扫描。
//   - 全文件扫描+哈希：不再 1MiB 截断（填充后藏网络代码、
//     批准后改尾部均覆盖）；超大文件流式哈希+按网络处理。
//   - 引用递归无扩展名模块：import helper / require('./helper')
//     / source ./helper / ./helper，候选扩展名与包入口解析。
//   - 间接文件写方法全检测（PUT/DELETE/PATCH 等，H2）。
//   - 脚本只读与内联一致（放宽）：脚本内容只读 GET/下载且
//     目标在 Scope 内时与内联只读同等放行，不强制 Contained。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// maxScriptScanBytes 内存内全量扫描上限；超过则流式哈希并按
// 网络脚本 fail-closed（不截断判定）。
const maxScriptScanBytes = 256 << 20

// readLocalFile 解析并全量读取本地文件（无 1MiB 截断）。
// huge=true 时 data 为空、hash 为全文件流式哈希。
func readLocalFile(path, baseDir string) (abs string, data []byte, hash string, huge, ok bool) {
	path = strings.Trim(strings.TrimSpace(path), `"'`)
	if path == "" || strings.Contains(path, "://") {
		return "", nil, "", false, false
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	candidates := []string{path}
	if !filepath.IsAbs(path) && baseDir != "" {
		candidates = []string{filepath.Join(baseDir, path), path}
	}
	for _, c := range candidates {
		f, err := os.Open(c)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			f.Close()
			continue
		}
		absPath, err := filepath.Abs(c)
		if err != nil {
			absPath = c
		}
		if st.Size() > maxScriptScanBytes {
			h := sha256.New()
			if _, err := io.Copy(h, f); err != nil {
				f.Close()
				continue
			}
			f.Close()
			return absPath, nil, hex.EncodeToString(h.Sum(nil)), true, true
		}
		data, err = io.ReadAll(f)
		f.Close()
		if err != nil {
			continue
		}
		h := sha256.Sum256(data)
		return absPath, data, hex.EncodeToString(h[:]), false, true
	}
	return "", nil, "", false, false
}

// resolveLocalPath 兼容旧签名：全量读取（第七轮去 1MiB 截断）；
// 超大文件返回 ok=false 由调用方按 huge 处理时改用 readLocalFile。
func resolveLocalPath(path, baseDir string) (string, []byte, bool) {
	abs, data, _, huge, ok := readLocalFile(path, baseDir)
	if !ok || huge {
		return "", nil, false
	}
	return abs, data, true
}

// interpreterValueOpts 各解释器带值选项（短选项字母集/长选项名）：
// 选项值不是脚本，消费后再定位真脚本（S1 带值选项后脚本）。
var interpreterShortValueOpts = map[string]string{
	"python": "WX", "python3": "WX", "perl": "IMmx", "ruby": "ICr",
	"node": "r", "deno": "", "bun": "r", "php": "dcf", "lua": "l",
	"bash": "o", "sh": "o", "zsh": "o", "dash": "o", "ksh": "o",
	"fish": "C", "tclsh": "", "rscript": "", "groovy": "",
	"java": "", "powershell": "", "pwsh": "", "awk": "fFv",
	"gawk": "fFv", "mawk": "fFv",
	// 第九轮 S1 新解释器带值选项（julia -L 预加载/ocaml -I/
	// expect -f 脚本/qjs -I/wasmtime --dir 走长选项表）。
	"julia": "L", "swift": "I", "dart": "", "zig": "",
	"escript": "", "ocaml": "I", "qjs": "I", "wasmtime": "",
	"expect": "fD",
}

var interpreterLongValueOpts = map[string]map[string]bool{
	"python":  {"--check-hash-based-pycs": true},
	"python3": {"--check-hash-based-pycs": true},
	"node": {"--max-old-space-size": true, "--max-semi-space-size": true,
		"--require": true, "--import": true, "--loader": true,
		"--experimental-loader": true, "--env-file": true,
		"--conditions": true, "--input-type": true, "--stack-size": true},
	"deno": {"--config": true, "--import-map": true, "--lock": true,
		"--cert": true, "--seed": true, "--v8-flags": true},
	"bash": {"--rcfile": true, "--init-file": true},
	"sh":   {"--rcfile": true, "--init-file": true},
	"zsh":  {"--rcfile": true, "--init-file": true},
	"java": {"-cp": true, "-classpath": true, "--class-path": true,
		"--module-path": true, "-p": true, "--add-modules": true,
		"--add-opens": true, "--add-exports": true, "-jar": true},
	"groovy": {"-cp": true, "-classpath": true, "--classpath": true},
	"powershell": {"-executionpolicy": true, "-windowstyle": true,
		"-workingdirectory": true, "-configurationname": true},
	"pwsh": {"-executionpolicy": true, "-windowstyle": true,
		"-workingdirectory": true, "-configurationname": true},
	"php":  {"-d": true},
	"ruby": {"--encoding": true, "-E": true},
	"perl": {"-I": true},
	"julia": {"--project": true, "--sysimage": true, "--threads": true,
		"--startup-file": true, "--load": true},
	"wasmtime": {"--dir": true, "--env": true, "--invoke": true,
		"-S": true, "--wasm": true, "--wasi": true, "--preload": true},
	"dart": {"--packages": true, "--define": true, "-D": true},
	"zig":  {"--zig-lib-dir": true, "--global-cache-dir": true},
	"swift": {"-sdk": true, "-target": true, "-Xcc": true,
		"-Xlinker": true, "-Xswiftc": true},
}

// interpreterCodeOpts 内联代码选项：其值是代码不是脚本文件。
var interpreterCodeOpts = map[string]map[string]bool{
	"python": {"-c": true}, "python3": {"-c": true},
	"perl": {"-e": true, "-E": true}, "ruby": {"-e": true},
	"node": {"-e": true, "--eval": true, "-p": true, "--print": true},
	"deno": {"-e": true, "--eval": true}, "bun": {"-e": true, "--eval": true},
	"php": {"-r": true}, "lua": {"-e": true},
	"bash": {"-c": true}, "sh": {"-c": true}, "zsh": {"-c": true},
	"dash": {"-c": true}, "ksh": {"-c": true}, "fish": {"-c": true},
	"powershell": {"-command": true, "-c": true, "-encodedcommand": true, "-enc": true},
	"pwsh":       {"-command": true, "-c": true, "-encodedcommand": true, "-enc": true},
	"groovy":     {"-e": true}, "rscript": {"-e": true},
	"awk": {}, "gawk": {}, "mawk": {},
	// 第九轮 S1 新解释器内联代码选项。
	"julia": {"-e": true, "--eval": true}, "qjs": {"-e": true},
	"expect": {"-c": true}, "swift": {"-e": true},
	"escript": {}, "ocaml": {}, "dart": {}, "zig": {},
	"wasmtime": {},
}

// scanInterpreterArgs 扫描解释器参数中的脚本/模块/预加载文件。
// words[hi] 为解释器词。scan 为文件扫描回调（path, baseDir）。
func scanInterpreterArgs(words []string, hi int, head, curDir string,
	scan func(path, baseDir string)) {
	// 第九轮 S1：子命令型新解释器（dart run/zig build/
	// wasmtime run/swift run/julia -L/ocaml -init/expect -f）。
	if scanSubcommandInterpreter(words, hi, head, curDir, scan) {
		return
	}
	shortVals := interpreterShortValueOpts[head]
	longVals := interpreterLongValueOpts[head]
	codeOpts := interpreterCodeOpts[head]
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		la := strings.ToLower(a)
		if a == "--" {
			if k+1 < len(words) {
				scan(words[k+1], curDir)
			}
			return
		}
		if a == "<" || strings.HasPrefix(a, "<") || strings.HasPrefix(a, ">") {
			continue // 重定向由 redirectFiles 处理
		}
		if codeOpts[la] {
			k++ // 内联代码值跳过（痕迹/目标在命令文本已查）
			continue
		}
		if la == "-m" && (head == "python" || head == "python3") {
			if k+1 < len(words) {
				scanModuleRef(words[k+1], curDir, scan)
			}
			return
		}
		if la == "-file" || la == "-f" && (head == "powershell" || head == "pwsh" || head == "php") {
			if k+1 < len(words) {
				scan(words[k+1], curDir)
			}
			return
		}
		if la == "-jar" && head == "java" {
			if k+1 < len(words) {
				scan(words[k+1], curDir)
			}
			return
		}
		if strings.HasPrefix(a, "--") {
			name := la
			attached := ""
			if i := strings.Index(la, "="); i >= 0 {
				name, attached = la[:i], a[i+1:]
			}
			if codeOpts[name] {
				if attached == "" {
					k++
				}
				continue
			}
			if longVals[name] {
				v := attached
				if v == "" && k+1 < len(words) {
					k++
					v = words[k]
				}
				// 预加载/require/import 类选项值是代码文件，一并扫描。
				if name == "--require" || name == "--import" ||
					name == "--loader" || name == "--experimental-loader" ||
					name == "--rcfile" || name == "--init-file" {
					scan(v, curDir)
				}
				continue
			}
			continue // 无值长选项
		}
		if strings.HasPrefix(a, "-") && a != "-" && len(a) > 1 {
			// 短选项簇逐字消费：带值字母的剩余部分或下一词为值。
			consumedNext := false
			for j := 1; j < len(a); j++ {
				c := a[j]
				if codeOpts["-"+strings.ToLower(string(c))] && head != "awk" && head != "gawk" && head != "mawk" {
					// -c/-e 内联代码：附着或下一词，之后是脚本参数。
					if j == len(a)-1 {
						consumedNext = true
					}
					j = len(a)
					break
				}
				if strings.ContainsRune(shortVals, rune(c)) {
					v := a[j+1:]
					if v == "" && k+1 < len(words) {
						consumedNext = true
						v = words[k+1]
					}
					// -r 预加载（node/ruby/bun）、-f 脚本文件
					// （awk/php）、-l 库（lua）的值是代码文件。
					if c == 'r' || c == 'f' || c == 'l' || c == 'L' {
						scan(v, curDir)
					}
					j = len(a)
					break
				}
			}
			if consumedNext {
				k++
			}
			continue
		}
		// 第一个位置参数即脚本（无扩展名亦尝试解析本地文件，
		// 第七轮：bash helper / python3 helper 不再漏扫）。
		scan(a, curDir)
		return
	}
}

// scanModuleRef python -m module：解析 module.py / module/__main__.py。
func scanModuleRef(mod, curDir string, scan func(path, baseDir string)) {
	rel := strings.ReplaceAll(mod, ".", "/")
	for _, cand := range []string{rel + ".py", rel + "/__main__.py", rel + "/__init__.py"} {
		scan(cand, curDir)
	}
}

// redirectInputFiles 段内输入重定向文件：< file / <file（排除
// << heredoc 与 <<< herestring，其内容在命令文本内已查）。
func redirectInputFiles(words []string) []string {
	var out []string
	for i, w := range words {
		switch {
		case w == "<":
			if i+1 < len(words) {
				out = append(out, words[i+1])
			}
		case strings.HasPrefix(w, "<") && !strings.HasPrefix(w, "<<") &&
			!strings.HasPrefix(w, "<(") && len(w) > 1:
			out = append(out, w[1:])
		case strings.HasPrefix(w, "<("):
			// 进程替换 <(cat evil.py)：内层词由段扫描覆盖文件词。
			inner := strings.TrimSuffix(strings.TrimPrefix(w, "<("), ")")
			if inner != "" {
				out = append(out, inner)
			}
		}
	}
	return out
}

// segmentSep 段与其后分隔符（| 管道 / ; 其它）。
type segmentSep struct {
	words []string
	pipe  bool // 本段输出经管道喂给下一段
}

// commandSegmentsSep 按分隔符切段并保留管道关系（重定向/管道
// 读代码判定用，第七轮 S1）。
func commandSegmentsSep(detail string) []segmentSep {
	var out []segmentSep
	var cur strings.Builder
	flush := func(pipe bool) {
		words := strings.Fields(strings.NewReplacer(
			"'", "", "\"", "", "`", "").Replace(cur.String()))
		cur.Reset()
		if len(words) > 0 {
			out = append(out, segmentSep{words, pipe})
		}
	}
	runes := []rune(detail)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '|' && i+1 < len(runes) && runes[i+1] == '|':
			flush(false)
			i++
		case r == '|':
			flush(true)
		case r == ';' || r == '\n':
			flush(false)
		case r == '&' && i+1 < len(runes) && runes[i+1] == '&':
			flush(false)
			i++
		case r == '(' || r == ')':
			cur.WriteRune(' ')
		default:
			cur.WriteRune(r)
		}
	}
	flush(false)
	return out
}

// contentRefPatterns 脚本内容引用其它代码文件的形态（含无
// 扩展名模块，第七轮 S1）。
var contentRefPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^\s*(?:import|from)\s+([A-Za-z_][\w.]*)`),
	regexp.MustCompile(`(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)`),
	regexp.MustCompile(`(?m)^\s*(?:source|\.)\s+([^\s;|&]+)`),
	regexp.MustCompile(`(?m)^\s*(?:bash|sh|zsh|python3?|perl|ruby|node|php|lua|exec)\s+([^\s;|&]+)`),
	regexp.MustCompile(`(?:^|[\s;|&])(\./[^\s;|&'"]+|\.\./[^\s;|&'"]+)`),
	regexp.MustCompile(`['"](\./[^\s'"]+|\.\./[^\s'"]+)['"]`),
}

// scanContentRefs 递归扫描脚本内容引用的代码文件：候选扩展名
// 与包入口逐个尝试，仅实际存在的文件被扫描（scan 内判定）。
func scanContentRefs(content, baseDir string, scan func(path, baseDir string)) {
	seenRef := map[string]bool{}
	tryRef := func(ref string) {
		ref = strings.Trim(strings.TrimSpace(ref), `"'(),;`)
		if ref == "" || seenRef[ref] || strings.Contains(ref, "://") ||
			strings.HasPrefix(ref, "-") || strings.Contains(ref, "$") {
			return
		}
		seenRef[ref] = true
		cands := []string{ref}
		if !strings.Contains(filepath.Base(ref), ".") {
			for _, ext := range []string{".py", ".sh", ".bash", ".js", ".mjs",
				".cjs", ".rb", ".pl", ".php", ".lua", ".ps1"} {
				cands = append(cands, ref+ext)
			}
			cands = append(cands, ref+"/__init__.py", ref+"/__main__.py",
				ref+"/index.js")
		}
		for _, c := range cands {
			scan(c, baseDir)
		}
	}
	for _, pat := range contentRefPatterns {
		for _, m := range pat.FindAllStringSubmatch(content, -1) {
			ref := m[1]
			// import a.b.c 形态转路径候选。
			if regexp.MustCompile(`^[A-Za-z_][\w.]*$`).MatchString(ref) &&
				!strings.Contains(ref, "/") {
				tryRef(strings.ReplaceAll(ref, ".", "/"))
				tryRef(ref)
				continue
			}
			tryRef(ref)
		}
	}
	// 带扩展名的路径引用（原有口径保留）。
	for _, ref := range scriptPathInContentPat.FindAllString(content, -1) {
		tryRef(ref)
	}
}

// writeMethodPatterns 间接文件写方法全检测（第七轮 H2）：
// PUT/DELETE/PATCH/POST 的方法声明、原始请求行、上传/数据选项。
var writeMethodPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?im)\b(?:method|request|x|http-method)\s*[=:]\s*['"]?(?:post|put|delete|patch)\b`),
	regexp.MustCompile(`(?im)^\s*(?:post|put|delete|patch)\s+\S+\s+http/`),
	regexp.MustCompile(`(?i)--method[= ](?:post|put|delete|patch)\b`),
	regexp.MustCompile(`(?i)(?:^|\s)-x\s*(?:post|put|delete|patch)\b`),
	regexp.MustCompile(`(?i)\b(?:upload-file|data-binary|data-raw|data-urlencode|data-ascii|form-string|post-data|post-file)\b`),
	regexp.MustCompile(`(?im)^\s*(?:data|form|upload|json|files)\s*[=:]`),
	regexp.MustCompile(`(?i)\.(?:post|put|delete|patch)\s*\(`),
}

// indirectContentWrite 间接目标文件内容是否含写方法/上传。
func indirectContentWrite(content string) bool {
	lower := strings.ToLower(content)
	for _, t := range []string{"data", "form", "upload", "post-data",
		"post-file", "request = post", "request=post", "method = post",
		"json =", "json="} {
		if strings.Contains(lower, t) {
			return true
		}
	}
	for _, pat := range writeMethodPatterns {
		if pat.MatchString(content) {
			return true
		}
	}
	return false
}

// scriptContentReadonly 脚本内容只读判定（第七轮放宽，与内联
// 只读同口径）：有只读联网形态且无写方法/raw socket/动态
// 代码/子进程。无联网痕迹的内容返回 false（由 Network 判定
// 是否相关，纯本地脚本不进此路）。
func scriptContentReadonly(content string) bool {
	if hasAnyTrace(strings.ToLower(content), dynamicCodeTraces) {
		return false
	}
	return readonlyNetwork(content, false, false, false, false, false)
}

// detailWriteTraces 命令文本本身是否含写方法/raw socket/动态
// 代码痕迹（脚本只读不得抵消命令本身的写操作）。
func detailWriteTraces(detail string) bool {
	if indirectContentWrite(detail) {
		return true
	}
	compact := strings.NewReplacer(" ", "", "\t", "", "'", "", "\"", "").
		Replace(strings.ToLower(detail))
	for _, t := range []string{"socket", "connect(", "dial(", "create_connection",
		"subprocess", "os.system", "popen", "exec(", "eval(", "sendall",
		"send(", "fsockopen", "upload", "--data", "--form", "-xpost",
		"-xput", "-xdelete", "-xpatch"} {
		if strings.Contains(compact, t) {
			return true
		}
	}
	for _, words := range commandSegments(detail) {
		for _, w := range words {
			if w == "-d" || w == "-F" || w == "-T" ||
				strings.HasPrefix(w, "-d@") || strings.HasPrefix(w, "-F@") {
				return true
			}
		}
	}
	return false
}
