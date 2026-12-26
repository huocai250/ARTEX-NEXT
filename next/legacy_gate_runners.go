// 第八轮修复 S1：运行器漏扫全修。作者：火柴(huocai250)，AGPL-3.0。
//   - 子命令型运行器此前只扫到子命令词本身（deno run evil.ts 只扫
//     "run"、bun run deploy 只扫 "run"），真脚本/清单脚本内容漏扫：
//     deno run/test/bench/task/eval、bun run/test/bunx、go run/test/
//     generate、npm/yarn/pnpm run/exec/test/start/install（生命周期
//     脚本）、make/gmake Makefile（-C/-f）、java 类名/-cp 类路径/
//     --source、cargo/dotnet/gradle/mvn/ant/bazel/ninja/cmake、
//     rake/just/task/composer、bundle/poetry/pipenv/uv run 递归、
//     npx/ts-node/tsx 等代码执行入口，全部定位到真脚本/清单并扫内容。
//   - 清单脚本（package.json scripts、deno.json tasks、composer
//     scripts）只扫被调用的那条命令内容（+引用文件递归），清单
//     文件本身全文件哈希绑定审批；Makefile/build 文件整文件扫。
//   - 脚本内容里再调运行器/解释器（shell 脚本内 npm run deploy、
//     Makefile recipe 内 python3 evil.py）逐行递归扫描（深度上限
//     与已扫文件去重防环）。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// scriptScanner 脚本扫描回调集（文件/虚拟内容/仅哈希绑定）。
type scriptScanner struct {
	depth       int
	scanFile    func(path, baseDir string, depth int)
	scanContent func(content, baseDir string, depth int)
	hashOnly    func(path, baseDir string)
}

func (s scriptScanner) file(path, baseDir string) {
	if s.scanFile != nil {
		s.scanFile(path, baseDir, s.depth)
	}
}

func (s scriptScanner) content(content, baseDir string) {
	if s.scanContent != nil {
		s.scanContent(content, baseDir, s.depth)
	}
}

func (s scriptScanner) deeper() scriptScanner { s.depth++; return s }

// runnerHeads 子命令型代码运行器/构建入口（命令位即代码执行面，
// 是否真执行由 runnerExec 按子命令判定，如 go version 不算）。
var runnerHeads = map[string]bool{
	"deno": true, "bun": true, "bunx": true, "go": true,
	"npm": true, "yarn": true, "pnpm": true, "npx": true,
	"make": true, "gmake": true, "ninja": true, "cmake": true,
	"cargo": true, "dotnet": true, "gradle": true, "gradlew": true,
	"mvn": true, "mvnw": true, "ant": true, "bazel": true,
	"rake": true, "just": true, "task": true, "composer": true,
	"bundle": true, "poetry": true, "pipenv": true, "uv": true,
	"ts-node": true, "tsx": true, "java": true, "kotlin": true,
	"scala-cli": true, "mix": true, "rebar3": true,
	// 第九轮 S1：IaC/任务运行器（ansible/terraform/pulumi/
	// vagrant/packer/tox/nox，scanRunnerArgs9 定位真文件）。
	"ansible": true, "ansible-playbook": true, "ansible-galaxy": true,
	"terraform": true, "tofu": true, "pulumi": true,
	"vagrant": true, "packer": true, "tox": true, "nox": true,
}

// dispatchCodeArgs 按命令头分发脚本扫描：运行器走 scanRunnerArgs，
// 解释器走 scanInterpreterArgs。
func dispatchCodeArgs(words []string, hi int, head, curDir string, sc scriptScanner) {
	if runnerHeads[head] {
		scanRunnerArgs(words, hi, head, curDir, sc)
		return
	}
	scanInterpreterArgs(words, hi, head, curDir, sc.file)
}

// firstPositional 返回 hi 后第一个非 flag 词下标（跳过 -- 与
// 带值选项由调用方按需处理）；无则 -1。
func firstPositional(words []string, hi int) int {
	for k := hi + 1; k < len(words); k++ {
		if words[k] == "--" {
			if k+1 < len(words) {
				return k + 1
			}
			return -1
		}
		if !strings.HasPrefix(words[k], "-") || words[k] == "-" {
			return k
		}
	}
	return -1
}

// dirFlagValue 解析 -C/--prefix/--cwd/--dir/--manifest-path 等
// 切换工作目录的选项，返回新目录（相对 curDir）。
func dirFlagValue(words []string, hi int, curDir string, names ...string) string {
	dir := curDir
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		for _, n := range names {
			if a == n && k+1 < len(words) {
				dir = joinDir(curDir, words[k+1])
			} else if strings.HasPrefix(a, n+"=") {
				dir = joinDir(curDir, a[len(n)+1:])
			} else if n == "-C" && strings.HasPrefix(a, "-C") && len(a) > 2 &&
				!strings.HasPrefix(a, "--") {
				dir = joinDir(curDir, a[2:])
			}
		}
	}
	return dir
}

func joinDir(base, p string) string {
	p = strings.Trim(p, `"'`)
	if filepath.IsAbs(p) || base == "" {
		return p
	}
	return filepath.Join(base, p)
}

// scanManifestScript 扫清单中被调用的脚本命令：清单文件哈希绑定，
// 只判定被调用命令内容（引用文件由 content 递归）。
// section 为 scripts/tasks 字段名；name 为空时扫全部条目
// （install 生命周期等）。清单不可读/无此条目时整文件扫描兜底
// （fail-closed，不漏）。
func scanManifestScript(manifest, section, name, dir string, sc scriptScanner) {
	abs, data, _, huge, ok := readLocalFile(manifest, dir)
	if !ok || huge {
		sc.file(manifest, dir) // 不可读不判定、超大按网络 fail-closed
		return
	}
	sc.hashOnly(abs, dir)
	var doc map[string]any
	cmds := []string{}
	if err := json.Unmarshal(data, &doc); err == nil {
		if sec, ok := doc[section].(map[string]any); ok {
			if name != "" {
				if v, ok := sec[name].(string); ok {
					cmds = append(cmds, v)
				}
			} else {
				for _, v := range sec {
					if s, ok := v.(string); ok {
						cmds = append(cmds, s)
					}
				}
			}
		}
	}
	if len(cmds) == 0 {
		// JSONC/解析失败/条目缺失：正则兜底取 "name": "cmd"，
		// 仍取不到则整文件扫（宁可多扫不可漏扫）。
		if name != "" {
			pat := regexp.MustCompile(`"` + regexp.QuoteMeta(name) + `"\s*:\s*"([^"]*)"`)
			if m := pat.FindStringSubmatch(string(data)); m != nil {
				cmds = append(cmds, m[1])
			}
		}
		if len(cmds) == 0 {
			sc.content(string(data), filepath.Dir(abs))
			return
		}
	}
	for _, cmd := range cmds {
		sc.content(cmd, filepath.Dir(abs))
	}
}

// scanDirFiles 扫目录下匹配 glob 的文件（go 包目录、dotnet 工程）。
func scanDirFiles(dir, pattern string, sc scriptScanner) {
	matches, _ := filepath.Glob(filepath.Join(dir, pattern))
	for _, m := range matches {
		sc.file(m, dir)
	}
}

// scanRunnerArgs 定位运行器将执行的真脚本/清单并扫描内容。
func scanRunnerArgs(words []string, hi int, head, curDir string, sc scriptScanner) {
	args := words[hi+1:]
	sub, subIdx := "", -1
	if k := firstPositional(words, hi); k >= 0 {
		sub, subIdx = strings.ToLower(words[k]), k
	}
	rest := []string{}
	if subIdx >= 0 && subIdx+1 < len(words) {
		rest = words[subIdx+1:]
	}
	// positionalFiles 扫 rest 中全部非 flag 词为文件（deno test
	// a.ts b.ts、go run a.go b.go）。
	positionalFiles := func(list []string, dir string) {
		for _, a := range list {
			if a == "--" {
				break
			}
			if !strings.HasPrefix(a, "-") {
				sc.file(a, dir)
			}
		}
	}
	switch head {
	case "deno":
		switch sub {
		case "run", "test", "bench", "compile", "check", "lint", "fmt":
			// 带值选项（--config 等）后的真脚本：逐词扫非 flag，
			// 选项值误扫只会因文件不存在跳过。
			positionalFiles(rest, curDir)
		case "task":
			name := ""
			if len(rest) > 0 {
				name = rest[0]
			}
			if fileExists(joinDir(curDir, "deno.json")) {
				scanManifestScript("deno.json", "tasks", name, curDir, sc)
			} else {
				scanManifestScript("deno.jsonc", "tasks", name, curDir, sc)
			}
		case "eval":
			// 内联代码在命令文本已查痕迹/目标。
		default:
			if sub != "" {
				sc.file(words[subIdx], curDir) // deno evil.ts 形态兜底
			}
		}
	case "bun", "bunx":
		if head == "bunx" {
			scanNPMPackage(sub, curDir, sc)
			return
		}
		switch sub {
		case "run":
			name := ""
			if len(rest) > 0 {
				name = rest[0]
			}
			// bun run <file> 直接执行文件；<name> 查 package.json。
			if name != "" && fileExists(joinDir(curDir, name)) {
				sc.file(name, curDir)
			} else {
				scanManifestScript("package.json", "scripts", name, curDir, sc)
			}
		case "test", "build":
			positionalFiles(rest, curDir)
		case "install", "add", "update":
			scanManifestScript("package.json", "scripts", "", curDir, sc)
		case "x":
			scanNPMPackage(firstNonFlag(rest), curDir, sc)
		default:
			if sub != "" {
				sc.file(words[subIdx], curDir) // bun evil.ts
			}
		}
	case "go":
		switch sub {
		case "run", "test", "generate", "vet":
			// go run a.go b.go / go run ./pkg / go run .
			sawFile := false
			for _, a := range rest {
				if a == "--" {
					break
				}
				if strings.HasPrefix(a, "-") {
					continue
				}
				sawFile = true
				if strings.HasSuffix(a, ".go") {
					sc.file(a, curDir)
				} else {
					scanDirFiles(joinDir(curDir, a), "*.go", sc)
				}
			}
			if !sawFile {
				scanDirFiles(curDir, "*.go", sc)
			}
		}
	case "npm", "yarn", "pnpm":
		dir := dirFlagValue(words, hi, curDir, "--prefix", "-C", "--cwd", "--dir")
		switch sub {
		case "run", "run-script":
			scanManifestScript("package.json", "scripts", firstNonFlag(rest), dir, sc)
		case "test", "start", "stop", "restart":
			scanManifestScript("package.json", "scripts", sub, dir, sc)
		case "exec", "dlx", "x":
			scanNestedCommand(rest, dir, sc)
		case "install", "ci", "add", "update", "rebuild":
			// 生命周期脚本（preinstall/postinstall/prepare）全扫。
			scanManifestScript("package.json", "scripts", "", dir, sc)
		default:
			if head == "yarn" && sub != "" {
				// yarn <name> 等价 yarn run <name>。
				scanManifestScript("package.json", "scripts", sub, dir, sc)
			}
		}
	case "npx":
		scanNestedCommand(args, curDir, sc)
	case "ts-node", "tsx":
		if sub != "" {
			sc.file(words[subIdx], curDir)
		}
	case "make", "gmake":
		dir := dirFlagValue(words, hi, curDir, "-C", "--directory")
		makefile := ""
		for k := hi + 1; k < len(words); k++ {
			if words[k] == "-f" || words[k] == "--file" || words[k] == "--makefile" {
				if k+1 < len(words) {
					makefile = words[k+1]
				}
			} else if strings.HasPrefix(words[k], "-f") && len(words[k]) > 2 &&
				!strings.HasPrefix(words[k], "--") {
				makefile = words[k][2:]
			} else if strings.HasPrefix(words[k], "--file=") {
				makefile = words[k][len("--file="):]
			}
		}
		if makefile != "" {
			sc.file(makefile, dir)
		} else {
			// GNU make 默认查找顺序三名全扫（存在者生效）。
			for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
				sc.file(name, dir)
			}
		}
	case "ninja":
		dir := dirFlagValue(words, hi, curDir, "-C")
		sc.file("build.ninja", dir)
	case "cmake":
		for k := hi + 1; k < len(words); k++ {
			if words[k] == "-P" && k+1 < len(words) {
				sc.file(words[k+1], curDir) // cmake -P script.cmake
			}
			if words[k] == "-S" && k+1 < len(words) {
				sc.file("CMakeLists.txt", joinDir(curDir, words[k+1]))
			}
		}
		sc.file("CMakeLists.txt", curDir)
	case "cargo":
		switch sub {
		case "run", "test", "build", "check", "bench":
			dir := curDir
			if mp := dirFlagValue(words, hi, curDir, "--manifest-path"); mp != curDir {
				dir = filepath.Dir(mp)
			}
			sc.file("Cargo.toml", dir)
			sc.file("build.rs", dir) // 构建脚本真执行
			sc.file("src/main.rs", dir)
			sc.file("src/lib.rs", dir)
		}
	case "dotnet":
		switch sub {
		case "run", "build", "test", "publish":
			scanDirFiles(curDir, "*.csproj", sc)
			scanDirFiles(curDir, "*.fsproj", sc)
			scanDirFiles(curDir, "*.cs", sc)
			scanDirFiles(curDir, "*.fs", sc)
		case "script":
			positionalFiles(rest, curDir)
		default:
			if strings.HasSuffix(sub, ".dll") {
				sc.file(words[subIdx], curDir)
			}
		}
	case "gradle", "gradlew":
		for _, f := range []string{"build.gradle", "build.gradle.kts",
			"settings.gradle", "settings.gradle.kts"} {
			sc.file(f, curDir)
		}
	case "mvn", "mvnw":
		sc.file("pom.xml", curDir)
	case "ant":
		sc.file("build.xml", curDir)
	case "bazel":
		for _, f := range []string{"BUILD", "BUILD.bazel", "WORKSPACE",
			"WORKSPACE.bazel", "MODULE.bazel"} {
			sc.file(f, curDir)
		}
	case "rake":
		sc.file("Rakefile", curDir)
	case "just":
		sc.file("justfile", curDir)
		sc.file(".justfile", curDir)
	case "task":
		sc.file("Taskfile.yml", curDir)
		sc.file("Taskfile.yaml", curDir)
	case "composer":
		switch sub {
		case "run-script", "run":
			scanManifestScript("composer.json", "scripts", firstNonFlag(rest), curDir, sc)
		case "install", "update":
			scanManifestScript("composer.json", "scripts", "", curDir, sc)
		}
	case "bundle":
		if sub == "exec" {
			scanNestedCommand(rest, curDir, sc)
		}
	case "poetry", "pipenv", "uv":
		if sub == "run" {
			scanNestedCommand(rest, curDir, sc)
		}
	case "java":
		scanJavaArgs(words, hi, curDir, sc)
	case "kotlin":
		if sub != "" {
			sc.file(words[subIdx], curDir)
		}
	case "scala-cli":
		positionalFiles(rest, curDir)
	case "mix":
		sc.file("mix.exs", curDir)
	case "rebar3":
		sc.file("rebar.config", curDir)
	default:
		scanRunnerArgs9(words, hi, head, curDir, sc)
	}
}

func firstNonFlag(list []string) string {
	for _, a := range list {
		if a == "--" {
			continue
		}
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// scanNestedCommand 递归扫嵌套命令（npm exec -- node evil.js、
// bundle exec ruby evil.rb、uv run python evil.py、npx pkg）：
// 首词是解释器/运行器/脚本路径时按其口径扫，否则按 npm 包定位。
func scanNestedCommand(list []string, dir string, sc scriptScanner) {
	for len(list) > 0 && (list[0] == "--" || strings.HasPrefix(list[0], "-")) {
		// npx -y pkg / npm exec --yes -- cmd：跳 flag（带值 flag
		// 的值误认命令时文件不存在跳过，不漏真命令后续词）。
		list = list[1:]
	}
	if len(list) == 0 {
		return
	}
	head := baseCommand(strings.ReplaceAll(list[0], "\\", "/"))
	switch {
	case interpreters[head] || runnerHeads[head]:
		dispatchCodeArgs(list, 0, head, dir, sc.deeper())
	case isScriptPath(list[0]):
		sc.file(list[0], dir)
	case pkgHeads[head] || !knownCommand(head):
		// 第九轮 S1：嵌套未知命令头参数可读文件一律扫内容。
		scanReadableArgFiles(list, 0, dir, sc.file)
		if !pkgHeads[head] {
			scanNPMPackage(list[0], dir, sc)
		}
	default:
		scanNPMPackage(list[0], dir, sc)
	}
}

// scanNPMPackage npx/bunx 包定位：node_modules/<pkg> 的 bin 入口
// 与 package.json 全扫（存在才扫；不存在时包将从网络拉取执行，
// 命令文本无目标可查——由 codeExecution 按代码执行走审批门）。
func scanNPMPackage(pkg, dir string, sc scriptScanner) {
	if pkg == "" {
		return
	}
	pkg = strings.TrimPrefix(pkg, "@")
	if i := strings.LastIndex(pkg, "@"); i > 0 {
		pkg = pkg[:i] // pkg@version
	}
	base := filepath.Join(dir, "node_modules", pkg)
	sc.file(filepath.Join(base, "package.json"), dir)
	scanDirFiles(base, "*.js", sc)
	scanDirFiles(filepath.Join(base, "bin"), "*", sc)
}

// scanJavaArgs java 入口全扫：-jar 包、-cp/-classpath 类路径下
// 主类 .class/.java、单文件源码 Main.java、裸类名 Main（同目录
// Main.class/Main.java）、--source 版本后源码。
func scanJavaArgs(words []string, hi int, curDir string, sc scriptScanner) {
	classpath := []string{curDir}
	mainClass := ""
	for k := hi + 1; k < len(words); k++ {
		a := words[k]
		switch {
		case a == "-jar" && k+1 < len(words):
			sc.file(words[k+1], curDir)
			return
		case (a == "-cp" || a == "-classpath" || a == "--class-path" ||
			a == "-p" || a == "--module-path") && k+1 < len(words):
			k++
			classpath = nil
			for _, p := range strings.Split(words[k], string(os.PathListSeparator)) {
				if p != "" {
					classpath = append(classpath, joinDir(curDir, p))
				}
			}
		case strings.HasPrefix(a, "-cp=") || strings.HasPrefix(a, "--class-path="):
			classpath = nil
			for _, p := range strings.Split(a[strings.Index(a, "=")+1:], string(os.PathListSeparator)) {
				if p != "" {
					classpath = append(classpath, joinDir(curDir, p))
				}
			}
		case a == "--source" && k+1 < len(words):
			k++ // 版本号，下一位置参数为源码文件
		case strings.HasPrefix(a, "-"):
			// -Dprop=val/-Xmx 等 JVM 选项跳过（带值长选项值误认
			// 主类时 .class/.java 不存在跳过）。
			if (a == "--add-modules" || a == "--add-opens" ||
				a == "--add-exports" || a == "-m" || a == "--module") &&
				k+1 < len(words) {
				k++
				if a == "-m" || a == "--module" {
					mainClass = words[k] // module[/MainClass]
					if i := strings.Index(mainClass, "/"); i >= 0 {
						mainClass = mainClass[i+1:]
					}
				}
			}
		default:
			if mainClass == "" {
				mainClass = a
			}
		}
	}
	if mainClass == "" {
		return
	}
	if strings.HasSuffix(mainClass, ".java") || strings.HasSuffix(mainClass, ".class") ||
		strings.HasSuffix(mainClass, ".jar") || strings.Contains(mainClass, "/") {
		sc.file(mainClass, curDir)
		return
	}
	// 裸类名 com.foo.Main -> 各类路径下 com/foo/Main.class/.java。
	rel := strings.ReplaceAll(mainClass, ".", "/")
	for _, cp := range classpath {
		sc.file(filepath.Join(cp, rel+".class"), curDir)
		sc.file(filepath.Join(cp, rel+".java"), curDir)
	}
}

// runnerExec 运行器子命令是否真执行代码（codeExecution 用）：
// 版本/帮助类子命令不算，其余执行型子命令与构建入口算。
func runnerExec(words []string, hi int, head string) bool {
	sub := ""
	if k := firstPositional(words, hi); k >= 0 {
		sub = strings.ToLower(words[k])
	}
	switch head {
	case "make", "gmake", "ninja", "rake", "just", "task",
		"gradle", "gradlew", "mvn", "mvnw", "ant", "bazel":
		return true // 构建文件即代码，任何目标都执行 recipe/任务
	case "deno":
		switch sub {
		case "run", "test", "bench", "task", "eval", "compile", "repl", "":
			return true
		}
		return false
	case "bun":
		switch sub {
		case "run", "test", "build", "install", "add", "update", "x", "":
			return true
		}
		return sub != "" && !strings.HasPrefix(sub, "-") // bun evil.ts
	case "bunx", "npx", "ts-node", "tsx", "kotlin", "scala-cli":
		return true
	case "go":
		switch sub {
		case "run", "test", "generate", "vet":
			return true
		}
		return false
	case "npm", "yarn", "pnpm":
		switch sub {
		case "run", "run-script", "test", "start", "stop", "restart",
			"exec", "dlx", "x", "install", "ci", "add", "update", "rebuild":
			return true
		}
		return head == "yarn" && sub != ""
	case "cargo", "dotnet":
		switch sub {
		case "run", "test", "build", "check", "bench", "publish", "script":
			return true
		}
		return strings.HasSuffix(sub, ".dll")
	case "cmake":
		return true // 配置阶段即执行 CMakeLists
	case "composer":
		switch sub {
		case "run-script", "run", "install", "update":
			return true
		}
		return false
	case "bundle":
		return sub == "exec"
	case "poetry", "pipenv", "uv":
		return sub == "run"
	case "java":
		return sub != "" || hasWord(words, "-jar")
	case "mix", "rebar3":
		return sub != ""
	default:
		return runnerExec9(words, hi, head)
	}
}

func hasWord(words []string, w string) bool {
	for _, a := range words {
		if a == w {
			return true
		}
	}
	return false
}

// scanContentRunnerLines 脚本/清单内容逐行递归：内容里调运行器/
// 解释器/脚本（npm run deploy、python3 evil.py、./evil.sh、
// make -C sub）时定位真脚本继续扫。深度由 scanner 控制防环。
func scanContentRunnerLines(content, baseDir string, sc scriptScanner) {
	if sc.depth >= 4 {
		return
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, seg := range commandSegmentsSep(line) {
			words := seg.words
			w, head, hi, _ := parseSegmentHead(words)
			if w == "" {
				continue
			}
			switch {
			case runnerHeads[head] && runnerExec(words, hi, head):
				scanRunnerArgs(words, hi, head, baseDir, sc)
			case interpreters[head]:
				scanInterpreterArgs(words, hi, head, baseDir, sc.file)
			case isScriptPath(w) && !netTools[head]:
				sc.file(w, baseDir)
			case pkgHeads[head] || !knownCommand(head):
				// 第九轮 S1：内容内未知命令头参数可读文件全扫。
				scanReadableArgFiles(words, hi, baseDir, sc.file)
			}
		}
	}
}
