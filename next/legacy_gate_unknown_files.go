// 第九轮修复 S1/H1：未知命令头参数可读文件一律扫内容、补
// 包装器/IaC/解释器、包拉取执行按网络代码执行。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - S1 未知命令头：参数中任一可读本地文件（不论扩展名、
//     flag 值形态 --config=path 一并）全量扫内容并哈希绑定
//     审批——evilcmd config.yml 此前只查命令文本目标，文件内
//     网络目标/痕迹漏扫。内容行/嵌套命令同口径。
//   - S1 包装器：conda/pdm/hatch/pixi/rye run、systemd-run、
//     chroot、flock、taskset、nsenter、unshare、bwrap、
//     firejail 按真实语法消费参数后取真命令（consumeWrapper9），
//     内层解释器/网络工具/未知命令不再被当包装器参数跳过。
//   - S1 IaC：ansible/ansible-playbook（playbook+inventory）、
//     terraform/tofu（*.tf）、pulumi（Pulumi.yaml+入口）、
//     vagrant（Vagrantfile）、packer（模板）、expect（脚本/-f）、
//     tox（tox.ini）、nox（noxfile.py）定位真文件扫内容。
//   - S1 解释器：julia/swift/dart/zig/escript/ocaml/qjs/
//     wasmtime 入 interpreters，子命令形态（dart run/zig run/
//     wasmtime run/swift run）定位真脚本扫内容。
//   - H1 包拉取执行：npx/bunx/uvx/pipx、pip/gem/cargo/go
//     install、composer/bundle/poetry/pipenv/uv、dotnet tool/
//     add package、deno install 等从网络拉代码并执行（安装
//     脚本/生命周期/入口），命令文本无目标可查——按网络代码
//     执行处理：须 Contained 或绑定 HIGH 审批，只读豁免不适用；
//     纯本地包文件（./x.whl、--path .）与显式离线标志不算拉取，
//     本地文件内容照扫。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"strings"

	"github.com/Autumn-27/artex/config"
)

// pkgHeads 包管理命令头（已知命令，不按未知命令处理；拉取
// 执行判定见 packageFetchExec，本地包文件参数照扫内容）。
var pkgHeads = map[string]bool{
	"pip": true, "pip3": true, "gem": true, "apt": true,
	"apt-get": true, "dnf": true, "yum": true, "apk": true,
	"pacman": true, "brew": true, "snap": true, "flatpak": true,
	"nix": true, "helm": true, "cpan": true, "cpanm": true,
	"luarocks": true, "opam": true, "stack": true, "cabal": true,
}

// scanReadableArgFiles 未知命令头/包管理头参数可读文件全扫：
// 任一参数词（或 --flag=path / key=path 的值部）是可读本地
// 文件即扫内容（scan 回调内判存在/去重/哈希绑定）。目录、
// URL、不存在的词跳过。重定向目标后的词是输出文件，不扫。
func scanReadableArgFiles(words []string, hi int, curDir string,
	scan func(path, baseDir string)) {
	for k := hi + 1; k < len(words); k++ {
		w := words[k]
		if w == ">" || w == ">>" || strings.HasPrefix(w, ">") {
			break
		}
		cands := []string{w}
		if i := strings.Index(w, "="); i > 0 {
			cands = append(cands, w[i+1:])
		}
		for _, c := range cands {
			c = strings.Trim(c, `"'(),;:`)
			if c == "" || strings.HasPrefix(c, "-") ||
				strings.Contains(c, "://") || strings.Contains(c, "$") {
				continue
			}
			if fileExists(joinDir(curDir, c)) {
				scan(c, curDir)
			}
		}
	}
}

// wrapperFlagSkip 消费包装器 flag：valueShort 为带值短选项字母
// 集，valueLong 为带值长选项名集，twoValueLong 为双值长选项
// （bwrap --bind src dst）。返回第一个位置参数下标（或 len）。
// "--" 后即位置参数。未知 flag 只跳过 flag 本身（附着值形态
// --x=v 已覆盖；分离值未知 flag 的值会被误认位置参数，调用方
// 按各包装器真实语法补齐带值名单）。
func wrapperFlagSkip(words []string, j int, valueShort string,
	valueLong, twoValueLong map[string]bool) int {
	for j < len(words) {
		a := words[j]
		if a == "--" {
			return j + 1
		}
		if strings.HasPrefix(a, "--") {
			name := strings.ToLower(a)
			attached := false
			if i := strings.Index(name, "="); i >= 0 {
				name, attached = name[:i], true
			}
			switch {
			case twoValueLong[name] && !attached:
				j += 3
			case valueLong[name] && !attached:
				j += 2
			default:
				j++
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" && len(a) > 1 {
			consumed := false
			for x := 1; x < len(a); x++ {
				if strings.ContainsRune(valueShort, rune(a[x])) {
					if x == len(a)-1 {
						j++ // 值在下一词
					}
					consumed = true
					break
				}
			}
			_ = consumed
			j++
			continue
		}
		return j
	}
	return j
}

func longSet(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// consumeWrapper9 第九轮包装器参数消费（consumeWrapper 分发）：
// 返回真命令词下标；shell=true 表示包装器本身启动 shell
// （chroot/nsenter/unshare 无内层命令、hatch/pixi/rye shell）。
// 非 run 子命令（conda install 等）返回 i 本身，头记包装器，
// 拉取判定由 packageFetchExec 按子命令处理。
func consumeWrapper9(words []string, i int, base string) (int, bool) {
	j := i + 1
	switch base {
	case "conda", "mamba", "micromamba", "pdm", "hatch", "pixi", "rye":
		// 全局 flag 后取子命令：conda --no-plugins run、pdm -p
		// py run、hatch -e env run、pixi --manifest-path p run。
		j = wrapperFlagSkip(words, j, "ep",
			longSet("--env", "--environment", "--python", "--project",
				"--manifest-path", "--prefix", "--name"), nil)
		if j >= len(words) {
			return i, false
		}
		sub := strings.ToLower(words[j])
		if sub == "shell" && (base == "hatch" || base == "pixi" || base == "rye") {
			return j, true
		}
		if sub != "run" {
			return i, false
		}
		j = wrapperFlagSkip(words, j+1, "npe",
			longSet("--name", "--prefix", "--cwd", "--env",
				"--environment", "--venv", "--python", "--project",
				"--manifest-path", "--frozen", "--locked"), nil)
		if j >= len(words) {
			return i, false
		}
		return j, false
	case "systemd-run":
		j = wrapperFlagSkip(words, j, "pE",
			longSet("--unit", "--description", "--property", "--setenv",
				"--working-directory", "--uid", "--gid", "--slice",
				"--on-active", "--on-boot", "--on-startup",
				"--on-unit-active", "--on-unit-inactive", "--on-calendar",
				"--timer-property", "--service-type", "--machine",
				"--host", "--nice", "--same-dir"), nil)
		if j >= len(words) {
			return i, false
		}
		return j, false
	case "chroot":
		j = wrapperFlagSkip(words, j, "",
			longSet("--userspec", "--groups"), nil)
		if j >= len(words) {
			return i, false
		}
		j++ // NEWROOT
		if j >= len(words) {
			return j, true // chroot /mnt 无命令即 shell
		}
		return j, false
	case "flock":
		// flock [opts] file cmd / flock file -c cmd... /
		// flock -c cmd file 形态少见，-c 后首词即真命令。
		for k := j; k < len(words); k++ {
			if words[k] == "-c" || words[k] == "--command" {
				if k+1 < len(words) {
					return k + 1, false
				}
				return i, false
			}
		}
		j = wrapperFlagSkip(words, j, "wE",
			longSet("--timeout", "--conflict-exit-code"), nil)
		if j >= len(words) {
			return i, false
		}
		j++ // 锁文件/fd
		if j >= len(words) {
			return i, false
		}
		return j, false
	case "taskset":
		for k := j; k < len(words); k++ {
			if words[k] == "-p" || words[k] == "--pid" {
				return i, false // 改亲和性，不执行命令
			}
			if !strings.HasPrefix(words[k], "-") {
				break
			}
		}
		j = wrapperFlagSkip(words, j, "c",
			longSet("--cpu-list"), nil)
		if j >= len(words) {
			return i, false
		}
		// -c list 形态时首位置参数即命令；mask 形态须再跳一词。
		for k := i + 1; k < j; k++ {
			if words[k] == "-c" || strings.HasPrefix(words[k], "--cpu-list") ||
				(strings.HasPrefix(words[k], "-c") && len(words[k]) > 2 &&
					!strings.HasPrefix(words[k], "--")) {
				return j, false
			}
		}
		if j+1 >= len(words) {
			return i, false
		}
		return j + 1, false // 跳 mask
	case "nsenter":
		j = wrapperFlagSkip(words, j, "t",
			longSet("--target", "--wd", "--root"), nil)
		if j >= len(words) {
			return j, true
		}
		return j, false
	case "unshare":
		j = wrapperFlagSkip(words, j, "Rw",
			longSet("--map-user", "--map-group", "--setuid", "--setgid",
				"--propagation", "--root", "--wd", "--kill-child",
				"--mount-proc", "--map-users", "--map-groups"), nil)
		if j >= len(words) {
			return j, true
		}
		return j, false
	case "bwrap":
		j = wrapperFlagSkip(words, j, "",
			longSet("--tmpfs", "--proc", "--dev", "--mqueue", "--chdir",
				"--uid", "--gid", "--hostname", "--perms", "--size",
				"--lock-file", "--exec-label", "--file-label", "--seccomp",
				"--add-seccomp-fd", "--userns", "--userns2", "--pidns",
				"--info-fd", "--json-status-fd", "--block-fd", "--sync-fd",
				"--argv0", "--cap-drop", "--cap-add", "--overlay-src",
				"--tmp-overlay"),
			longSet("--bind", "--ro-bind", "--dev-bind", "--setenv",
				"--symlink", "--file", "--bind-data", "--ro-bind-data",
				"--overlay", "--ro-overlay"))
		if j >= len(words) {
			return i, false
		}
		return j, false
	case "firejail":
		j = wrapperFlagSkip(words, j, "",
			longSet("--profile", "--whitelist", "--blacklist", "--net",
				"--dns", "--hostname", "--chdir", "--env", "--private",
				"--join", "--join-or-start", "--name", "--shell",
				"--netmask", "--defaultgw", "--interface", "--mac",
				"--mtu", "--veth-name", "--caps.drop", "--seccomp",
				"--rlimit-as", "--rlimit-cpu", "--rlimit-fsize",
				"--rlimit-nofile", "--rlimit-nproc", "--rlimit-sigpending",
				"--timeout", "--cpu", "--nice", "--private-bin",
				"--private-etc", "--private-lib", "--private-opt",
				"--private-srv", "--private-tmp", "--read-only",
				"--read-write", "--noexec", "--tmpfs", "--bind",
				"--overlay-named", "--x11", "--dbus-user", "--dbus-system",
				"--apparmor", "--protocol", "--keep-dev-ntsync"), nil)
		if j >= len(words) {
			return i, false // --list/--tree 等管理形态
		}
		return j, false
	}
	return i, false
}

// scanSubcommandInterpreter 子命令型新解释器定位真脚本：
// dart run/test/compile、zig run/build/test、wasmtime run/serve、
// swift run/build/test（Package.swift）、julia -L 预加载、
// ocaml -init、expect -f。返回 true 表示已按子命令口径处理。
func scanSubcommandInterpreter(words []string, hi int, head, curDir string,
	scan func(path, baseDir string)) bool {
	sub, subIdx := "", -1
	if k := firstPositional(words, hi); k >= 0 {
		sub, subIdx = strings.ToLower(words[k]), k
	}
	rest := []string{}
	if subIdx >= 0 && subIdx+1 < len(words) {
		rest = words[subIdx+1:]
	}
	positional := func(list []string) {
		for _, a := range list {
			if a == "--" {
				break
			}
			if !strings.HasPrefix(a, "-") {
				scan(a, curDir)
			}
		}
	}
	switch head {
	case "dart":
		switch sub {
		case "run", "test", "compile":
			positional(rest)
			scan("pubspec.yaml", curDir)
			return true
		case "pub":
			scan("pubspec.yaml", curDir)
			return true
		}
	case "zig":
		switch sub {
		case "run", "test":
			positional(rest)
			return true
		case "build":
			scan("build.zig", curDir)
			scan("build.zig.zon", curDir)
			return true
		}
	case "wasmtime":
		switch sub {
		case "run", "serve", "wast":
			positional(rest)
			return true
		}
	case "swift":
		switch sub {
		case "run", "build", "test":
			scan("Package.swift", curDir)
			return true
		}
	case "julia":
		for k := hi + 1; k < len(words); k++ {
			if words[k] == "-L" && k+1 < len(words) {
				scan(words[k+1], curDir)
			} else if strings.HasPrefix(words[k], "-L") && len(words[k]) > 2 {
				scan(words[k][2:], curDir)
			}
		}
	case "ocaml":
		for k := hi + 1; k < len(words); k++ {
			if words[k] == "-init" && k+1 < len(words) {
				scan(words[k+1], curDir)
			}
		}
	case "expect":
		for k := hi + 1; k < len(words); k++ {
			if words[k] == "-f" && k+1 < len(words) {
				scan(words[k+1], curDir)
				return true
			}
		}
	}
	return false
}

// scanRunnerArgs9 IaC/任务运行器定位真文件扫内容（repair8
// scanRunnerArgs 分发）：ansible/terraform/pulumi/vagrant/
// packer/tox/nox。清单/模板整文件扫，inventory 目标一并提取。
func scanRunnerArgs9(words []string, hi int, head, curDir string, sc scriptScanner) {
	if !runnerExec9(words, hi, head) {
		return // version/fmt/status 等不执行代码，不扫文件误拒
	}
	sub, subIdx := "", -1
	if k := firstPositional(words, hi); k >= 0 {
		sub, subIdx = strings.ToLower(words[k]), k
	}
	rest := []string{}
	if subIdx >= 0 && subIdx+1 < len(words) {
		rest = words[subIdx+1:]
	}
	// flagFile 扫带值 flag 的文件值（-i inventory / -e @vars /
	// --extra-vars @file / -r requirements）。
	flagFile := func(names ...string) {
		for k := hi + 1; k < len(words); k++ {
			a := words[k]
			for _, n := range names {
				if a == n && k+1 < len(words) {
					sc.file(strings.TrimPrefix(words[k+1], "@"), curDir)
				} else if strings.HasPrefix(a, n+"=") {
					sc.file(strings.TrimPrefix(a[len(n)+1:], "@"), curDir)
				} else if len(n) == 2 && strings.HasPrefix(a, n) &&
					len(a) > 2 && !strings.HasPrefix(a, "--") {
					sc.file(strings.TrimPrefix(a[2:], "@"), curDir)
				}
			}
		}
	}
	positional := func(list []string) {
		for _, a := range list {
			if a == "--" {
				break
			}
			if !strings.HasPrefix(a, "-") {
				sc.file(a, curDir)
			}
		}
	}
	switch head {
	case "ansible", "ansible-playbook", "ansible-galaxy":
		flagFile("-i", "--inventory", "-e", "--extra-vars", "-r",
			"--requirements-file", "--vault-password-file")
		if head == "ansible-playbook" {
			positional(words[hi+1:]) // playbook yml 全扫
		} else {
			// ad-hoc/galaxy：可读参数文件全扫（模块/清单）。
			scanReadableArgFiles(words, hi, curDir, sc.file)
		}
	case "terraform", "tofu":
		dir := curDir
		for k := hi + 1; k < len(words); k++ {
			if strings.HasPrefix(words[k], "-chdir=") {
				dir = joinDir(curDir, words[k][len("-chdir="):])
			}
		}
		scanDirFiles(dir, "*.tf", sc)
		scanDirFiles(dir, "*.tfvars", sc)
		scanDirFiles(dir, "*.tf.json", sc)
		positional(rest) // plan 文件等
	case "pulumi":
		sc.file("Pulumi.yaml", curDir)
		scanDirFiles(curDir, "Pulumi.*.yaml", sc)
		for _, f := range []string{"index.ts", "index.js", "__main__.py",
			"main.go", "Program.cs", "package.json", "requirements.txt",
			"go.mod"} {
			sc.file(f, curDir)
		}
	case "vagrant":
		sc.file("Vagrantfile", curDir)
		if sub == "ssh" {
			// vagrant ssh -c 'cmd...'：内层命令递归扫。
			for k := hi + 1; k < len(words); k++ {
				if (words[k] == "-c" || words[k] == "--command") && k+1 < len(words) {
					scanNestedCommand(words[k+1:], curDir, sc.deeper())
				}
			}
		}
	case "packer":
		dir := curDir
		scanDirFiles(dir, "*.pkr.hcl", sc)
		positional(rest) // 模板文件
	case "tox":
		for _, f := range []string{"tox.ini", "pyproject.toml", "setup.cfg"} {
			sc.file(f, curDir)
		}
	case "nox":
		sc.file("noxfile.py", curDir)
		flagFile("-f", "--noxfile")
	}
}

// runnerExec9 IaC/任务运行器子命令是否真执行代码。
func runnerExec9(words []string, hi int, head string) bool {
	sub := ""
	if k := firstPositional(words, hi); k >= 0 {
		sub = strings.ToLower(words[k])
	}
	for _, a := range words[hi+1:] {
		if a == "--version" || a == "--help" || a == "-h" || a == "version" {
			if sub == "" || sub == "version" {
				return false
			}
		}
	}
	switch head {
	case "ansible", "ansible-playbook":
		return true
	case "ansible-galaxy":
		return sub == "install" || sub == "collection" || sub == "role"
	case "terraform", "tofu":
		switch sub {
		case "init", "plan", "apply", "destroy", "import", "refresh",
			"console", "test", "taint", "untaint", "force-unlock":
			return true
		}
		return false
	case "pulumi":
		switch sub {
		case "up", "preview", "destroy", "refresh", "install", "new",
			"watch", "cancel":
			return true
		}
		return false
	case "vagrant":
		switch sub {
		case "up", "provision", "ssh", "destroy", "halt", "reload",
			"package", "box", "plugin", "snapshot", "push", "share":
			return true
		}
		return false
	case "packer":
		switch sub {
		case "build", "init", "validate", "console", "fix":
			return true
		}
		return false
	case "tox", "nox":
		return true
	}
	return false
}

// offlineFlag 显式离线/本地标志（包拉取豁免）：--offline、
// --no-index、--local、--frozen-lockfile 不算（仍可能拉取）。
func offlineFlag(args []string) bool {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "--offline", "--no-index", "--local", "--no-network",
			"--only-binary=:none:":
			return true
		}
		if strings.HasPrefix(strings.ToLower(a), "--find-links") {
			return true
		}
	}
	return false
}

// barePackageArg 参数中是否有裸包名/URL/VCS（非本地路径）：
// 本地形态 ./ ../ / ~/ 盘符路径、含路径分隔的相对路径、
// 包文件扩展名（.whl/.gem/.tgz/.tar.gz/.zip/.nupkg）。
func barePackageArg(args []string) bool {
	for _, a := range args {
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		la := strings.ToLower(a)
		if strings.Contains(la, "://") || strings.HasPrefix(la, "git+") ||
			strings.HasPrefix(la, "npm:") || strings.HasPrefix(la, "jsr:") ||
			strings.HasPrefix(la, "github:") {
			return true
		}
		if strings.HasPrefix(a, "./") || strings.HasPrefix(a, "../") ||
			strings.HasPrefix(a, "/") || strings.HasPrefix(a, "~/") ||
			a == "." || a == ".." {
			continue
		}
		for _, ext := range []string{".whl", ".gem", ".tgz", ".tar.gz",
			".zip", ".nupkg", ".crate", ".vsix"} {
			if strings.HasSuffix(la, ext) {
				goto next
			}
		}
		if strings.Contains(a, "/") && !strings.Contains(a, "@") {
			// 相对路径形态 a/b（无 @ 版本）：go install 的
			// example.com/pkg 含域名点，仍是网络包。
			first := strings.SplitN(a, "/", 2)[0]
			if !strings.Contains(first, ".") {
				continue
			}
		}
		return true
	next:
	}
	return false
}

// packageFetchExec 包拉取执行判定（H1）：从网络拉代码并执行
// （入口/安装脚本/生命周期），返回命中描述。逐段判定，包装器
// 后内层命令同口径（sudo pip install / conda run npx pkg）。
func packageFetchExec(detail string) (string, bool) {
	for _, words := range commandSegments(detail) {
		w, head, hi, _ := parseSegmentHead(words)
		if w == "" {
			continue
		}
		args := words[hi+1:]
		sub, subIdx := "", -1
		if k := firstPositional(words, hi); k >= 0 {
			sub, subIdx = strings.ToLower(words[k]), k-hi-1
		}
		rest := []string{}
		if subIdx >= 0 && subIdx+1 < len(args) {
			rest = args[subIdx+1:]
		}
		if offlineFlag(args) {
			continue
		}
		hit := func(how string) (string, bool) { return how, true }
		switch head {
		case "npx", "bunx", "uvx":
			if sub != "" {
				return hit(head + " 拉取执行 " + sub)
			}
		case "pipx":
			if sub == "run" || sub == "install" || sub == "upgrade" ||
				sub == "reinstall" {
				return hit("pipx " + sub + " 拉取执行")
			}
		case "pip", "pip3":
			if (sub == "install") && (barePackageArg(rest) ||
				hasWord(args, "-r") || hasWord(args, "--requirement")) {
				return hit(head + " install 拉取执行")
			}
		case "python", "python3":
			// python -m pip install pkg
			for k := 0; k+2 < len(args); k++ {
				if args[k] == "-m" && (args[k+1] == "pip" || args[k+1] == "pip3") &&
					strings.ToLower(args[k+2]) == "install" &&
					barePackageArg(args[k+3:]) {
					return hit("python -m pip install 拉取执行")
				}
			}
		case "gem":
			if (sub == "install" || sub == "update") && barePackageArg(rest) {
				return hit("gem " + sub + " 拉取执行")
			}
		case "cargo":
			if sub == "install" && barePackageArg(rest) &&
				!hasWord(args, "--path") {
				return hit("cargo install 拉取执行")
			}
			if sub == "add" {
				return hit("cargo add 拉取")
			}
		case "go":
			if (sub == "install" || sub == "get") && barePackageArg(rest) {
				return hit("go " + sub + " 拉取执行")
			}
		case "npm", "yarn", "pnpm", "bun":
			switch sub {
			case "install", "ci", "add", "update", "upgrade", "exec",
				"dlx", "x", "create", "init":
				if sub == "init" && len(rest) == 0 {
					continue
				}
				return hit(head + " " + sub + " 拉取执行")
			}
		case "composer":
			switch sub {
			case "install", "update", "require", "create-project",
				"global":
				return hit("composer " + sub + " 拉取执行")
			}
		case "bundle":
			if sub == "install" || sub == "update" || sub == "add" {
				return hit("bundle " + sub + " 拉取执行")
			}
		case "poetry", "pipenv":
			switch sub {
			case "install", "update", "add", "sync":
				return hit(head + " " + sub + " 拉取执行")
			}
		case "uv":
			switch sub {
			case "add", "sync", "lock":
				if sub != "lock" {
					return hit("uv " + sub + " 拉取执行")
				}
			case "pip":
				if len(rest) > 0 && strings.ToLower(rest[0]) == "install" &&
					barePackageArg(rest[1:]) {
					return hit("uv pip install 拉取执行")
				}
			case "tool":
				if len(rest) > 0 {
					switch strings.ToLower(rest[0]) {
					case "install", "run", "upgrade":
						return hit("uv tool " + strings.ToLower(rest[0]) + " 拉取执行")
					}
				}
			case "run":
				if hasWord(args, "--with") || hasWord(args, "--with-editable") {
					return hit("uv run --with 拉取执行")
				}
			}
		case "dotnet":
			switch sub {
			case "tool", "workload":
				if len(rest) > 0 {
					switch strings.ToLower(rest[0]) {
					case "install", "update":
						return hit("dotnet " + sub + " " +
							strings.ToLower(rest[0]) + " 拉取执行")
					}
				}
			case "add":
				if len(rest) > 0 && strings.ToLower(rest[0]) == "package" {
					return hit("dotnet add package 拉取")
				}
			case "restore":
				return hit("dotnet restore 拉取")
			}
		case "deno":
			if sub == "install" || sub == "add" || sub == "cache" {
				return hit("deno " + sub + " 拉取执行")
			}
		case "dart":
			if sub == "pub" && len(rest) > 0 {
				switch strings.ToLower(rest[0]) {
				case "get", "add", "upgrade", "global":
					return hit("dart pub " + strings.ToLower(rest[0]) + " 拉取")
				}
			}
		case "conda", "mamba", "micromamba":
			// 非 run 子命令头记 conda 本身，args 首词即子命令。
			switch sub {
			case "install", "create", "update", "upgrade":
				return hit(head + " " + sub + " 拉取执行")
			}
		case "pdm", "hatch", "pixi", "rye":
			switch sub {
			case "install", "add", "update", "sync":
				return hit(head + " " + sub + " 拉取执行")
			}
		case "apt", "apt-get", "dnf", "yum", "apk", "brew", "snap",
			"flatpak", "helm", "cpanm", "luarocks", "opam", "stack",
			"cabal":
			switch sub {
			case "install", "add", "upgrade", "update":
				if head == "helm" && sub == "update" {
					continue
				}
				return hit(head + " " + sub + " 拉取执行")
			}
		case "pacman":
			for _, a := range args {
				if strings.HasPrefix(a, "-S") && !strings.HasPrefix(a, "-Ss") &&
					!strings.HasPrefix(a, "-Si") {
					return hit("pacman -S 拉取执行")
				}
			}
		case "nix":
			if sub == "run" || sub == "shell" || sub == "profile" ||
				sub == "develop" {
				return hit("nix " + sub + " 拉取执行")
			}
		case "ansible-galaxy":
			if sub == "install" || sub == "collection" || sub == "role" {
				return hit("ansible-galaxy 拉取执行")
			}
		case "vagrant":
			if (sub == "box" || sub == "plugin") && len(rest) > 0 &&
				strings.ToLower(rest[0]) == "install" ||
				sub == "box" && len(rest) > 0 && strings.ToLower(rest[0]) == "add" {
				return hit("vagrant " + sub + " 拉取执行")
			}
		case "terraform", "tofu", "packer":
			if sub == "init" {
				return hit(head + " init 拉取 provider/插件执行")
			}
		case "pulumi":
			if sub == "install" || sub == "plugin" {
				return hit("pulumi " + sub + " 拉取执行")
			}
		case "mix":
			if strings.HasPrefix(sub, "archive.install") ||
				strings.HasPrefix(sub, "escript.install") ||
				sub == "local.hex" || sub == "local.rebar" ||
				sub == "deps.get" {
				return hit("mix " + sub + " 拉取执行")
			}
		}
	}
	return "", false
}

// envDefaultOn 默认开环境开关：统一布尔方言，off/false/0/no
// 显式关，其余（含未设/无法识别）按开。带变量名的调用方应
// 用 envBoolOr 以便无法识别时打警告。
func envDefaultOn(v string) bool {
	b, ok := config.ParseBoolValue(v)
	return !ok || b
}

// singleLabelAuthorized 单标签内网主机名是否被 Scope 显式授权
// （Hosts/Domains 精确条目，第九轮 M2）：此类主机 DNS 复查
// 解析失败/解析到私网不按 rebinding 拒绝——授权对象就是该
// 内网主机本身；排除名单命中仍拒（调用方先查）。
func singleLabelAuthorized(scope Scope, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.Contains(host, ".") {
		return false
	}
	for _, list := range [][]string{scope.Hosts, scope.Domains} {
		for _, e := range list {
			if hostOf(e) == host {
				return true
			}
		}
	}
	return false
}
