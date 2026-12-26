// 第十轮修复 H1/H2：未知命令配置文件目标逐个过 Scope 放行、
// 包拉取 registry 放宽。作者：火柴(huocai250)，AGPL-3.0。
//   - H1：未知命令头（及包管理头）参数是数据/配置文件
//     （yml/json/toml/ini/txt/list 等）且内容无代码执行痕迹时，
//     文件内目标与命令文本目标同口径：逐个查 Scope+DNS 复查，
//     全在范围内放行，不再无条件要求 Contained。此前
//     evilcmd config.yml（target 在 Scope 内）被 scripts.Network
//     无条件拒绝，与 evilcmd <范围内目标> 直接放行不一致。
//     代码文件（脚本扩展名/含 subprocess/eval/命令痕迹）、
//     无可提取目标、超大文件仍按原脚本门 fail-closed；
//     越界/排除/DNS rebinding 目标仍拒绝。
//   - H2：包拉取执行不再默认挡工具安装。判定 registry 来源：
//     显式 registry/index/source/channel 在 Scope 内、或为该
//     包管理器 well-known 默认公开 registry（显式写出默认
//     registry 同口径）、或无显式 registry 走默认 registry 且
//     已配置授权 Scope（项目上下文）时放行，不强制 Contained/
//     HIGH 审批。自定义越界 registry、直链/VCS 包 URL 越界、
//     本地 registry 配置文件（.npmrc/pip.conf/.cargo/config
//     等）指向越界 registry 时仍按网络代码执行处理（须
//     Contained 或绑定 HIGH 审批，且字面越界目标 Scope 拒绝）。
//     Contained 可达性：默认 compose 沙箱(docker)+透明网关
//     (ARTEX_SANDBOX_TRANSPARENT=true)+artex-gateway 心跳
//     可达；原生部署须 ARTEX_NEXT_LEGACY_CONTAINED=on 显式
//     声明外部管控（compose 已透传该变量，第十轮补）。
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

// dataConfigExts 数据/配置文件扩展名（内容是数据不是代码）。
var dataConfigExts = map[string]bool{
	"yml": true, "yaml": true, "json": true, "toml": true,
	"ini": true, "cfg": true, "conf": true, "txt": true,
	"xml": true, "csv": true, "list": true, "lst": true,
	"env": true, "properties": true, "lock": true, "sum": true,
	"hosts": true, "targets": true,
}

// dataConfigNames 无扩展名数据/配置文件名。
var dataConfigNames = map[string]bool{
	".npmrc": true, ".yarnrc": true, ".yarnrc.yml": true,
	"pip.conf": true, ".condarc": true, ".gemrc": true,
	"nuget.config": true, "gemfile.lock": true,
	"composer.lock": true, "cargo.lock": true, "yarn.lock": true,
	"pipfile.lock": true, "go.sum": true, "requirements.txt": true,
}

// configCodeTraces 配置内容里的代码执行痕迹：命中即不是纯数据
// 配置，按脚本门处理（playbook local-exec、清单 scripts 命令等）。
var configCodeTraces = []string{
	"subprocess", "os.system", "popen", "eval(", "exec(",
	"system(", "__import__", "importlib", "local-exec",
	"provisioner", "downloadstring", "invoke-expression",
	"invoke-webrequest", "invoke-restmethod", "powershell",
	"bash -c", "sh -c", "cmd /c", "curl ", "wget ",
	"python3 ", "python ", "node ", "perl ", "ruby ",
	"$(", "<(", "&&", "||", "`",
	"command:", "cmd:", "shell:", "inline:", "script:",
	"scripts:", "preinstall", "postinstall", "prepare:",
}

// isDataConfigFile 文件是否为数据/配置文件形态：已知数据扩展名/
// 文件名，或无扩展名且内容为纯数据行（单 token / key=value /
// key: value / 注释），代码行（多词语句、括号调用）不算。
func isDataConfigFile(path, content string) bool {
	base := strings.ToLower(filepath.Base(path))
	if dataConfigNames[base] {
		return true
	}
	if i := strings.LastIndex(base, "."); i > 0 {
		return dataConfigExts[base[i+1:]]
	}
	// 无扩展名：逐行纯数据判定（targets 清单、host 列表）。
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") ||
			strings.HasPrefix(line, "//") || strings.HasPrefix(line, "- ") {
			continue
		}
		if strings.ContainsAny(line, "(){}[];") {
			return false
		}
		fields := strings.Fields(line)
		if len(fields) == 1 {
			continue
		}
		// key = value / key: value 形态（value 可多词，如
		// mode = socket connect 仍是数据声明不是代码）。
		if len(fields) >= 2 && (strings.HasSuffix(fields[0], ":") ||
			fields[1] == "=" || fields[1] == ":" ||
			strings.Contains(fields[0], "=")) {
			continue
		}
		return false
	}
	return true
}

// configContentPureData 配置内容是否纯数据（无代码执行痕迹、
// 无动态代码痕迹）。写方法/socket 声明是数据口径，目标由
// Scope 逐个校验，不在此拒绝（与 curl -X POST 范围内同口径）。
func configContentPureData(content string) bool {
	lower := strings.ToLower(content)
	if hasAnyTrace(lower, dynamicCodeTraces) {
		return false
	}
	for _, t := range configCodeTraces {
		if strings.Contains(lower, t) {
			return false
		}
	}
	return true
}

// defaultRegistryHosts 各包管理器 well-known 默认公开 registry
// 主机（基础设施来源，不是测试目标）。系统包管理器（apt/dnf/
// apk/pacman/brew/snap/flatpak）的仓库由部署方系统配置决定，
// 无显式来源时按默认放行（见 packageRegistryAllowed）。
var defaultRegistryHosts = map[string][]string{
	"pip": {"pypi.org", "files.pythonhosted.org"}, "pip3": {"pypi.org", "files.pythonhosted.org"},
	"python": {"pypi.org", "files.pythonhosted.org"}, "python3": {"pypi.org", "files.pythonhosted.org"},
	"uv": {"pypi.org", "files.pythonhosted.org"}, "uvx": {"pypi.org", "files.pythonhosted.org"},
	"pipx": {"pypi.org", "files.pythonhosted.org"}, "poetry": {"pypi.org", "files.pythonhosted.org"},
	"pipenv": {"pypi.org", "files.pythonhosted.org"}, "pdm": {"pypi.org", "files.pythonhosted.org"},
	"hatch": {"pypi.org", "files.pythonhosted.org"}, "rye": {"pypi.org", "files.pythonhosted.org"},
	"npm": {"registry.npmjs.org"}, "npx": {"registry.npmjs.org"},
	"yarn": {"registry.yarnpkg.com", "registry.npmjs.org"},
	"pnpm": {"registry.npmjs.org"}, "bun": {"registry.npmjs.org"},
	"bunx": {"registry.npmjs.org"},
	"gem":  {"rubygems.org"}, "bundle": {"rubygems.org"},
	"cargo":      {"crates.io", "index.crates.io", "static.crates.io"},
	"go":         {"proxy.golang.org", "sum.golang.org", "storage.googleapis.com"},
	"composer":   {"packagist.org", "repo.packagist.org"},
	"dotnet":     {"api.nuget.org", "nuget.org"},
	"deno":       {"deno.land", "jsr.io", "registry.npmjs.org"},
	"dart":       {"pub.dev"},
	"conda":      {"repo.anaconda.com", "conda.anaconda.org"},
	"mamba":      {"repo.anaconda.com", "conda.anaconda.org"},
	"micromamba": {"repo.anaconda.com", "conda.anaconda.org"},
	"pixi":       {"conda.anaconda.org", "repo.anaconda.com"},
	"helm":       {"charts.helm.sh"},
	"cpan":       {"cpan.org", "www.cpan.org"}, "cpanm": {"cpan.org", "www.cpan.org"},
	"luarocks": {"luarocks.org"}, "opam": {"opam.ocaml.org"},
	"stack": {"hackage.haskell.org"}, "cabal": {"hackage.haskell.org"},
	"nix":            {"cache.nixos.org", "github.com"},
	"ansible-galaxy": {"galaxy.ansible.com"},
	"terraform":      {"registry.terraform.io"}, "tofu": {"registry.opentofu.org", "registry.terraform.io"},
	"packer":  {"github.com"},
	"pulumi":  {"get.pulumi.com", "registry.npmjs.org", "pypi.org"},
	"mix":     {"hex.pm", "repo.hex.pm"},
	"vagrant": {"vagrantcloud.com", "app.vagrantup.com"},
}

// systemPkgHeads 系统包管理器：仓库源由部署方系统配置
// （apt sources/dnf repos/apk repositories/mirrorlist/brew tap/
// snap store/flatpak remote），命令无显式来源时按默认放行；
// 显式 URL 来源仍逐个查 Scope/默认名单。
var systemPkgHeads = map[string]bool{
	"apt": true, "apt-get": true, "dnf": true, "yum": true,
	"apk": true, "pacman": true, "brew": true, "snap": true,
	"flatpak": true,
}

// knownChannelNames conda 等已知公开 channel 名（非主机名）。
var knownChannelNames = map[string]bool{
	"defaults": true, "conda-forge": true, "main": true,
	"free": true, "r": true, "msys2": true, "bioconda": true,
	"pytorch": true, "nvidia": true,
}

// registryFlagNames 带 registry/index/source 值的 flag 名。
var registryFlagNames = map[string]bool{
	"--index-url": true, "--extra-index-url": true, "--index": true,
	"--default-index": true, "--registry": true, "--source": true,
	"--channel": true, "--repo": true, "--repository": true,
	"--feed": true, "--nuget-source": true, "--trusted-host": true,
	"--proxy": true, "--mirror": true, "--remote": true,
}

// registryEnvNames 带 registry 来源的环境变量名（前缀匹配
// CARGO_REGISTRIES_/BUNDLE_MIRROR__ 单独处理）。
var registryEnvNames = map[string]bool{
	"PIP_INDEX_URL": true, "PIP_EXTRA_INDEX_URL": true,
	"UV_INDEX_URL": true, "UV_DEFAULT_INDEX": true,
	"npm_config_registry": true, "NPM_CONFIG_REGISTRY": true,
	"YARN_NPM_REGISTRY_SERVER": true, "GOPROXY": true,
	"GEM_SOURCE": true, "CONDA_CHANNELS": true,
	"DOTNET_NUGET_SOURCE": true, "NUGET_SOURCE": true,
	"HELM_REPOSITORY": true, "COMPOSER_REPOSITORIES": true,
}

// registryHostOf 把 registry 值归一为主机名：URL 取 host、
// scp 形态 git@host:path 取 host、裸名原样（channel/registry 名）。
func registryHostOf(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if v == "" || v == "direct" || v == "off" || v == "none" {
		return ""
	}
	if strings.Contains(v, "://") {
		return hostOf(v)
	}
	if i := strings.Index(v, "@"); i >= 0 {
		rest := v[i+1:]
		if j := strings.IndexAny(rest, ":/"); j >= 0 {
			rest = rest[:j]
		}
		return strings.ToLower(rest)
	}
	// 裸主机/路径形态 registry.example.com/simple 取首段。
	if i := strings.Index(v, "/"); i > 0 && strings.Contains(v[:i], ".") {
		return strings.ToLower(v[:i])
	}
	return strings.ToLower(v)
}

// explicitRegistryHosts 提取命令中显式 registry 来源主机与
// 直链/VCS 包 URL 主机（逐段）。返回 (hosts, 是否有显式来源)。
func explicitRegistryHosts(detail string) ([]string, bool) {
	var hosts []string
	explicit := false
	add := func(v string) {
		// GOPROXY/conda channels 等多值：逗号/管道/空格分隔。
		for _, part := range strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == '|' || r == ';'
		}) {
			if h := registryHostOf(part); h != "" {
				hosts = append(hosts, h)
				explicit = true
			}
		}
	}
	for _, words := range commandSegments(detail) {
		_, head, hi, _ := parseSegmentHead(words)
		for k, w := range words {
			// 环境赋值 PIP_INDEX_URL=... cmd。
			if i := strings.Index(w, "="); i > 0 && k < hi {
				name := w[:i]
				if registryEnvNames[name] ||
					strings.HasPrefix(name, "CARGO_REGISTRIES_") ||
					strings.HasPrefix(name, "BUNDLE_MIRROR__") {
					add(w[i+1:])
				}
				continue
			}
			if k <= hi {
				continue
			}
			lw := strings.ToLower(w)
			if i := strings.Index(lw, "="); i > 0 && registryFlagNames[lw[:i]] {
				add(w[i+1:])
				continue
			}
			if registryFlagNames[lw] && k+1 < len(words) {
				add(words[k+1])
				continue
			}
			// 短 flag：pip -i index、dotnet -s source、conda -c channel。
			if (w == "-i" && (head == "pip" || head == "pip3" || head == "uv")) ||
				(w == "-s" && head == "dotnet") ||
				(w == "-c" && (head == "conda" || head == "mamba" || head == "micromamba")) {
				if k+1 < len(words) {
					add(words[k+1])
				}
				continue
			}
			// 直链/VCS 包参数：URL、git+、github: 等来源主机。
			if strings.Contains(lw, "://") || strings.HasPrefix(lw, "git+") ||
				strings.HasPrefix(lw, "github:") || strings.HasPrefix(lw, "gitlab:") {
				v := w
				v = strings.TrimPrefix(v, "git+")
				add(v)
			}
		}
	}
	return dedupeStrings(hosts), explicit
}

// localRegistryConfigHosts 读工作目录 registry 配置文件
// （.npmrc/pip.conf/.cargo/config 等）中 registry/index/source
// 行的来源主机。文件不存在/不可读不判定。
func localRegistryConfigHosts(workDir string) []string {
	if workDir == "" {
		return nil
	}
	files := []string{".npmrc", ".yarnrc.yml", "pip.conf",
		filepath.Join(".pip", "pip.conf"), filepath.Join(".cargo", "config.toml"),
		filepath.Join(".cargo", "config"), "NuGet.Config", "nuget.config",
		".condarc", ".gemrc"}
	var hosts []string
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(workDir, f))
		if err != nil || len(data) > 1<<20 {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			ll := strings.ToLower(line)
			if !strings.Contains(ll, "registry") && !strings.Contains(ll, "index") &&
				!strings.Contains(ll, "source") && !strings.Contains(ll, "channel") &&
				!strings.Contains(ll, "feed") && !strings.Contains(ll, "repository") &&
				!strings.Contains(ll, "mirror") {
				continue
			}
			for _, u := range urlPattern.FindAllString(line, -1) {
				if h := hostOf(u); h != "" {
					hosts = append(hosts, h)
				}
			}
		}
	}
	return dedupeStrings(hosts)
}

// packageRegistryAllowed 包拉取 registry 放宽判定（H2）：
// 返回 (是否放行, 允许的 registry 主机集——供目标过滤，
// registry 主机不是测试目标不按越界拒绝)。
// 放行条件（全部包拉取段同口径）：
//   - 显式来源主机全部在 Scope 内、或为默认公开 registry、
//     或为已知公开 channel 名；
//   - 无显式来源时走默认 registry，且已配置授权 Scope；
//   - 本地 registry 配置文件来源同上逐个判定。
//
// Scope 未配置时不放行（仍须 Contained/HIGH，fail-closed）。
func packageRegistryAllowed(scope Scope, detail, workDir string) (bool, map[string]bool) {
	allowedHosts := map[string]bool{}
	if scope.Empty() {
		return false, allowedHosts
	}
	// 收集本命令涉及的默认 registry 主机集。
	defaults := map[string]bool{}
	hasPkg := false
	for _, words := range commandSegments(detail) {
		if _, ok := packageFetchExec(strings.Join(words, " ")); !ok {
			continue
		}
		hasPkg = true
		_, head, _, _ := parseSegmentHead(words)
		for _, h := range defaultRegistryHosts[head] {
			defaults[h] = true
		}
		// python -m pip 形态 head=python 已含 pypi；uv tool 等同理。
		if head == "python" || head == "python3" {
			for _, h := range defaultRegistryHosts["pip"] {
				defaults[h] = true
			}
		}
	}
	if !hasPkg {
		return false, allowedHosts
	}
	for h := range defaults {
		allowedHosts[h] = true
	}
	check := func(hosts []string) bool {
		for _, h := range hosts {
			if knownChannelNames[h] || defaults[h] || scope.Allows(h) {
				allowedHosts[h] = true
				continue
			}
			return false
		}
		return true
	}
	explicit, hasExplicit := explicitRegistryHosts(detail)
	if hasExplicit && !check(explicit) {
		return false, allowedHosts
	}
	if !check(localRegistryConfigHosts(workDir)) {
		return false, allowedHosts
	}
	// 无显式来源：默认 registry/系统仓库 + 已配置 Scope 放行。
	// 有显式来源且全过：范围内/默认 registry 放行。
	return true, allowedHosts
}

// extractConfigTargets 配置文件目标专用提取（第十轮 H1）：
// URL/域名/IP/CIDR/host:port/user@host/通配 + host/target 等
// 键的单标签值 + 清单单 token 行。避免通用 ExtractTargets 把
// 配置键名（host/mode/socket 等词）误提取为单标签目标。
func extractConfigTargets(content string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = hostOf(strings.TrimSpace(strings.Trim(h, `"'(),;`)))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range urlPattern.FindAllString(content, -1) {
		add(m)
	}
	for _, m := range cidrPattern.FindAllString(content, -1) {
		if iv, ok := parseIPSegment(m); ok {
			add(segmentString(iv))
		}
	}
	for _, m := range wildcardDomPat.FindAllString(content, -1) {
		add("*." + normDomain(m[2:]))
	}
	for _, m := range ipv4Pattern.FindAllString(content, -1) {
		if validIPv4(m) {
			add(m)
		}
	}
	for _, m := range userHostPat.FindAllStringSubmatch(content, -1) {
		add(m[1])
	}
	for _, m := range hostPattern.FindAllString(content, -1) {
		tld := strings.ToLower(m[strings.LastIndex(m, ".")+1:])
		if !fileExtDenylist[tld] {
			add(m)
		}
	}
	for _, m := range hostPortPat.FindAllStringSubmatch(content, -1) {
		if strings.ContainsAny(m[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
			validIPv4(m[1]) {
			add(m[1])
		}
	}
	// 键值单标签 + 清单行：host: intranet-host / - db01 / db01。
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexAny(line, ":="); i > 0 {
			key := strings.ToLower(strings.TrimSpace(line[:i]))
			val := strings.Fields(strings.TrimSpace(line[i+1:]))
			if len(val) > 0 {
				switch key {
				case "host", "hostname", "target", "server", "endpoint",
					"address", "domain", "url", "ip", "dest", "destination":
					add(val[0])
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 1 {
			w := fields[0]
			if ip := normalizeNumericIP(w); ip != "" {
				add(ip)
			} else if !strings.Contains(w, ".") &&
				strings.ContainsAny(w, "-0123456789") &&
				!genericCommandWords[strings.ToLower(w)] {
				add(w)
			}
		}
	}
	return out
}

// allSegmentsPkgOrLocal 全部命令段是否为包拉取/本地/未知命令
// （第十轮 H2：pkgAllowed 清除 runner codeNet 的前提，防
// pip install 同段夹带解释器网络代码被一并放行）。
func allSegmentsPkgOrLocal(detail string) bool {
	for _, words := range commandSegments(detail) {
		w, head, hi, shell := parseSegmentHead(words)
		if w == "" {
			continue
		}
		if shell || netTools[head] || containerHead(head) {
			return false
		}
		if _, isPkg := packageFetchExec(strings.Join(words, " ")); isPkg {
			continue
		}
		if localUtils[head] || !knownCommand(head) {
			continue
		}
		// python -m pip install 形态已由 packageFetchExec 命中；
		// 其余解释器/运行器段不算包拉取段。
		_ = hi
		return false
	}
	return true
}

func containerHead(head string) bool {
	return head == "docker" || head == "podman" || head == "kubectl"
}
