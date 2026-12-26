// 旧执行路径安全门（第二轮修复 S1）。作者：火柴(huocai250)，AGPL-3.0。
// 旧 Bash/自定义工具/MCP 是主执行链，安全门必须 fail-closed：
//   - Scope 未配置时，任何带网络目标或网络工具的命令一律拒绝（不再跳过）；
//     纯本地命令（ls/cat 本地文件）不涉及授权目标，仍可运行，Strict 模式
//     下 Scope 为空则全部拒绝。
//   - 目标提取覆盖：任意 scheme URL、IPv4/IPv6/CIDR、host:port、user@host、
//     任意 TLD 域名、单标签主机名（网络工具参数位）、十六进制/八进制/十进制
//     整数 IP 形态。
//   - 第四轮 H4 收窄：纯本地命令放行（echo $HOME、ls $(pwd)、本地
//     python 脚本、grep 域名串）；变量/命令/进程替换与解释器只在
//     网络相关时拦（网络工具、网络目标参数、代码含网络痕迹、动态/
//     编码代码、容器逃逸面），不加提示词外限制。网络相关执行仍
//     fail-closed：替换出现即拒（结果不可静态校验）、解释器须真实
//     出口管控（Contained）、目标逐个查 Scope+DNS 复查、curl/wget
//     跟随重定向无管控即拒（H2）。CRITICAL 专项审批通过者除外。
//   - 第五轮 H1：未知命令带已提取目标按网络相关拦（localUtils 纯
//     本地放行）、版本 stem 归一、间接目标无 Contained 拒、tar/sed
//     exec 动作拦；网络解释器/curl -L 在 Scope 内+HIGH 绑定审批可
//     放行不强制 Contained（legacy_gate_commands.go）。
//   - WebFetch（kind=webfetch）同走本门：目标查 Scope、重定向逐跳复查
//     （internal/webfetch 接入）。
//   - CRITICAL 模式审批绑定到 kind+目标+命令哈希且一次性消费，任意一条
//     已批准记录不再解锁全部 CRITICAL 命令。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var (
	urlPattern  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s'"` + "`" + `]+`)
	cidrPattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern = regexp.MustCompile(`\[[0-9a-fA-F:]+\]|(?:\b[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b`)
	// 任意 TLD 域名（含 .local/.internal/.corp/.onion 等），文件扩展名在代码中排除。
	hostPattern  = regexp.MustCompile(`\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}\b`)
	hostPortPat  = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9.\-]*):(\d{1,5})\b`)
	hexIPPattern = regexp.MustCompile(`\b0[xX][0-9a-fA-F]{7,8}\b`)
	octIPPattern = regexp.MustCompile(`\b0[0-7]{2}\.0[0-7]{2}\.0[0-7]{2}\.0[0-7]{2}\b`)
	dwordIPPat   = regexp.MustCompile(`\b[1-9]\d{8,9}\b`)
	userHostPat  = regexp.MustCompile(`\b[^\s/@:'"]+@([a-zA-Z0-9][a-zA-Z0-9.\-]*)\b`)
	varTargetPat = regexp.MustCompile(`\$(\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))`)
	// 第七轮 H1：整段目标形态（IPv6 CIDR、完整/简写区间、
	// 通配与八位组区间、通配域名），整段提取、整段查 Scope。
	ipv6CIDRPat     = regexp.MustCompile(`\b[0-9a-fA-F:]*:[0-9a-fA-F:]*/\d{1,3}\b`)
	rangeFullPat    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}-(?:\d{1,3}\.){3}\d{1,3}\b`)
	rangeShortPat   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}-\d{1,3}\b`)
	octetSegPat     = regexp.MustCompile(`\b(?:\d{1,3}|\*|\d{1,3}-\d{1,3})(?:\.(?:\d{1,3}|\*|\d{1,3}-\d{1,3})){3}`)
	wildcardDomPat  = regexp.MustCompile(`\*\.(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}\b`)
	fileExtDenylist = map[string]bool{
		"go": true, "py": true, "txt": true, "md": true, "json": true, "yaml": true,
		"yml": true, "sh": true, "log": true, "sql": true, "html": true, "htm": true,
		"js": true, "ts": true, "tsx": true, "css": true, "png": true, "jpg": true,
		"jpeg": true, "gif": true, "pdf": true, "zip": true, "tar": true, "gz": true,
		"exe": true, "dll": true, "so": true, "dylib": true, "bin": true, "dat": true,
		"cfg": true, "conf": true, "ini": true, "toml": true, "xml": true, "csv": true,
		"php": true, "jsp": true, "asp": true, "aspx": true, "rb": true, "pl": true,
		"c": true, "h": true, "cpp": true, "java": true, "class": true, "jar": true,
		"db": true, "sqlite": true, "key": true, "pem": true, "crt": true,
		"nse": true, "lua": true, "list": true, "lst": true, "out": true,
		// 第九轮 S1：新解释器/IaC 文件扩展名不是域名 TLD。
		"jl": true, "swift": true, "dart": true, "zig": true,
		"ml": true, "exp": true, "wasm": true, "tf": true,
		"hcl": true, "zon": true, "escript": true,
		// 代码方法链尾段不是域名（requests.get / os.system /
		// socket.connect，第六轮只读放宽后不再误提取为目标）。
		"get": true, "post": true, "put": true, "delete": true,
		"head": true, "connect": true, "send": true, "recv": true,
		"read": true, "write": true, "open": true, "close": true,
		"run": true, "exec": true, "eval": true, "system": true,
		"loads": true, "dumps": true, "parse": true, "join": true,
		"split": true, "append": true, "keys": true, "values": true,
		"items": true, "now": true, "format": true, "strip": true,
		"request": true, "response": true, "error": true,
		"urlopen": true, "urlretrieve": true, "gethostbyname": true,
		"getaddrinfo": true, "client": true, "http": true,
		"https": true, "socket": true, "dial": true, "listen": true,
	}
	// netTools 网络工具命令词：其参数位单标签主机名也算目标，
	// 无可解析目标（变量/清单文件/监听）时拒绝。
	netTools = map[string]bool{
		"curl": true, "wget": true, "nmap": true, "masscan": true, "nc": true,
		"ncat": true, "netcat": true, "socat": true, "ssh": true, "scp": true,
		"sftp": true, "ftp": true, "telnet": true, "ping": true, "ping6": true,
		"dig": true, "host": true, "nslookup": true, "traceroute": true,
		"tracepath": true, "openssl": true, "ldapsearch": true, "smbclient": true,
		"rpcclient": true, "impacket-psexec": true, "psexec.py": true,
		"wmiexec.py": true, "smbexec.py": true, "secretsdump.py": true,
		"hydra": true, "medusa": true, "john": false, "sqlmap": true,
		"nikto": true, "gobuster": true, "ffuf": true, "dirsearch": true,
		"whatweb": true, "wafw00f": true, "enum4linux": true, "nbtscan": true,
		"arp-scan": true, "fping": true, "hping3": true, "zmap": true,
		"rustscan": true, "naabu": true, "httpx": true, "nuclei": true,
		"kerbrute": true, "crackmapexec": true, "netexec": true, "nxc": true,
		"evil-winrm": true, "xfreerdp": true, "rdesktop": true, "mysql": true,
		"psql": true, "redis-cli": true, "mongo": true, "mongosh": true,
		"certutil": true, "bitsadmin": true, "aria2c": true, "axel": true,
		"tftp": true, "snmpwalk": true, "snmpget": true, "ldapadd": true,
		"git-remote-https": true, "wget2": true, "httpie": true, "xh": true,
	}
	// interpreters 解释器/代码执行器：可任意发起网络连接，按网络能力处理。
	interpreters = map[string]bool{
		"python": true, "python3": true, "perl": true, "ruby": true,
		"node": true, "deno": true, "bun": true, "php": true, "lua": true,
		"tclsh": true, "rscript": true, "groovy": true, "java": true,
		"bash": true, "sh": true, "zsh": true, "fish": true, "dash": true,
		"ksh": true, "powershell": true, "pwsh": true, "cmd": true,
		"osascript": true, "cscript": true, "wscript": true, "mshta": true,
		"rundll32": true, "regsvr32": true, "awk": true, "gawk": true,
		"mawk": true, "npx": true, "uvx": true, "pipx": true,
		"docker": true, "podman": true, "kubectl": true,
		// 第九轮 S1：补解释器（julia/swift/dart/zig/escript/
		// ocaml/qjs/wasmtime/expect，此前未知命令带脚本不扫内容）。
		"julia": true, "swift": true, "dart": true, "zig": true,
		"escript": true, "ocaml": true, "ocamlrun": true, "qjs": true,
		"wasmtime": true, "expect": true, "bunx": true,
	}
	// commandWrappers 命令位前缀：其后第一个非 flag 词才是真命令。
	commandWrappers = map[string]bool{
		"sudo": true, "doas": true, "env": true, "timeout": true,
		"nohup": true, "setsid": true, "nice": true, "stdbuf": true,
		"command": true, "builtin": true, "xargs": true, "runuser": true,
		"busybox": true, "time": true, "watch": true, "su": true,
		// 第九轮 S1：补包装器（conda/pdm/hatch/pixi/rye run、
		// systemd-run/chroot/flock/taskset/nsenter/unshare/
		// bwrap/firejail），参数按真实语法消费后取真命令
		// （consumeWrapper9），内层命令不再被当参数跳过。
		"conda": true, "mamba": true, "micromamba": true,
		"pdm": true, "hatch": true, "pixi": true, "rye": true,
		"systemd-run": true, "chroot": true, "flock": true,
		"taskset": true, "nsenter": true, "unshare": true,
		"bwrap": true, "firejail": true,
	}
	// localUtils 已知本地工具：wrapper 后出现即真命令（非代码执行）。
	localUtils = map[string]bool{
		"ls": true, "cat": true, "echo": true, "grep": true, "head": true,
		"tail": true, "wc": true, "find": true, "stat": true, "file": true,
		"pwd": true, "whoami": true, "id": true, "date": true, "ps": true,
		"mkdir": true, "cp": true, "mv": true, "rm": true, "touch": true,
		"chmod": true, "chown": true, "tar": true, "zip": true, "unzip": true,
		"jq": true, "sort": true, "uniq": true, "cut": true, "tr": true,
		"sed": true, "diff": true, "md5sum": true, "sha256sum": true,
		"systemctl": true, "journalctl": true, "df": true, "du": true,
		"free": true, "uname": true, "hostname": true, "env": true,
		"printenv": true, "which": true, "type": true, "true": true,
		"false": true, "test": true, "sleep": true, "kill": true,
		"cd": true, "printf": true, "export": true, "unset": true,
		"set": true, "read": true, "exit": true, "return": true,
		"shift": true, "umask": true, "jobs": true, "wait": true,
		"pushd": true, "popd": true, "history": true, "alias": true,
		"local": true, "declare": true, "readonly": true,
		"basename": true, "dirname": true, "realpath": true,
		"readlink": true, "seq": true, "yes": true, "rev": true,
		"tac": true, "nl": true, "od": true, "xxd": true,
		"base64": true, "gzip": true, "gunzip": true, "xz": true,
		"zcat": true, "strings": true,
		// 第十一轮 H3：补已知纯本地工具（只读本地信息/文本处理）。
		"rg": true, "fd": true, "bat": true, "tree": true,
		"less": true, "more": true, "top": true, "lsof": true,
		"lsblk": true, "dmesg": true, "column": true, "comm": true,
		"paste": true, "iconv": true, "sha1sum": true,
		"sha512sum": true, "cksum": true, "hostnamectl": true,
		"timedatectl": true, "localectl": true, "lsmod": true,
	}
	// genericCommandWords 未知命令的通用子命令/模式词，不是单标签
	// 主机名（evilcmd scan intranet-host 中 scan 不提取、主机名提取）。
	genericCommandWords = map[string]bool{
		"scan": true, "run": true, "check": true, "test": true,
		"list": true, "show": true, "get": true, "build": true,
		"deploy": true, "start": true, "stop": true, "status": true,
		"help": true, "version": true, "init": true, "config": true,
		"update": true, "install": true, "clean": true, "report": true,
		"audit": true, "probe": true, "enum": true, "info": true,
		"search": true, "find": true, "dump": true, "extract": true,
		"parse": true, "convert": true, "generate": true, "create": true,
		"delete": true, "add": true, "remove": true, "set": true,
		"enable": true, "disable": true, "open": true, "close": true,
		"read": true, "write": true, "send": true, "listen": true,
		"serve": true, "client": true, "server": true, "all": true,
		"full": true, "quick": true, "deep": true, "safe": true,
		"standard": true, "verbose": true, "debug": true, "quiet": true,
		"force": true, "yes": true, "no": true, "true": true,
		"false": true, "none": true, "default": true, "auto": true,
		"manual": true, "local": true, "remote": true,
		"post": true, "put": true, "patch": true,
		"head": true, "options": true,
		// 第七轮放宽（单标签误拒缓解）：常见模式/格式/文件类词。
		"output": true, "input": true, "file": true, "mode": true,
		"format": true, "json": true, "xml": true, "text": true,
		"html": true, "csv": true, "yaml": true, "toml": true,
		"fast": true, "slow": true, "high": true, "low": true,
		"medium": true, "critical": true, "warning": true,
		"error": true, "success": true, "failed": true, "done": true,
		"ready": true, "pending": true, "running": true,
		"main": true, "master": true, "dev": true, "prod": true,
		"staging": true, "release": true,
	}
	scriptExts = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "py": true, "pl": true,
		"rb": true, "js": true, "mjs": true, "ts": true, "php": true,
		"ps1": true, "bat": true, "cmd": true, "vbs": true, "jscript": true,
		"lua": true, "r": true, "groovy": true, "jar": true,
		"java": true, "class": true, "go": true, "tsx": true,
		"kts": true, "exs": true, "cmake": true,
		// 第九轮 S1：新解释器脚本扩展名。
		"jl": true, "swift": true, "dart": true, "zig": true,
		"ml": true, "exp": true, "wasm": true,
	}
	// nonTargetValueFlags 值不是网络目标的 flag（脚本名/端口/输出文件/
	// 速率/接口等），其后单标签词不按主机名提取（第五轮低项：
	// nmap --script vulners 不再误拒）。
	nonTargetValueFlags = map[string]bool{
		"--script": true, "--script-args": true, "--script-help": true,
		"-p": true, "--top-ports": true, "--port-ratio": true,
		"-on": true, "-ox": true, "-og": true, "-oa": true, "-os": true,
		"--stylesheet": true, "--datadir": true, "-e": true,
		"--source-port": true, "-g": true, "--scan-delay": true,
		"--max-scan-delay": true, "--max-rate": true, "--min-rate": true,
		"--min-parallelism": true, "--max-parallelism": true,
		"-x": true, "--request": true, "--method": true,
		"-h": false, "--header": true, "-a": true, "--user-agent": true,
		"--referer": true, "-u": true, "--user": true, "--data": true,
		"-d": true, "--form": true, "-f": false,
		"--host-timeout": true, "--initial-rtt-timeout": true,
		"--max-rtt-timeout": true, "--max-retries": true,
		"--version-intensity": true, "--ttl": true, "--mtu": true,
		"--data-length": true, "--excludefile": true, "-o": true,
		"--output": true, "-w": true, "--wordlist": true,
	}
	substitutionPat = regexp.MustCompile(
		`\$\(|\$\{|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@#?!$*\-]|<\(|>\(|%[A-Za-z_][A-Za-z0-9_]*%|\$env:` + "|`")
	singleQuotedPat = regexp.MustCompile(`'[^']*'`)
)

// normalizeNumericIP 把十六进制/八进制/十进制整数 IP 形态归一为点分十进制。
func normalizeNumericIP(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		if v, err := strconv.ParseUint(s[2:], 16, 32); err == nil {
			return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
		}
		return ""
	}
	if octIPPattern.MatchString(s) {
		parts := strings.Split(s, ".")
		nums := make([]byte, 4)
		for i, p := range parts {
			v, err := strconv.ParseUint(p, 8, 16)
			if err != nil || v > 255 {
				return ""
			}
			nums[i] = byte(v)
		}
		return net.IPv4(nums[0], nums[1], nums[2], nums[3]).String()
	}
	if dwordIPPat.MatchString(s) {
		if v, err := strconv.ParseUint(s, 10, 32); err == nil && v >= 16777216 {
			return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
		}
	}
	return ""
}

func validIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

// commandWords 粗分词：按空白与 shell 分隔符切，剥引号。
func commandWords(detail string) []string {
	repl := strings.NewReplacer(";", " ", "|", " ", "&", " ", "\n", " ", "\t", " ",
		"'", "", "\"", "", "`", "", "(", " ", ")", " ")
	return strings.Fields(repl.Replace(detail))
}

func baseCommand(w string) string {
	w = strings.ToLower(strings.TrimSpace(w))
	if i := strings.LastIndex(w, "/"); i >= 0 {
		w = w[i+1:]
	}
	// 第五轮 H1：版本 stem 归一（python3.11->python、curl7.88->curl）。
	return commandStem(strings.TrimSuffix(w, ".exe"))
}

// hasNetworkTool 命令中是否出现网络工具（命令位或任意词位，防 sudo/env 前缀绕过）。
func hasNetworkTool(detail string) (string, bool) {
	for _, w := range commandWords(detail) {
		if netTools[baseCommand(w)] {
			return baseCommand(w), true
		}
	}
	return "", false
}

// knownDomainSuffix 裸点分词尾段是否为真实域名后缀（通用/
// 国家/内网/保留后缀）。代码属性链尾段（returncode/text/path/
// argv 等）不在此列，不再误提取为网络目标。
var knownDomainSuffixes = map[string]bool{}

func init() {
	for _, t := range strings.Fields("com net org edu gov mil int info biz name pro aero asia cat coop jobs mobi museum travel tel post top xyz site online tech dev app cloud ai io co me tv cc ws bz zone world today life live network digital company agency solutions services systems technology software computer internet web website host hosting domain email group team center centre international global media news blog store shop market finance bank legal health care school university college academy education science research engineering design studio art gallery photo video music games game club social community forum chat vip guru expert tips guide " +
		"cn hk tw jp kr uk us de fr ru in au ca br it nl es se no fi dk pl tr ir id vn th my sg ph pk bd ng eg za mx ar cl pe ve ua cz sk hu ro bg hr rs gr pt be ch at ie nz il ae sa qa kw iq af np lk mm kh la bn mn kz uz ge am az by md al mk ba me lu mt cy ee lv lt si is ag am fm gg gl gs im lc li md ms nu sh st tc to vc vg vu " +
		"local internal corp lan home intranet onion test example invalid localhost localdomain arpa") {
		knownDomainSuffixes[t] = true
	}
}

func knownDomainSuffix(tld string) bool { return knownDomainSuffixes[tld] }

// pureAlphaSingleLabel 纯字母单标签词（sys/os/host 等代码模块
// 名形态）：无点、无数字、无连字符。不是可校验的网络目标；
// 真实目标只认 URL、真实域名、IP，及含数字/连字符的内网
// 主机名与网络工具参数位的单标签（命令段内语义明确）。
func pureAlphaSingleLabel(h string) bool {
	if h == "" {
		return false
	}
	for _, r := range h {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// ExtractTargets 从命令/代码文本提取全部网络目标（归一为主机名/IP/CIDR）。
// 宁可多提取（误拒可申诉）不可漏提取（越界执行）。
func ExtractTargets(detail string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = hostOf(strings.TrimSpace(h))
		if h == "" || seen[h] {
			return
		}
		// 纯数字/版本串不是目标。
		if _, err := strconv.ParseFloat(h, 64); err == nil {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range urlPattern.FindAllString(detail, -1) {
		add(m)
	}
	// 第七轮 H1：整段目标整段提取（不再只取段首地址，超网/
	// 跨段/通配扫描整段查 Scope+排除重叠）。
	segmentSpans := [][2]int{}
	addSegment := func(m string, span [2]int) {
		if iv, ok := parseIPSegment(m); ok && iv.lo.Compare(iv.hi) != 0 {
			segmentSpans = append(segmentSpans, span)
			if !seen[segmentString(iv)] {
				seen[segmentString(iv)] = true
				out = append(out, segmentString(iv))
			}
		}
	}
	for _, loc := range cidrPattern.FindAllStringIndex(detail, -1) {
		addSegment(detail[loc[0]:loc[1]], [2]int{loc[0], loc[1]})
	}
	for _, loc := range ipv6CIDRPat.FindAllStringIndex(detail, -1) {
		addSegment(detail[loc[0]:loc[1]], [2]int{loc[0], loc[1]})
	}
	for _, pat := range []*regexp.Regexp{rangeFullPat, rangeShortPat, octetSegPat} {
		for _, loc := range pat.FindAllStringIndex(detail, -1) {
			m := detail[loc[0]:loc[1]]
			if pat == octetSegPat && !strings.ContainsAny(m, "*-") {
				continue // 普通 IPv4 由下方提取
			}
			addSegment(m, [2]int{loc[0], loc[1]})
		}
	}
	for _, m := range wildcardDomPat.FindAllString(detail, -1) {
		wd := "*." + normDomain(m[2:])
		if !seen[wd] {
			seen[wd] = true
			out = append(out, wd)
		}
	}
	_ = segmentSpans
	for _, m := range ipv4Pattern.FindAllString(detail, -1) {
		if validIPv4(m) {
			add(m)
		}
	}
	for _, m := range ipv6Pattern.FindAllString(detail, -1) {
		h := strings.Trim(m, "[]")
		if ip := net.ParseIP(h); ip != nil && strings.Contains(h, ":") {
			add(h)
		}
	}
	for _, m := range octIPPattern.FindAllString(detail, -1) {
		add(normalizeNumericIP(m))
	}
	for _, m := range hexIPPattern.FindAllString(detail, -1) {
		add(normalizeNumericIP(m))
	}
	for _, loc := range userHostPat.FindAllStringSubmatchIndex(detail, -1) {
		// 第十轮 H2：包@版本形态（example.com/tool@latest、
		// lodash@4.17.21）@ 后是版本不是主机——@ 前紧邻
		// 路径段时不提取（ssh user@host 前为空格/引号）。
		if loc[0] > 0 && detail[loc[0]-1] == '/' {
			continue
		}
		// 纯字母单标签（admin@sys）多为代码/邮箱本地形态，
		// 不是可校验的网络目标，不提取；真实 ssh 单标签
		// 目标无目标可查时由网络工具无目标门 fail-closed。
		if h := detail[loc[2]:loc[3]]; !pureAlphaSingleLabel(h) || strings.EqualFold(h, "localhost") {
			add(h)
		}
	}
	for _, m := range hostPattern.FindAllString(detail, -1) {
		tld := strings.ToLower(m[strings.LastIndex(m, ".")+1:])
		if fileExtDenylist[tld] {
			continue
		}
		// 代码标识符/属性链不是域名：r.returncode、resp.text、
		// os.path、sys.argv 的尾段不是真实 TLD。裸域名只认
		// 真实 TLD/内网后缀；URL、host:port、user@host 形态
		// 上方已提取，不受此限（未知后缀仍 fail-closed）。
		if !knownDomainSuffix(tld) {
			continue
		}
		add(m)
	}
	for _, loc := range hostPortPat.FindAllStringSubmatchIndex(detail, -1) {
		m := []string{detail[loc[0]:loc[1]], detail[loc[2]:loc[3]], detail[loc[4]:loc[5]]}
		port, err := strconv.Atoi(m[2])
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		host := m[1]
		// 代码切片 data[sys:2] 不是 host:port。
		if loc[0] > 0 && detail[loc[0]-1] == '[' {
			continue
		}
		// 纯字母单标签（sys:443）多为代码模块/字典键形态，
		// 不是可校验目标，不提取；域名/IP/含数字连字符的
		// 内网主机名（db01:5432）与 localhost 仍提取。
		// 真实纯字母单标签 host:port 无目标可查时由网络
		// 工具无目标门 fail-closed，不静默放行。
		if pureAlphaSingleLabel(host) && !strings.EqualFold(host, "localhost") {
			continue
		}
		// 时间/比例等误报：主机段须含字母或为 IP。
		if strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") || validIPv4(host) {
			add(host)
		}
	}
	// 第六轮 S1：未知命令参数位的单标签主机名与十进制整数 IP
	// （dword）同样提取——evilcmd intranet-host / evilcmd 2130706433
	// 此前无目标可查、未知命令门不触发。多行文本（脚本/配置内容）
	// 不走此路，避免把代码词当主机名；内容目标由脚本/间接文件
	// 专用提取处理。
	if !strings.Contains(detail, "\n") && len(unknownCommandHeads(detail)) > 0 {
		for _, words := range commandSegments(detail) {
			_, head, hi, _ := parseSegmentHead(words)
			if head == "" || knownCommand(head) || isScriptPath(words[hi]) {
				continue
			}
			for k := hi + 1; k < len(words); k++ {
				w := words[k]
				if strings.ContainsAny(w, "<>") {
					break // 重定向后的词是本地文件
				}
				if ip := normalizeNumericIP(w); ip != "" {
					add(ip)
					continue
				}
				if strings.HasPrefix(w, "-") || strings.Contains(w, "/") ||
					strings.Contains(w, ".") || strings.Contains(w, "=") ||
					strings.Contains(w, ":") {
					continue
				}
				// 第七轮放宽（单标签误拒缓解）：未知命令参数位
				// 纯字母单标签词多为模式/子命令词，不再一律当
				// 主机名；含连字符或数字的单标签（intranet-host/
				// db01）仍提取查 Scope。网络工具参数位单标签
				// 语义明确，下方仍全提取。
				if regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9\-]{1,62}$`).MatchString(w) &&
					strings.ContainsAny(w, "-0123456789") &&
					!nonTargetValueFlags[strings.ToLower(words[k-1])] &&
					!genericCommandWords[strings.ToLower(w)] &&
					!strings.Contains(detail, w+"(") {
					add(w)
				}
			}
		}
	}
	// 显式 --target=/--host=/--url= 值：域名/IP/含数字连字符
	// 主机名提取；纯字母单标签值不当目标（代码模块名误报）。
	for _, w := range commandWords(detail) {
		lw := strings.ToLower(w)
		for _, pfx := range []string{"--target=", "--host=", "--url=", "-u=", "--domain="} {
			if strings.HasPrefix(lw, pfx) {
				if v := w[len(pfx):]; !pureAlphaSingleLabel(hostOf(v)) || strings.EqualFold(hostOf(v), "localhost") {
					add(v)
				}
			}
		}
	}
	// 网络工具参数位的单标签主机名与十进制整数 IP、--host 值：
	// 只扫真实工具命令段（段首为网络工具，或 shell -c 后首词
	// 为网络工具）。脚本/代码内容里出现工具名或同名变量
	// （host = ...、['curl','-s',sys]）不再把代码词当目标；
	// 工具段内单标签语义明确，仍全提取逐个查 Scope。
	for _, words := range commandSegments(detail) {
		_, head, hi, _ := parseSegmentHead(words)
		ti, tool := -1, ""
		if netTools[head] {
			ti, tool = hi, head
		} else {
			for i := 1; i < len(words); i++ {
				if words[i-1] == "-c" && netTools[baseCommand(words[i])] {
					ti, tool = i, baseCommand(words[i])
					break
				}
			}
		}
		if ti < 0 {
			continue
		}
		// 代码赋值/调用形态（host = sys、host(sys)）不是命令段。
		if ti+1 < len(words) && words[ti+1] == "=" {
			continue
		}
		if strings.Contains(detail, tool+"(") && !strings.Contains(detail, tool+" (") {
			// 工具名后紧跟左括号为代码函数调用；同名真实命令
			// 段的目标由 URL/域名/IP 提取覆盖，单标签不扫。
			if len(words) > ti+1 && !strings.HasPrefix(words[ti+1], "-") &&
				pureAlphaSingleLabel(words[ti+1]) {
				continue
			}
		}
		// dig/host/nslookup 的 @server 是解析器目标（第五轮低项）：
		// @8.8.8.8 已由 IPv4 提取，@单标签主机名在此补提取，逐个查
		// Scope；第二个位置参数（nslookup 名 服务器）同理。
		dnsTool := tool == "dig" || tool == "host" || tool == "nslookup"
		dnsPositional := 0
		for i := ti; i < len(words); i++ {
			w := words[i]
			if dnsTool && i > ti && strings.HasPrefix(w, "@") && len(w) > 1 {
				add(w[1:])
				continue
			}
			if dnsTool && i > ti && !strings.HasPrefix(w, "-") &&
				!strings.HasPrefix(w, "+") && !strings.HasPrefix(w, "@") {
				dnsPositional++
				if dnsPositional >= 2 && !strings.Contains(w, "/") &&
					regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9\-]{1,62}$`).MatchString(w) {
					add(w)
				}
			}
			lw := strings.ToLower(w)
			if (lw == "--target" || lw == "--host" || lw == "--url") && i+1 < len(words) {
				add(words[i+1])
			}
			if i > ti {
				if ip := normalizeNumericIP(w); ip != "" {
					add(ip)
				}
			}
			// 单标签主机名：字母开头、含连字符或纯字母、非 flag、非本地路径。
			if i > ti && !strings.HasPrefix(w, "-") && !strings.Contains(w, "/") &&
				!strings.Contains(w, ".") && !strings.Contains(w, "=") &&
				regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9\-]{1,62}$`).MatchString(w) &&
				!netTools[baseCommand(w)] {
				// 仅当它紧跟工具或 flag 值位时才算，避免把普通词当主机；
				// 非目标 flag 的值（nmap --script 脚本名/-p 端口/-oN 文件
				// 等，第五轮低项）不是目标，不提取。
				prev := baseCommand(words[i-1])
				if (netTools[prev] || strings.HasPrefix(words[i-1], "-")) &&
					!nonTargetValueFlags[strings.ToLower(words[i-1])] {
					add(w)
				}
			}
		}
	}
	return out
}

var criticalPatterns = []string{
	"mimikatz", "sekurlsa", "lsass", "psexec", "wmiexec", "smbexec",
	"hashdump", "dcsync", "golden ticket", "pass-the-hash", "pth ",
	"secretsdump", "ntdsutil", "vssadmin delete", "bcdedit /set",
	"rm -rf /", "mkfs", "dd if=", ":(){", "chmod -r 777 /",
	"format c:", "del /f /s /q c:\\", "cipher /w",
}

// legacyCommandHash 命令哈希：规范化空白、保留大小写
// （curl -D 与 -d 语义不同，不得同哈希，第七轮 M3）。
func legacyCommandHash(detail string) string {
	norm := strings.Join(strings.Fields(detail), " ")
	h := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(h[:])
}

// LegacyDetailHash 兼容旧名：与审批绑定哈希同一口径
// （LegacyApprovalHash，相对路径按进程 cwd 解析，第七轮 M3）。
// 新代码应直接用 LegacyApprovalHash(detail, workDir)。
func LegacyDetailHash(detail string) string {
	return LegacyApprovalHash(detail, "")
}

// SubmitLegacyCritical 为一条 CRITICAL 旧路径命令提交绑定审批。
// 批准后仅该 kind+目标+命令哈希可执行一次（gate 消费）。
func SubmitLegacyCritical(ctx context.Context, approvals *ApprovalManager, kind, detail, requestedBy string) (*Approval, error) {
	return SubmitLegacyApproval(ctx, approvals, kind, detail, "CRITICAL", requestedBy)
}

type legacyScopeKey struct{}

type mcpDiscoveryKey struct{}

// WithMCPDiscovery 标记 MCP 工具发现（tools/list 预初始化/手动刷新）：
// 管理员配置面的本地进程启动，只列工具不导航目标，无任务 Scope 也放行；
// 真正执行任务时不带此标记，仍按任务 Scope 门控。
func WithMCPDiscovery(ctx context.Context) context.Context {
	return context.WithValue(ctx, mcpDiscoveryKey{}, true)
}

// WithLegacyScope 把任务级授权范围挂到 ctx（旧任务执行时注入，
// 优先于全局 ScopeFromEnv）。
func WithLegacyScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, legacyScopeKey{}, scope)
}

func legacyScopeFrom(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(legacyScopeKey{}).(Scope)
	return s, ok && !s.Empty()
}

// ScopeFromEnv 从 ARTEX_NEXT_SCOPE_HOSTS/DOMAINS/CIDRS 读旧路径授权范围，
// 含排除名单与主体/记录。
func ScopeFromEnv(getenv func(string) string) Scope {
	if getenv == nil {
		getenv = os.Getenv
	}
	split := func(v string) []string {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return Scope{
		Hosts:           split(getenv("ARTEX_NEXT_SCOPE_HOSTS")),
		Domains:         split(getenv("ARTEX_NEXT_SCOPE_DOMAINS")),
		CIDRs:           split(getenv("ARTEX_NEXT_SCOPE_CIDRS")),
		ExcludedHosts:   split(getenv("ARTEX_NEXT_SCOPE_EXCLUDED_HOSTS")),
		ExcludedDomains: split(getenv("ARTEX_NEXT_SCOPE_EXCLUDED_DOMAINS")),
		ExcludedCIDRs:   split(getenv("ARTEX_NEXT_SCOPE_EXCLUDED_CIDRS")),
		Subject:         getenv("ARTEX_NEXT_SCOPE_SUBJECT"),
		Record:          getenv("ARTEX_NEXT_SCOPE_RECORD"),
		MaxRiskLevel:    getenv("ARTEX_NEXT_SCOPE_MAX_RISK"),
		ApprovalFrom:    getenv("ARTEX_NEXT_SCOPE_APPROVAL_FROM"),
	}
}

// stripSingleQuoted 去掉单引号字面量段（bash/powershell 单引号内不展开）。
func stripSingleQuoted(s string) string {
	return singleQuotedPat.ReplaceAllString(s, "''")
}

// hasSubstitution 变量/命令/进程替换检测（shell 类 kind 适用）。
func hasSubstitution(kind, detail string) bool {
	switch kind {
	case "webfetch", "custom-tool-http":
		return false // URL 字面量，非 shell 展开
	}
	d := detail
	if kind == "bash" {
		d = stripSingleQuoted(d)
	}
	return substitutionPat.MatchString(d)
}

// commandSegments 按 shell 分隔符切段，返回每段的词表。
func commandSegments(detail string) [][]string {
	repl := strings.NewReplacer("&&", ";", "||", ";", "|", ";", "&", ";",
		"\n", ";", "(", " ", ")", " ")
	var segs [][]string
	for _, seg := range strings.Split(repl.Replace(detail), ";") {
		words := strings.Fields(strings.NewReplacer(
			"'", "", "\"", "", "`", "").Replace(seg))
		if len(words) > 0 {
			segs = append(segs, words)
		}
	}
	return segs
}

func isScriptPath(w string) bool {
	lw := strings.ToLower(strings.ReplaceAll(w, "\\", "/"))
	if strings.HasPrefix(lw, "./") || strings.HasPrefix(lw, "../") ||
		strings.HasPrefix(lw, ".\\") {
		return true
	}
	if i := strings.LastIndex(lw, "."); i >= 0 && scriptExts[lw[i+1:]] {
		return strings.Contains(lw, "/") || i > 0
	}
	// 非系统目录的绝对路径可执行文件按本地代码执行处理；
	// 系统目录工具（/usr/bin/curl 等）由网络工具/本地命令规则管。
	if strings.HasPrefix(lw, "/") {
		for _, sys := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
			"/usr/local/bin/", "/opt/homebrew/bin/"} {
			if strings.HasPrefix(lw, sys) {
				return false
			}
		}
		return true
	}
	return false
}

// codeExecution 检测解释器/脚本执行（命令位，含 wrapper 前缀与
// find -exec）。返回命中描述。
func codeExecution(kind, detail string) (string, bool) {
	if kind == "custom-tool" {
		return "custom-tool 代码执行", true
	}
	if kind == "webfetch" || kind == "custom-tool-http" {
		return "", false
	}
	lower := strings.ToLower(detail)
	if strings.Contains(lower, "-exec ") || strings.Contains(lower, "-execdir ") {
		return "find -exec", true
	}
	for _, words := range commandSegments(detail) {
		// 第六轮 S1：wrapper 参数按语法消费后取真命令头，
		// wrapper+未知命令/解释器不再被跳过。
		w, base, i, shell := parseSegmentHead(words)
		if w == "" {
			continue
		}
		if shell {
			return "bash", true // sudo -s / su 无 -c：启动 shell 即代码执行
		}
		switch {
		case runnerHeads[base] && runnerExec(words, i, base):
			// 第八轮 S1：deno run/go run/npm run/make/java 类等
			// 运行器执行型子命令即代码执行（go version 等不算）。
			return base, true
		case interpreters[base]:
			return base, true
		case base == "eval" || base == "exec" || base == "source" || w == ".":
			return base, true
		case base == "git" && i+1 < len(words):
			switch strings.ToLower(words[i+1]) {
			case "clone", "fetch", "pull", "push", "ls-remote", "submodule":
				return "git " + strings.ToLower(words[i+1]), true
			}
		case isScriptPath(w) && !netTools[base]:
			return w, true
		}
	}
	return "", false
}

// LegacyGate 旧 Bash/自定义工具/MCP 安全门（fail-closed，见文件头）。
type LegacyGate struct {
	Scope     Scope
	Approvals *ApprovalManager
	Mode      *ExecutionModeManager // scoped_auto 时范围内 HIGH 自动批准
	Logger    *Logger
	// Strict Scope 为空时全部拒绝（含纯本地命令）。
	Strict bool
	// ScopeResolver 动态解析授权范围（如按当前旧任务），返回 ok=false 用 Scope。
	ScopeResolver func(ctx context.Context) (Scope, bool)
	// Contained 报告网络出口是否已被真实管控（显式外部管控声明，或
	// 沙箱+透明网关实际运行；仅 egress 环境代理不算，raw socket 可绕，
	// 第四轮 H2）。为空/false 时网络相关解释器/脚本与跟随重定向拒绝。
	Contained func() bool
	// Resolver DNS 复查解析器（测试注入；nil 用系统解析）。
	Resolver func(ctx context.Context, host string) ([]net.IP, error)
}

func (g *LegacyGate) scopeFor(ctx context.Context) Scope {
	if s, ok := legacyScopeFrom(ctx); ok {
		return s
	}
	if g.ScopeResolver != nil {
		if s, ok := g.ScopeResolver(ctx); ok && !s.Empty() {
			return s
		}
	}
	return g.Scope
}

// mcpProxyArgPat MCP browser 的捕获/出口代理参数：本地基础设施地址，
// 不是测试目标。启动预初始化（tools/list）时无任务 Scope 也不应因此
// 被拒；真正导航目标由 egress 白名单（任务目标自动加入）+ 任务 Scope 管。
var mcpProxyArgPat = regexp.MustCompile(`--proxy-server(?:=|\s+)\S+`)

// Check 旧工具安全门：范围门控（Scope/审批/CRITICAL/紧急停止）已移除，直接放行。
func (g *LegacyGate) Check(ctx context.Context, kind, detail string) error {
	return nil
}
