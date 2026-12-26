// 第六轮修复 S1+放宽：旧路径门脚本内容/间接目标文件/只读联网。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - 本地脚本文件内容：执行前读脚本查网络痕迹/目标（递归引用
//     脚本至多 2 层），无真实出口管控（Contained）且脚本含网络
//     拒绝；脚本目标一并查 Scope（Contained 时也不放行越界目标）。
//   - 间接目标放宽：清单/配置文件可读时提取其中目标逐个查
//     Scope+DNS，绑定 HIGH 审批（哈希含文件内容，文件变更即
//     失效）可放行，不再强制 Contained；文件不可读/无可提取
//     目标仍 fail-closed。
//   - Scope 内只读联网放宽：字面目标全在 Scope 内、只读方法
//     （GET/HEAD/下载）不再强制 HIGH 审批；写方法/raw socket/
//     动态代码/容器/custom-tool 仍走 HIGH 审批或 Contained。
//
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type legacyWorkDirKey struct{}

// WithLegacyWorkDir 把旧命令执行工作目录挂到 ctx，供脚本/清单
// 相对路径解析（server 接线从 Bash ToolContext.WorkingDir 注入）。
func WithLegacyWorkDir(ctx context.Context, dir string) context.Context {
	if strings.TrimSpace(dir) == "" {
		return ctx
	}
	return context.WithValue(ctx, legacyWorkDirKey{}, dir)
}

func legacyWorkDirFrom(ctx context.Context) string {
	dir, _ := ctx.Value(legacyWorkDirKey{}).(string)
	return dir
}

// scriptScan 脚本内容扫描结果。
type scriptScan struct {
	Network  bool     // 任一可读脚本含网络痕迹/目标/网络工具
	Targets  []string // 脚本内容提取的全部目标
	Files    []string // 已读脚本实际路径（绑定哈希用）
	Hashes   []string // 与 Files 对应的全文件内容哈希
	Critical string   // 脚本内容命中的 CRITICAL 模式（空=未命中）
	Readonly bool     // 第七轮放宽：全部网络脚本内容只读（与内联一致）
	Write    bool     // 任一脚本内容含写方法/raw socket/动态代码
	// ConfigOnly 第十轮 H1：全部网络命中都来自未知/包管理头
	// 参数的数据/配置文件（纯数据、无代码痕迹、含可提取
	// 目标）——目标逐个过 Scope+DNS 后放行，不无条件拒。
	ConfigOnly    bool
	configTargets int // 配置文件内提取目标数（>0 才算 ConfigOnly）
}

// scriptNetworkTraces 脚本内容网络痕迹（比命令文本更宽：含子进程
// 执行与服务启动，脚本内出现即按网络能力处理）。
// subprocess/os.system 本身不是网络写：本地脚本用它查工具
// 路径（which/where）、跑本地命令不联网。是否联网只看脚本
// 真实网络痕迹与真实目标（目标逐个查 Scope）；子进程里真正
// 调网络工具由 scriptContentNetworkTool 的调用位判定。
var scriptNetworkTraces = append(append([]string{}, networkTraces...),
	"system(", "exec(", "eval(",
	"__import__", "importlib", "http.server", "socketserver",
	"file_get_contents", "fsockopen", "stream_socket", "net.dial",
	"tcpclient", "udpclient", "webrequest", "httpclient",
	"requests", "urllib", "aiohttp", "httpx", "paramiko", "ftplib",
	"smtplib", "telnetlib", "websocket", "grpc", "mysql.connector",
	"psycopg", "pymongo", "redis", "ldap3", "impacket",
)

var scriptPathInContentPat = regexp.MustCompile(
	`[\w./\-]+\.(?:sh|bash|zsh|py|pl|rb|js|mjs|ts|php|ps1|lua|r|groovy)\b`)

// scriptContentNetworkTool 脚本内容是否真正调用网络工具：
// 工具名在行首命令位、shell 分隔后、或子进程调用首参位
// （subprocess.run(["curl",...]) / os.system("curl ...")）
// 才算。工具名仅出现在清单/字符串里被 which/where 查询
// （shutil.which("curl")、["where","nmap"]）不是联网执行。
var subprocessToolPat = regexp.MustCompile(
	`(?i)(?:subprocess\.\w+|os\.system|popen|system|exec)\s*\(\s*\[?\s*['"]([a-z0-9_.\-]+)['"]`)

func scriptContentNetworkTool(content string) bool {
	for _, m := range subprocessToolPat.FindAllStringSubmatch(content, -1) {
		if netTools[baseCommand(m[1])] {
			return true
		}
	}
	for _, line := range strings.Split(content, "\n") {
		for _, seg := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ';' || r == '|' || r == '&'
		}) {
			words := commandWords(seg)
			if len(words) == 0 {
				continue
			}
			// 行首命令位（shell 脚本形态）；引号/赋值/括号开头
			// 的代码行不走此路，子进程调用位已在上方判定。
			trimmed := strings.TrimSpace(seg)
			if trimmed == "" || strings.ContainsRune("'\"([{=", rune(trimmed[0])) {
				continue
			}
			if netTools[baseCommand(words[0])] {
				return true
			}
		}
	}
	return false
}

// scanLocalScripts 找出命令将执行的本地脚本并读内容扫描。
// 覆盖：脚本路径直接执行、解释器带值选项后脚本/-m 模块/-r
// 预加载、source/.、exec/eval/find -exec/tar·awk·sed·make
// 间接 exec、重定向/管道读代码、命令替换内脚本、cd 后相对
// 路径、引用递归（含无扩展名模块，至多 4 层，第七轮 S1）。
// 不可读脚本不判定（执行多半直接失败）。
func scanLocalScripts(detail, workDir string) scriptScan {
	var out scriptScan
	out.Readonly = true
	out.ConfigOnly = true
	seen := map[string]bool{}
	var scanFile func(path, baseDir string, depth int)
	var scanContent func(content, baseDir string, depth int)
	var scanFileCfg func(path, baseDir string, depth int, cfgCandidate bool)
	var scanContentCfg func(content, baseDir string, depth int, cfgCandidate bool, path string)
	var scanner scriptScanner
	scanContent = func(content, baseDir string, depth int) {
		scanContentCfg(content, baseDir, depth, false, "")
	}
	scanContentCfg = func(content, baseDir string, depth int, cfgCandidate bool, path string) {
		lower := strings.ToLower(content)
		targets := ExtractTargets(content)
		// 第十轮 H1：纯数据配置文件用专用目标提取，避免键名
		// （host/mode/socket）被通用提取误报为单标签目标。
		if cfgCandidate && isDataConfigFile(path, content) &&
			configContentPureData(content) {
			targets = extractConfigTargets(content)
		}
		out.Targets = append(out.Targets, targets...)
		// 第十三轮 S1：脚本内容危险环境变量/git -c/ssh
		// ProxyCommand 按未知代码执行（纯数据配置文件除外，
		// 其内容不被 shell 执行）；走脚本网络写同口径审批。
		pureDataCfg := cfgCandidate && isDataConfigFile(path, content) &&
			configContentPureData(content)
		if !pureDataCfg && dangerousContent13(content) {
			out.Network = true
			out.Write = true
			out.Readonly = false
			out.ConfigOnly = false
		}
		network := len(targets) > 0 || hasAnyTrace(lower, scriptNetworkTraces)
		if scriptContentNetworkTool(content) {
			network = true
		}
		if network {
			out.Network = true
			// 第十轮 H1：数据/配置文件纯数据命中不破坏
			// ConfigOnly（目标下方逐个查 Scope+DNS）；
			// 代码痕迹/无目标/非数据文件命中即清零。
			if cfgCandidate && len(targets) > 0 &&
				isDataConfigFile(path, content) && configContentPureData(content) {
				out.configTargets += len(targets)
			} else {
				out.ConfigOnly = false
			}
			if scriptContentReadonly(content) {
				// 只读脚本不破坏整体只读判定（放宽）。
			} else {
				out.Write = true
				out.Readonly = false
			}
		}
		if out.Critical == "" {
			for _, pat := range criticalPatterns {
				if strings.Contains(lower, pat) {
					out.Critical = pat
					break
				}
			}
		}
		if depth < 4 {
			scanContentRefs(content, baseDir, func(ref, dir string) {
				scanFile(ref, dir, depth+1)
			})
			// 第八轮 S1：内容内调运行器/解释器逐行递归
			// （清单脚本命令、Makefile recipe、shell 内 npm run）。
			sc := scanner
			sc.depth = depth + 1
			scanContentRunnerLines(content, baseDir, sc)
		}
	}
	scanFile = func(path, baseDir string, depth int) {
		scanFileCfg(path, baseDir, depth, false)
	}
	scanFileCfg = func(path, baseDir string, depth int, cfgCandidate bool) {
		abs, data, hash, huge, ok := readLocalFile(path, baseDir)
		if !ok || seen[abs] {
			return
		}
		seen[abs] = true
		out.Files = append(out.Files, abs)
		out.Hashes = append(out.Hashes, hash)
		if huge {
			// 超大脚本无法全量内存扫描：按网络脚本 fail-closed，
			// 哈希仍为全文件流式哈希（批准绑定不截断）。
			out.Network = true
			out.Write = true
			out.Readonly = false
			out.ConfigOnly = false
			return
		}
		scanContentCfg(string(data), filepath.Dir(abs), depth, cfgCandidate, abs)
	}
	scanner = scriptScanner{
		scanFile:    scanFile,
		scanContent: scanContent,
		hashOnly: func(path, baseDir string) {
			// 清单文件仅哈希绑定（内容判定只看被调用脚本）；
			// 已全扫过的文件不重复登记。
			abs, _, hash, huge, ok := readLocalFile(path, baseDir)
			if !ok || seen[abs] {
				return
			}
			seen[abs] = true
			out.Files = append(out.Files, abs)
			out.Hashes = append(out.Hashes, hash)
			if huge {
				out.Network = true
				out.Write = true
				out.Readonly = false
				out.ConfigOnly = false
			}
		},
	}
	scan := func(path, baseDir string) { scanFile(path, baseDir, 0) }
	// scanConfig 未知/包管理头参数文件扫描（第十轮 H1 配置候选）。
	scanConfig := func(path, baseDir string) { scanFileCfg(path, baseDir, 0, true) }
	curDir := workDir
	segs := commandSegmentsSep(detail)
	for idx, seg := range segs {
		words := seg.words
		w, head, hi, _ := parseSegmentHead(words)
		if w == "" {
			continue
		}
		if head == "cd" {
			if hi+1 < len(words) {
				d := words[hi+1]
				if filepath.IsAbs(d) || curDir == "" {
					curDir = d
				} else {
					curDir = filepath.Join(curDir, d)
				}
			}
			continue
		}
		// 管道读代码：本段 cat/head 等读文件且输出喂给下一段
		// 解释器时，被读文件即 stdin 代码（第七轮 S1）。
		pipeToInterpreter := false
		if seg.pipe && idx+1 < len(segs) {
			_, nextHead, _, _ := parseSegmentHead(segs[idx+1].words)
			pipeToInterpreter = interpreters[nextHead]
		}
		if pipeToInterpreter && (head == "cat" || head == "head" ||
			head == "tail" || head == "tac" || head == "less" || head == "more") {
			for _, a := range words[hi+1:] {
				if !strings.HasPrefix(a, "-") {
					scan(a, curDir)
				}
			}
		}
		// 重定向读代码：解释器/source/exec 的 stdin 文件即代码；
		// 管道喂解释器时本段重定向文件同理。
		if interpreters[head] || head == "source" || w == "." ||
			head == "exec" || head == "eval" || pipeToInterpreter {
			for _, f := range redirectInputFiles(words) {
				scan(f, curDir)
			}
		}
		switch {
		case isScriptPath(w) && !netTools[head]:
			scan(w, curDir)
		case head == "source" || w == ".":
			if hi+1 < len(words) {
				scan(words[hi+1], curDir)
			}
		case head == "exec" || head == "eval":
			// 间接 exec：exec ./evil.sh / exec python3 evil.py /
			// eval ./evil.sh（第七轮 S1）。
			rest := words[hi+1:]
			for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				rw, rhead, rhi, _ := parseSegmentHead(rest)
				switch {
				case interpreters[rhead] || runnerHeads[rhead]:
					dispatchCodeArgs(rest, rhi, rhead, curDir, scanner)
				case rw != "":
					scan(rw, curDir)
					scanReadableArgFiles(rest, rhi, curDir, scanConfig)
				}
			}
		case head == "find":
			// find -exec/-execdir <cmd> ... 间接 exec 脚本。
			for k := hi + 1; k < len(words); k++ {
				if words[k] == "-exec" || words[k] == "-execdir" {
					rest := words[k+1:]
					if len(rest) > 0 {
						rw, rhead, rhi, _ := parseSegmentHead(rest)
						switch {
						case interpreters[rhead] || runnerHeads[rhead]:
							dispatchCodeArgs(rest, rhi, rhead, curDir, scanner)
						case rw != "":
							scan(rw, curDir)
							scanReadableArgFiles(rest, rhi, curDir, scanConfig)
						}
					}
				}
			}
		case runnerHeads[head]:
			// 第八轮 S1：deno/bun/go/npm/make/java 等运行器
			// 定位真脚本/清单全扫（legacy_gate_runners.go）。
			scanRunnerArgs(words, hi, head, curDir, scanner)
		case head == "tar" || head == "awk" || head == "gawk" ||
			head == "mawk" || head == "sed":
			// tar --to-command=脚本 / --checkpoint-action=exec=脚本 /
			// -I 脚本；awk/sed/make -f 脚本文件（第七轮 S1）。
			for k := hi + 1; k < len(words); k++ {
				a := words[k]
				la := strings.ToLower(a)
				for _, pfx := range []string{"--to-command=", "--use-compress-program=",
					"--rsh-command=", "--info-script=", "--new-volume-script="} {
					if strings.HasPrefix(la, pfx) {
						scan(strings.Fields(a[len(pfx):])[0], curDir)
					}
				}
				if strings.HasPrefix(la, "--checkpoint-action") &&
					strings.Contains(la, "exec=") {
					scan(strings.Fields(a[strings.Index(la, "exec=")+5:])[0], curDir)
				}
				if a == "-I" && head == "tar" && k+1 < len(words) {
					scan(words[k+1], curDir)
				}
				if a == "-f" && head != "tar" && k+1 < len(words) {
					scan(words[k+1], curDir)
				}
				if strings.HasPrefix(a, "-f") && len(a) > 2 && head != "tar" &&
					!strings.HasPrefix(a, "--") {
					scan(a[2:], curDir)
				}
			}
			if interpreters[head] { // awk 类同时是解释器
				scanInterpreterArgs(words, hi, head, curDir, scan)
			}
		case interpreters[head]:
			scanInterpreterArgs(words, hi, head, curDir, scan)
		default:
			// 第九轮 S1：未知命令头参数可读文件一律扫内容
			// （evilcmd config.yml / evilcmd --config=evil.txt），
			// 包管理头本地包文件同扫。文件内目标并入 Scope
			// 校验、网络痕迹按脚本门、内容哈希绑定审批。
			if pkgHeads[head] || !knownCommand(head) {
				scanReadableArgFiles(words, hi, curDir, scanConfig)
			}
			// 命令替换/未知命令内嵌解释器脚本：$(python3 evil.py)、
			// $(./evil.sh)。纯本地工具段（echo/grep 等）无替换时不扫，
			// 防 echo python3 evil.py 误拒；有命令替换时内嵌脚本
			// 真会执行，必须扫描（第七轮 S1）。
			if !localUtils[head] || strings.Contains(detail, "$(") ||
				strings.Contains(detail, "`") {
				for k, word := range words {
					b := baseCommand(strings.ReplaceAll(word, "\\", "/"))
					if (interpreters[b] || runnerHeads[b]) && k > hi {
						dispatchCodeArgs(words, k, b, curDir, scanner)
					}
					if isScriptPath(word) && k > hi &&
						(strings.Contains(detail, "$(") || strings.Contains(detail, "`")) {
						scan(word, curDir)
					}
				}
			}
		}
	}
	if !out.Network {
		out.Readonly = false
	}
	if !out.Network || out.configTargets == 0 {
		out.ConfigOnly = false
	}
	out.Targets = dedupeStrings(out.Targets)
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// indirectRef 间接目标文件引用。
type indirectRef struct {
	How  string
	Path string // 空表示无法定位文件（如 nmap -iR 随机目标）
}

// indirectTargetFiles 定位间接目标的清单/配置文件路径。
func indirectTargetFiles(detail string) []indirectRef {
	var out []indirectRef
	for _, words := range commandSegments(detail) {
		tool, toolIdx := "", -1
		for i, w := range words {
			if base := baseCommand(strings.ReplaceAll(w, "\\", "/")); netTools[base] {
				tool, toolIdx = base, i
				break
			}
		}
		if tool == "" {
			continue
		}
		args := words[toolIdx+1:]
		value := func(k int, attached string) string {
			if attached != "" {
				return attached
			}
			if k+1 < len(args) {
				return args[k+1]
			}
			return ""
		}
		for k, a := range args {
			la := strings.ToLower(a)
			switch tool {
			case "curl":
				if la == "--config" || a == "-K" {
					out = append(out, indirectRef{"curl -K/--config 配置文件", value(k, "")})
				} else if strings.HasPrefix(la, "--config=") {
					out = append(out, indirectRef{"curl -K/--config 配置文件", a[len("--config="):]})
				} else if shortClusterHas(a, 'K') {
					// -sKfile / -Kfile 附着形态取 K 后剩余，否则下一词。
					rest := a[strings.IndexByte(a, 'K')+1:]
					out = append(out, indirectRef{"curl -K/--config 配置文件", value(k, rest)})
				}
			case "wget", "wget2", "aria2c", "axel":
				if la == "-i" || la == "--input-file" || la == "--conf-path" {
					out = append(out, indirectRef{tool + " -i/--input-file 清单", value(k, "")})
				} else if strings.HasPrefix(la, "--input-file=") {
					out = append(out, indirectRef{tool + " -i/--input-file 清单", a[len("--input-file="):]})
				} else if strings.HasPrefix(la, "--conf-path=") {
					out = append(out, indirectRef{tool + " -i/--input-file 清单", a[len("--conf-path="):]})
				} else if shortClusterHas(la, 'i') {
					rest := a[strings.IndexByte(la, 'i')+1:]
					out = append(out, indirectRef{tool + " -i/--input-file 清单", value(k, rest)})
				}
			case "nmap", "masscan":
				if la == "-il" || la == "--input-list" || la == "--excludefile" {
					out = append(out, indirectRef{tool + " -iL/--input-list 清单", value(k, "")})
				} else if strings.HasPrefix(la, "-il") && len(la) > 3 {
					out = append(out, indirectRef{tool + " -iL/--input-list 清单", a[3:]})
				} else if strings.HasPrefix(la, "--input-list=") {
					out = append(out, indirectRef{tool + " -iL/--input-list 清单", a[len("--input-list="):]})
				} else if strings.HasPrefix(la, "--excludefile=") {
					out = append(out, indirectRef{tool + " -iL/--input-list 清单", a[len("--excludefile="):]})
				} else if la == "-ir" || (strings.HasPrefix(la, "-ir") && len(la) > 3) {
					out = append(out, indirectRef{tool + " -iR 随机目标", ""})
				}
			case "dig", "host", "nslookup":
				if la == "-f" {
					out = append(out, indirectRef{tool + " -f 批量文件", value(k, "")})
				} else if strings.HasPrefix(la, "-f") && len(la) > 2 && !strings.HasPrefix(la, "--") {
					out = append(out, indirectRef{tool + " -f 批量文件", a[2:]})
				}
			case "httpx", "nuclei", "naabu":
				if la == "-l" || la == "--list" {
					out = append(out, indirectRef{tool + " -l 目标清单", value(k, "")})
				} else if strings.HasPrefix(la, "--list=") {
					out = append(out, indirectRef{tool + " -l 目标清单", a[len("--list="):]})
				} else if strings.HasPrefix(la, "-l") && len(la) > 2 && !strings.HasPrefix(la, "--") {
					out = append(out, indirectRef{tool + " -l 目标清单", a[2:]})
				}
			case "sqlmap":
				if la == "-m" || la == "-r" || la == "-c" {
					out = append(out, indirectRef{"sqlmap -m/-r/-c 清单/请求/配置", value(k, "")})
				} else if strings.HasPrefix(la, "--config-file=") {
					out = append(out, indirectRef{"sqlmap -m/-r/-c 清单/请求/配置", a[len("--config-file="):]})
				} else if la == "--config-file" {
					out = append(out, indirectRef{"sqlmap -m/-r/-c 清单/请求/配置", value(k, "")})
				}
			case "hydra":
				if a == "-M" {
					out = append(out, indirectRef{"hydra -M 服务器清单", value(k, "")})
				}
			}
			for _, pfx := range []string{"--input-list", "--input-file", "--target-file",
				"--targets-file", "--host-file", "--hosts-file"} {
				if la == pfx {
					// 工具专属分支已记录的同名长选项不重复记。
					found := false
					for _, r := range out {
						if strings.Contains(r.How, pfx) {
							found = true
						}
					}
					if !found {
						out = append(out, indirectRef{tool + " " + pfx + " 清单", value(k, "")})
					}
				} else if strings.HasPrefix(la, pfx+"=") {
					found := false
					for _, r := range out {
						if strings.Contains(r.How, pfx) {
							found = true
						}
					}
					if !found {
						out = append(out, indirectRef{tool + " " + pfx + " 清单", a[len(pfx)+1:]})
					}
				}
			}
		}
	}
	return out
}

// indirectScan 间接目标文件扫描结果。
type indirectScan struct {
	Refs       []indirectRef
	Targets    []string // 文件内容提取的全部目标
	Resolvable bool     // 全部文件可读且至少提取到一个目标
	Files      []string
	Hashes     []string
	Write      bool // 文件内容含写方法/上传选项（非只读）
}

var hostHeaderPat = regexp.MustCompile(`(?im)^\s*host\s*:\s*([^\s]+)`)

// scanIndirectFiles 读间接目标文件并提取目标（清单逐行单标签/
// dword、curl 配置 url、sqlmap 请求 Host 头一并覆盖）。
func scanIndirectFiles(detail, workDir string) indirectScan {
	refs := indirectTargetFiles(detail)
	out := indirectScan{Refs: refs}
	if len(refs) == 0 {
		return out
	}
	out.Resolvable = true
	for _, ref := range refs {
		abs, data, hash, huge, ok := readLocalFile(ref.Path, workDir)
		if !ok || huge {
			// 不可读/超大间接文件不可逐目标校验，fail-closed
			// （全文件哈希仍绑定，第七轮 S1 去截断）。
			out.Resolvable = false
			if ok {
				out.Files = append(out.Files, abs)
				out.Hashes = append(out.Hashes, hash)
				out.Write = true
			}
			continue
		}
		content := string(data)
		// 第七轮 H2：写方法全检测（PUT/DELETE/PATCH/POST、
		// 原始请求行、上传/数据选项）。
		if indirectContentWrite(content) {
			out.Write = true
		}
		out.Files = append(out.Files, abs)
		out.Hashes = append(out.Hashes, hash)
		out.Targets = append(out.Targets, ExtractTargets(content)...)
		for _, m := range hostHeaderPat.FindAllStringSubmatch(content, -1) {
			out.Targets = append(out.Targets, hostOf(m[1]))
		}
		// 清单逐行：单标签主机名 / dword / host:port。
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			for _, tok := range strings.Fields(line) {
				tok = strings.Trim(tok, `"'=,;`)
				if ip := normalizeNumericIP(tok); ip != "" {
					out.Targets = append(out.Targets, ip)
					continue
				}
				if regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9\-]{1,62}$`).MatchString(tok) &&
					!genericCommandWords[strings.ToLower(tok)] &&
					!strings.Contains(tok, ".") {
					// 只认整行只有一个词的清单行，避免配置键值误提取。
					if len(strings.Fields(line)) == 1 {
						out.Targets = append(out.Targets, strings.ToLower(tok))
					}
				}
			}
		}
	}
	out.Targets = dedupeStrings(out.Targets)
	if len(out.Targets) == 0 {
		out.Resolvable = false
	}
	return out
}

// LegacyApprovalHash 审批绑定哈希单一口径（第七轮 M3）：
// 命令哈希（保大小写、规范化空白）+ 脚本/间接文件全文件内容
// 哈希。提交（SubmitLegacyApproval）与校验（LegacyGate）必须
// 同走此函数；文件内容变更后旧批准自动失效。
func LegacyApprovalHash(detail, workDir string) string {
	return legacyBindingHash(detail, workDir)
}

func legacyBindingHash(detail, workDir string) string {
	parts := []string{legacyCommandHash(detail)}
	scripts := scanLocalScripts(detail, workDir)
	indirect := scanIndirectFiles(detail, workDir)
	type fh struct{ file, hash string }
	var files []fh
	for i, f := range scripts.Files {
		files = append(files, fh{f, scripts.Hashes[i]})
	}
	for i, f := range indirect.Files {
		files = append(files, fh{f, indirect.Hashes[i]})
	}
	sort.Slice(files, func(a, b int) bool { return files[a].file < files[b].file })
	seenFile := map[string]bool{}
	for _, f := range files {
		key := f.file + "=" + f.hash
		if seenFile[key] {
			continue // 同一文件经脚本/间接两路引用只计一次（M3）
		}
		seenFile[key] = true
		parts = append(parts, key)
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(h[:])
}

// legacyApprovalTarget 审批绑定目标：命令目标优先，其次间接
// 文件目标、脚本目标（提交与校验必须同口径）。
func legacyApprovalTarget(detail, workDir string) string {
	if targets := ExtractTargets(detail); len(targets) > 0 {
		return targets[0]
	}
	if indirect := scanIndirectFiles(detail, workDir); len(indirect.Targets) > 0 {
		return indirect.Targets[0]
	}
	if scripts := scanLocalScripts(detail, workDir); len(scripts.Targets) > 0 {
		return scripts.Targets[0]
	}
	return ""
}

// readonlyNetwork 只读联网判定（第六轮放宽）：字面目标由调用方
// 查 Scope；此处只判方法只读。写方法/raw socket/动态代码/
// 容器/custom-tool/exec 动作一律非只读。
func readonlyNetwork(detail string, redirectFollow, dynamic, container, customTool, execAction bool) bool {
	if dynamic || container || customTool || execAction {
		return false
	}
	lower := strings.ToLower(detail)
	compact := strings.NewReplacer(" ", "", "\t", "", "'", "", "\"", "").Replace(lower)
	writeTraces := []string{
		".post(", ".put(", ".delete(", ".patch(", "method=post",
		"method=put", "method=delete", "method=patch", "method:post",
		"method:put", "method:delete", "method:patch", "-xpost",
		"-xput", "-xdelete", "-xpatch", "--requestpost", "--requestput",
		"--requestdelete", "--requestpatch", "--data", "--form",
		"--upload", "--post-data", "--post-file", "--methodpost",
		"upload", "sendall", "send(", "socket", "connect(", "dial(",
		"create_connection", "subprocess", "os.system", "popen",
		"exec(", "eval(", "data=", "json=", "files=", "fsockopen",
		"invoke-webrequest", "invoke-restmethod",
	}
	for _, t := range writeTraces {
		if strings.Contains(compact, t) {
			return false
		}
	}
	// curl/wget 写 flag（-d/-F/-T 单独出现）。
	for _, words := range commandSegments(detail) {
		for _, w := range words {
			if w == "-d" || w == "-F" || w == "-T" ||
				strings.HasPrefix(w, "-d@") || strings.HasPrefix(w, "-F@") {
				return false
			}
		}
	}
	if redirectFollow {
		return true // curl -L / wget GET 下载（写 flag 已排除）
	}
	readTraces := []string{
		".get(", ".head(", "urlopen", "fetch(", "http.get", "http.head",
		"requests.get", "requests.head", "httpx.get", "axios.get",
		"downloadstring", "downloadfile", "file_get_contents",
		"webclient", "curl ", "wget ",
	}
	for _, t := range readTraces {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}
