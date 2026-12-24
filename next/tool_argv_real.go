// 工具 argv 真实匹配（第二轮修复）：配置了真实二进制 Path 时，
// 按已知工具的真实命令行构造 argv 并解析其真实输出，不再把
// 占位模板（如 nmap <target> top100）直接发给二进制。
// 未知二进制走注册模板契约（部署方自备兼容包装器），Health 明确标注。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// knownBinaries 工具 -> 已知真实二进制名集合。
var knownBinaries = map[string]map[string]bool{
	"dns_lookup":          {"dig": true, "host": true, "nslookup": true},
	"http_probe":          {"curl": true, "wget": true},
	"port_scan":           {"nmap": true, "rustscan": true, "naabu": true, "masscan": true},
	"tls_check":           {"openssl": true},
	"service_fingerprint": {"nc": true, "ncat": true, "netcat": true},
	"vuln_scan":           {"nuclei": true, "nikto": true},
}

func binaryName(path string) string {
	base := filepath.Base(strings.TrimSpace(path))
	base = strings.TrimSuffix(base, ".exe")
	return strings.ToLower(base)
}

// IsKnownBinary 该工具 Path 是否为已知真实二进制（argv 真实匹配）。
func IsKnownBinary(d ToolDef) bool {
	if d.Path == "" {
		return false
	}
	return knownBinaries[d.Name][binaryName(d.Path)]
}

func argStr(args map[string]any, name, def string) string {
	if v, ok := args[name].(string); ok && v != "" {
		return v
	}
	return def
}

func portsCSV(spec string) string {
	ports, err := parsePorts(spec)
	if err != nil || len(ports) == 0 {
		ports = DefaultProbePorts
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// realArgv 已知二进制真实 argv；ok=false 表示走模板契约。
func realArgv(d ToolDef, args map[string]any) ([]string, bool) {
	if !IsKnownBinary(d) {
		return nil, false
	}
	bin := binaryName(d.Path)
	target := argStr(args, "target", "")
	host := hostOf(target)
	switch d.Name {
	case "dns_lookup":
		rt := strings.ToUpper(argStr(args, "record_type", "A"))
		switch bin {
		case "dig":
			return []string{d.Path, "+short", rt, host}, true
		case "host":
			return []string{d.Path, "-t", rt, host}, true
		case "nslookup":
			return []string{d.Path, "-type=" + rt, host}, true
		}
	case "http_probe":
		url := target
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			url = "https://" + url
		}
		timeout := argInt(args, "timeout_sec", 10)
		if bin == "curl" {
			return []string{d.Path, "-sS", "-I", "--max-time", strconv.Itoa(timeout),
				"--max-redirs", "3", url}, true
		}
		return []string{d.Path, "--spider", "-S", "-T", strconv.Itoa(timeout), url}, true
	case "port_scan":
		ports := portsCSV(argStr(args, "ports", "top100"))
		switch bin {
		case "nmap":
			return []string{d.Path, "-Pn", "-n", "--open", "-p", ports, host}, true
		case "rustscan":
			return []string{d.Path, "-a", host, "-p", ports, "--", "-Pn", "-n"}, true
		case "naabu":
			return []string{d.Path, "-host", host, "-p", ports, "-silent"}, true
		case "masscan":
			return []string{d.Path, host, "-p" + ports, "--rate", "1000"}, true
		}
	case "tls_check":
		port := "443"
		if _, p, err := net.SplitHostPort(target); err == nil {
			port = p
		}
		return []string{d.Path, "s_client", "-connect", net.JoinHostPort(host, port),
			"-servername", host}, true
	case "service_fingerprint":
		h, port := host, "80"
		if hh, p, err := net.SplitHostPort(target); err == nil {
			h, port = hh, p
		}
		return []string{d.Path, "-v", "-w", "3", h, port}, true
	case "vuln_scan":
		url := target
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			url = "https://" + url
		}
		if bin == "nuclei" {
			argv := []string{d.Path, "-u", url, "-silent", "-nc"}
			if argStr(args, "profile", "safe") == "safe" {
				argv = append(argv, "-severity", "low,medium,high,critical", "-etags", "dos,intrusive")
			}
			return argv, true
		}
		return []string{d.Path, "-h", url, "-nointeractive"}, true
	}
	return nil, false
}

var (
	nmapPortLine  = regexp.MustCompile(`(?m)^(\d+)/(tcp|udp)\s+open\s+(\S+)`)
	naabuLine     = regexp.MustCompile(`(?m)^(\S+):(\d+)\s*$`)
	httpStatusPat = regexp.MustCompile(`(?m)^HTTP/[\d.]+\s+(\d{3})`)
)

// realParse 已知二进制真实输出解析；ok=false 走通用解析。
func realParse(d ToolDef, raw string) (any, []any, bool) {
	if !IsKnownBinary(d) {
		return nil, nil, false
	}
	bin := binaryName(d.Path)
	switch d.Name {
	case "port_scan":
		var open []map[string]any
		if bin == "naabu" || bin == "masscan" {
			for _, m := range naabuLine.FindAllStringSubmatch(raw, -1) {
				port, _ := strconv.Atoi(m[2])
				name, _ := WellKnownService(port)
				open = append(open, map[string]any{"port": port, "service": name, "open": true})
			}
		} else {
			for _, m := range nmapPortLine.FindAllStringSubmatch(raw, -1) {
				port, _ := strconv.Atoi(m[1])
				open = append(open, map[string]any{"port": port, "proto": m[2],
					"service": m[3], "open": true})
			}
		}
		if open == nil {
			open = []map[string]any{}
		}
		return map[string]any{"binary": bin, "open": open, "open_count": len(open)}, nil, true
	case "dns_lookup":
		var records []string
		for _, line := range strings.Split(raw, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				records = append(records, line)
			}
		}
		return map[string]any{"binary": bin, "records": records}, nil, true
	case "http_probe":
		status := 0
		if m := httpStatusPat.FindStringSubmatch(raw); m != nil {
			status, _ = strconv.Atoi(m[1])
		}
		headers := map[string]string{}
		for _, line := range strings.Split(raw, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				k = strings.TrimSpace(k)
				if k == "Server" || k == "X-Powered-By" || k == "Content-Type" || k == "Location" {
					headers[k] = strings.TrimSpace(v)
				}
			}
		}
		return map[string]any{"binary": bin, "status": status, "headers": headers}, nil, true
	case "tls_check":
		out := map[string]any{"binary": bin}
		for _, key := range []string{"subject=", "issuer=", "NotBefore", "NotAfter", "Protocol", "Cipher"} {
			for _, line := range strings.Split(raw, "\n") {
				if strings.Contains(line, key) {
					out[strings.TrimSuffix(strings.ToLower(key), "=")] = strings.TrimSpace(line)
					break
				}
			}
		}
		out["verify_return_code"] = ""
		if i := strings.Index(raw, "Verify return code:"); i >= 0 {
			rest := raw[i+len("Verify return code:"):]
			if j := strings.Index(rest, "\n"); j >= 0 {
				out["verify_return_code"] = strings.TrimSpace(rest[:j])
			}
		}
		return out, nil, true
	case "vuln_scan":
		var findings []any
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// nuclei: [template] [protocol] [severity] url
			sev := "info"
			for _, s := range []string{"critical", "high", "medium", "low"} {
				if strings.Contains(strings.ToLower(line), "["+s+"]") {
					sev = s
				}
			}
			findings = append(findings, map[string]any{
				"title": line, "severity": sev, "evidence": line, "confidence": "suspected",
			})
		}
		return map[string]any{"binary": bin, "findings": findings}, findings, true
	case "service_fingerprint":
		return map[string]any{"binary": bin, "banner": strings.TrimSpace(raw)}, nil, true
	}
	return nil, nil, false
}

// validateArgvTemplate 注册时校验模板占位符与参数 Schema 真实对应：
// 占位符必须是已声明参数，长文本参数禁止进 argv。
func validateArgvTemplate(d ToolDef) error {
	params := map[string]ParamSpec{}
	for _, p := range d.Params {
		params[p.Name] = p
	}
	for _, tok := range d.Argv {
		// 第七轮放宽：嵌入式占位符（--url={target}）同校验。
		for _, name := range argvPlaceholderNames(tok) {
			p, ok := params[name]
			if !ok {
				return fmt.Errorf("next: 工具 %s argv 占位符 {%s} 未在参数 Schema 声明", d.Name, name)
			}
			if p.Type == ParamText {
				return fmt.Errorf("next: 工具 %s 长文本参数 %s 禁止进入 argv", d.Name, name)
			}
		}
	}
	return nil
}

// argvPlaceholderNames 提取 token 内全部 {name} 占位符名。
func argvPlaceholderNames(tok string) []string {
	var out []string
	for {
		i := strings.Index(tok, "{")
		if i < 0 {
			return out
		}
		j := strings.Index(tok[i:], "}")
		if j < 0 {
			return out
		}
		out = append(out, tok[i+1:i+j])
		tok = tok[i+j+1:]
	}
}
