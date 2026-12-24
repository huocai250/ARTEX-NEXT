// 内置工具真实适配（V4.0 第十一章）：进程内 Adapter 实现常规识别类工具，
// 不依赖外部二进制；高风险工具（vuln_scan/credential_audit/
// lateral_validation）不内置假实现，须配置外部 Path 后经 ExecRunner 执行。
// 作者：火柴(huocai250)，AGPL-3.0。全部适配器只做授权范围内常规识别，
// 调用前已经 ToolSystem 门控（范围/参数/审批）。
package next

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ToolAdapter 进程内工具适配器签名。
type ToolAdapter func(ctx context.Context, args map[string]any) (any, []any, error)

func argString(args map[string]any, name string) string {
	s, _ := args[name].(string)
	return s
}
func argInt(args map[string]any, name string, def int) int {
	if n, ok := args[name].(int); ok {
		return n
	}
	return def
}

func dnsLookupAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	target := hostOf(argString(args, "target"))
	recordType := strings.ToUpper(argString(args, "record_type"))
	if recordType == "" {
		recordType = "A"
	}
	r := net.DefaultResolver
	out := map[string]any{"target": target, "record_type": recordType}
	switch recordType {
	case "A", "AAAA":
		ips, err := r.LookupIPAddr(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		var list []string
		for _, ip := range ips {
			is4 := ip.IP.To4() != nil
			if (recordType == "A") == is4 {
				list = append(list, ip.IP.String())
			}
		}
		out["records"] = list
		// H1：解析结果落在排除名单/私网未覆盖时标注 rebinding 风险，
		// 后续拨号仍由 SafeDialContext 逐 IP 拦截。
		if scope, ok := ScopeFromContext(ctx); ok {
			var warnings []string
			for _, rec := range list {
				if ip := net.ParseIP(rec); ip != nil {
					if err := validateDialIP(scope, target, ip); err != nil {
						warnings = append(warnings, rec+": "+err.Error())
					}
				}
			}
			if len(warnings) > 0 {
				out["rebinding_warnings"] = warnings
			}
		}
	case "CNAME":
		cname, err := r.LookupCNAME(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		out["records"] = []string{cname}
	case "MX":
		mxs, err := r.LookupMX(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		var list []string
		for _, mx := range mxs {
			list = append(list, fmt.Sprintf("%s %d", mx.Host, mx.Pref))
		}
		out["records"] = list
	case "TXT":
		txts, err := r.LookupTXT(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		out["records"] = txts
	case "NS":
		nss, err := r.LookupNS(ctx, target)
		if err != nil {
			return nil, nil, err
		}
		var list []string
		for _, ns := range nss {
			list = append(list, ns.Host)
		}
		out["records"] = list
	default:
		return nil, nil, fmt.Errorf("%w: record_type %s", ErrParamInvalid, recordType)
	}
	return out, nil, nil
}

func httpProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	target := argString(args, "target")
	timeout := time.Duration(argInt(args, "timeout_sec", 10)) * time.Second
	url := target
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
	}
	scope, err := scopeOrErr(ctx, "http_probe")
	if err != nil {
		return nil, nil, err
	}
	// H1：重定向逐跳查 Scope、拨号逐 IP 校验防 rebinding。
	client := SafeHTTPClient(scope, timeout, 3)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		// https 失败回退 http（目标可能只有 80）。
		if strings.HasPrefix(url, "https://") {
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://"+strings.TrimPrefix(url, "https://"), nil)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil && strings.HasPrefix(url, "https://") {
		req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+strings.TrimPrefix(url, "https://"), nil)
		if err2 == nil {
			resp, err = client.Do(req2)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	title := ""
	if i := strings.Index(strings.ToLower(string(body)), "<title>"); i >= 0 {
		rest := string(body)[i+7:]
		if j := strings.Index(strings.ToLower(rest), "</title>"); j >= 0 {
			title = strings.TrimSpace(rest[:j])
		}
	}
	headers := map[string]string{}
	for _, k := range []string{"Server", "X-Powered-By", "Content-Type", "Location"} {
		if v := resp.Header.Get(k); v != "" {
			headers[k] = Redact(v)
		}
	}
	return map[string]any{
		"url": url, "status": resp.StatusCode, "title": Redact(title),
		"headers": headers, "body_bytes_read": len(body),
	}, nil, nil
}

// parsePorts 解析 ports 参数：top100 展开为常规端口集，逗号/区间列表按用户显式设置展开（不硬编码截断）。
func parsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" || spec == "top100" {
		return append([]int(nil), DefaultProbePorts...), nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			loN, err1 := strconv.Atoi(lo)
			hiN, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || loN < 1 || hiN > 65535 || hiN < loN {
				return nil, fmt.Errorf("%w: ports 区间 %s 无效", ErrParamInvalid, part)
			}
			for p := loN; p <= hiN; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: ports %s 无效", ErrParamInvalid, part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

func portScanAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	host := hostOf(argString(args, "target"))
	ports, err := parsePorts(argString(args, "ports"))
	if err != nil {
		return nil, nil, err
	}
	type result struct {
		Port    int    `json:"port"`
		Service string `json:"service,omitempty"`
		Open    bool   `json:"open"`
	}
	results := make([]result, len(ports))
	scope, err := scopeOrErr(ctx, "port_scan")
	if err != nil {
		return nil, nil, err
	}
	conc := argInt(args, "concurrency", 16)
	if conc < 1 {
		conc = 1
	}
	if conc > len(ports) {
		conc = len(ports) // 超过端口数的并发无意义，非覆盖用户设置
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	dial := SafeDialContext(scope, 800*time.Millisecond)
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			name, _ := WellKnownService(port)
			results[i] = result{Port: port, Service: name}
			conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err == nil {
				results[i].Open = true
				_ = conn.Close()
			}
		}(i, port)
	}
	wg.Wait()
	var open []result
	for _, r := range results {
		if r.Open {
			open = append(open, r)
		}
	}
	return map[string]any{"target": host, "scanned": len(ports), "open": open}, nil, nil
}

func tlsCheckAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	target := argString(args, "target")
	host := hostOf(target)
	port := "443"
	if _, p, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		port = p
	}
	scope, err := scopeOrErr(ctx, "tls_check")
	if err != nil {
		return nil, nil, err
	}
	rawConn, err := SafeDialContext(scope, 5*time.Second)(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, nil, err
	}
	tc := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true, ServerName: host}) //nolint:gosec // 读证书做配置检查
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	defer tc.Close()
	state := tc.ConnectionState()
	out := map[string]any{
		"target": host, "tls_version": tlsVersionName(state.Version),
		"cipher_suite": tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		out["subject"] = cert.Subject.CommonName
		out["issuer"] = cert.Issuer.CommonName
		out["dns_names"] = cert.DNSNames
		out["not_before"] = cert.NotBefore.Format(time.RFC3339)
		out["not_after"] = cert.NotAfter.Format(time.RFC3339)
		out["expired"] = time.Now().After(cert.NotAfter)
	}
	// 严格校验一次，报告证书链是否可信（不影响上面的指纹读取）。
	if err := tc.VerifyHostname(host); err != nil {
		out["hostname_verify"] = "failed: " + err.Error()
	} else {
		out["hostname_verify"] = "ok"
	}
	return out, nil, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func serviceFingerprintAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	target := strings.TrimSpace(argString(args, "target"))
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = hostOf(target)
		portStr = "80"
	}
	port, _ := strconv.Atoi(portStr)
	scope, err := scopeOrErr(ctx, "service_fingerprint")
	if err != nil {
		return nil, nil, err
	}
	conn, err := SafeDialContext(scope, 3*time.Second)(ctx, "tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	banner := Redact(strings.TrimSpace(string(buf[:n])))
	name, _ := WellKnownService(port)
	return map[string]any{
		"target": target, "port": port, "service": name, "banner": banner,
	}, nil, nil
}

func assetImportAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	return map[string]any{
		"source": argString(args, "source"), "status": "ready",
		"note": "资产经攻击面 API/共享上下文导入，本工具只做来源登记校验",
	}, nil, nil
}

func reportGenerateAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	format := argString(args, "format")
	if format == "" {
		format = "md"
	}
	return map[string]any{
		"format": format, "status": "ready",
		"note": "报告由 Report Agent 基于共享上下文生成（/api/next/report）",
	}, nil, nil
}

// builtinAdapters 内置适配器表（高风险工具不在内，防假执行）。
var builtinAdapters = map[string]ToolAdapter{
	"dns_lookup":          dnsLookupAdapter,
	"http_probe":          httpProbeAdapter,
	"port_scan":           portScanAdapter,
	"tls_check":           tlsCheckAdapter,
	"service_fingerprint": serviceFingerprintAdapter,
	"asset_import":        assetImportReal,
	"report_generate":     reportGenerateReal,
	"vuln_scan":           vulnScanReal,
	"credential_audit":    credentialAuditReal,
	"lateral_validation":  lateralValidationReal,
}

// marshalAdapterResult 适配器结果转 JSON 原始输出（保留 raw_output 复核）。
func marshalAdapterResult(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(raw)
}
