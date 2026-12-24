// 攻击面/内网发现生产探测接线（V4.0 4.1/6.1/7.3）。
// 作者：火柴(huocai250)，AGPL-3.0。第九轮 M2：探测/发现
// 默认开（ARTEX_NEXT_PROBE=off / ARTEX_NEXT_DISCOVERY=off
// 显式关），开启后仍经
// DiscoverAssets 的授权范围+限速+并发门控；只做 DNS/TCP 连接/HTTP HEAD/
// TLS 证书读取等常规服务识别，不发攻击载荷。
package next

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// ProbeEnabledFromEnv 探测开关（第九轮 M2 默认开，
// ARTEX_NEXT_PROBE=off/false/0/no 显式关）。
func ProbeEnabledFromEnv(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return envDefaultOn(getenv("ARTEX_NEXT_PROBE"))
}

// DiscoveryEnabledFromEnv 内网发现开关（第九轮 M2 默认开，
// ARTEX_NEXT_DISCOVERY=off/false/0/no 显式关）。
func DiscoveryEnabledFromEnv(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return envDefaultOn(getenv("ARTEX_NEXT_DISCOVERY"))
}

func envOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}

// DefaultProbePorts 常规服务识别端口集（小而克制，避免全端口扫描）。
// 含内网评估关键服务：LDAP/LDAPS/Kerberos/数据库/WinRM-HTTPS（§6.1）。
var DefaultProbePorts = []int{22, 80, 88, 389, 443, 445, 636, 1433, 3306, 3389, 5432, 5985, 5986, 8080, 8443}

// DefaultProbe 生产探测实现：DNS 解析 + TCP 连接识别 + HTTP/TLS 指纹。
// 调用方必须先经 DiscoverAssets 做范围校验（AttackSurface 已接线）。
func DefaultProbe(ctx context.Context, asset Asset) (map[string]string, error) {
	host := hostOf(asset.Target)
	if host == "" {
		return nil, fmt.Errorf("next: 探测目标无效 %q", asset.Target)
	}
	scope, err := scopeOrErr(ctx, "probe")
	if err != nil {
		return nil, err
	}
	if !scope.Allows(asset.Target) {
		return nil, fmt.Errorf("%w: 探测目标 %s", ErrOutOfScope, asset.Target)
	}
	attrs := map[string]string{}
	// 目标自带端口时只探该端口，否则探常规端口集。
	ports := DefaultProbePorts
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(asset.Target)); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			ports = []int{p}
		}
	}
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil && len(ips) > 0 {
		var list []string
		for _, ip := range ips {
			list = append(list, ip.IP.String())
		}
		attrs["resolved_ips"] = strings.Join(list, ",")
	}
	dial := SafeDialContext(scope, 2*time.Second)
	var open []string
	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		_ = conn.Close()
		name, _ := WellKnownService(port)
		open = append(open, fmt.Sprintf("%d/%s", port, name))
	}
	if len(open) > 0 {
		attrs["open_ports"] = strings.Join(open, ",")
	}
	// HTTP 指纹（HEAD，不下载正文；重定向不跟随，防跳出授权范围）。
	for _, scheme := range []string{"https", "http"} {
		port := "443"
		if scheme == "http" {
			port = "80"
		}
		if !strings.Contains(attrs["open_ports"], port+"/") {
			continue
		}
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy:       nil,
				DialContext: SafeDialContext(scope, 3*time.Second),
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse // 不跟随，防跳出授权范围
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, scheme+"://"+net.JoinHostPort(host, port)+"/", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		attrs["http_status"] = strconv.Itoa(resp.StatusCode)
		if server := resp.Header.Get("Server"); server != "" {
			attrs["http_server"] = Redact(server)
		}
		_ = resp.Body.Close()
		break
	}
	// TLS 证书信息（不校验证书链，只读指纹；InsecureSkipVerify 仅用于读取）。
	if strings.Contains(attrs["open_ports"], "443/") {
		if rawConn, err := dial(ctx, "tcp", net.JoinHostPort(host, "443")); err == nil {
			tc := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true, ServerName: host}) //nolint:gosec // 只读证书指纹
			conn := tc
			if err := tc.HandshakeContext(ctx); err == nil && len(tc.ConnectionState().PeerCertificates) > 0 {
				cert := tc.ConnectionState().PeerCertificates[0]
				attrs["tls_subject"] = cert.Subject.CommonName
				attrs["tls_issuer"] = cert.Issuer.CommonName
				attrs["tls_not_after"] = cert.NotAfter.Format(time.RFC3339)
			}
			_ = conn.Close()
		}
	}
	return attrs, nil
}

// IntranetDiscoverFromScope 内网发现接线：按 Scope CIDR 展开（上限保护）
// + Hosts + Domains（第八轮：此前 Domains 完全不进发现，域名授权
// 任务发现恒空）+ DefaultProbe 识别服务，生成 HostAsset。
// 须 Discovery 开关开启后注入。目标数超上限明确报错回告截断
// （第八轮截断回告），不静默截断后假装全量发现。
func IntranetDiscoverFromScope(maxHosts int) func(ctx context.Context, task *Task) ([]HostAsset, error) {
	return func(ctx context.Context, task *Task) ([]HostAsset, error) {
		if task == nil || task.Scope.Empty() {
			return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
		}
		if maxHosts <= 0 {
			maxHosts = DiscoveryMaxHostsFromEnv(os.Getenv) // M1 env 可调
		}
		maxHosts = ClampDiscoveryMaxHosts(maxHosts)
		var targets []Asset
		seenTarget := map[string]bool{}
		addTarget := func(a Asset) {
			key := strings.ToLower(a.Target)
			if a.Target == "" || seenTarget[key] {
				return
			}
			seenTarget[key] = true
			targets = append(targets, a)
		}
		for _, cidr := range task.Scope.CIDRs {
			assets, err := ExpandCIDRTargets(cidr, maxHosts)
			if err != nil {
				return nil, err
			}
			for _, a := range assets {
				addTarget(a)
			}
		}
		for _, host := range task.Scope.Hosts {
			h := hostOf(host)
			if iv, ok := parseIPSegment(h); ok && iv.lo.Compare(iv.hi) != 0 {
				// Hosts 写整段形态时展开（与 Scope 整段口径一致）。
				assets, err := ExpandCIDRTargets(segmentString(iv), maxHosts)
				if err != nil {
					// 区间字符串非 CIDR：逐 IP 展开上限保护。
					assets, err = expandIntervalTargets(iv, maxHosts)
					if err != nil {
						return nil, err
					}
				}
				for _, a := range assets {
					addTarget(a)
				}
				continue
			}
			addTarget(Asset{
				ID: "host-" + h, Kind: AssetIP, Target: h,
				Evidence: "scope:host",
			})
		}
		for _, d := range task.Scope.Domains {
			// 第九轮 L1：通配条目 *.example.com 只含真子域，
			// 基域不在授权内、不得以基域为发现目标；无具体
			// 子域可探时跳过（子域枚举不在此列）。裸域以
			// 基域为目标；IP 字面域名同主机目标。
			base, wild := parseDomainEntry(d)
			if wild {
				continue
			}
			if base == "" {
				continue
			}
			if iv, ok := parseIPSegment(base); ok && iv.lo.Compare(iv.hi) != 0 {
				assets, err := expandIntervalTargets(iv, maxHosts)
				if err != nil {
					return nil, err
				}
				for _, a := range assets {
					addTarget(a)
				}
				continue
			}
			addTarget(Asset{
				ID: "domain-" + base, Kind: AssetDomain, Target: base,
				Evidence: "scope:domain",
			})
		}
		if len(targets) > maxHosts {
			return nil, fmt.Errorf("next: 发现目标 %d 个超上限 %d，已截断回告不静默丢弃：请缩小 Scope 或调高上限（ARTEX_NEXT_DISCOVERY_MAX_HOSTS/UI）后重试",
				len(targets), maxHosts)
		}
		rate := task.Scope.RatePerSec
		conc := task.Scope.MaxConcurrent
		results, err := DiscoverAssets(ctx, DiscoverConfig{
			Enabled: true, Scope: task.Scope, RatePerSec: rate, MaxConcurrent: conc,
			Timeout: 10 * time.Second,
		}, targets, DefaultProbe)
		if err != nil {
			return nil, err
		}
		var hosts []HostAsset
		for _, r := range results {
			if r.Error != "" || r.Attrs["open_ports"] == "" {
				continue // 无开放端口不生成主机资产，避免噪声
			}
			h := HostAsset{
				ID: r.AssetID, IP: hostOf(r.Target), Evidence: "discovery:" + r.Target,
				Attrs: r.Attrs,
			}
			for _, entry := range strings.Split(r.Attrs["open_ports"], ",") {
				parts := strings.SplitN(entry, "/", 2)
				port, _ := strconv.Atoi(parts[0])
				name := ""
				if len(parts) == 2 {
					name = parts[1]
				}
				h.Services = append(h.Services, ServiceInfo{Port: port, Proto: "tcp", Name: name})
				switch name {
				case "smb", "rdp", "winrm-http", "winrm-https":
					if h.OS == "" {
						h.OS = "windows-like"
					}
				case "ssh":
					if h.OS == "" {
						h.OS = "unix-like"
					}
				}
			}
			hosts = append(hosts, h)
		}
		return hosts, nil
	}
}
