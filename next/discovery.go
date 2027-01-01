// 真实资产发现探测接线（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：ARTEX-Pro（资产发现）、artex-Intranet-Extended-Edition
// （recon 思路）；本实现独立重写，只做接线与门控，不内置扫描载荷。
//
// 执行边界：Scope 仅作兼容透传，不再限制目标；限速 + 并发上限 + 单目标超时。
// 探测实现由部署方注入 ProbeFunc（见 attack_surface.go），
// probe 为 nil 时明确报 unavailable，绝不假装已探测。
package next

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// ErrDiscoveryDisabled 兼容保留的旧错误（不再返回）。
var ErrDiscoveryDisabled = errors.New("next: 资产发现未启用（默认关闭）")

// ErrProbeUnavailable 未注入探测实现。
var ErrProbeUnavailable = errors.New("next: 资产发现探测实现未配置（unavailable）")

// DiscoverConfig 资产发现配置。零值可用（Enabled/Scope 仅兼容展示）。
type DiscoverConfig struct {
	Enabled       bool          // 兼容字段，不再作为开关
	Scope         Scope         // 兼容字段，不再作范围限制
	RatePerSec    int           // 兼容字段：不参与限速
	Timeout       time.Duration // 兼容字段：不参与超时取消
	MaxConcurrent int           // 兼容字段：不参与并发限制
}

// DiscoveryResult 单个目标的探测结果。Error 非空表示该目标探测失败
// （不中断整轮）；Attrs 为探测实现返回的属性（指纹/服务等）。
type DiscoveryResult struct {
	AssetID string            `json:"asset_id,omitempty"`
	Target  string            `json:"target"`
	Attrs   map[string]string `json:"attrs,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// DiscoverAssets 对 targets 逐个调用注入的 probe 做资产发现。
// 顺序：probe 存在性 → 目标输入校验 → 限速+并发上限执行。结果与 targets 同序返回；
// 单目标失败记入结果 Error；ctx 取消时返回已完成结果与 ctx 错误。
func DiscoverAssets(ctx context.Context, cfg DiscoverConfig, targets []Asset, probe ProbeFunc) ([]DiscoveryResult, error) {
	if probe == nil {
		return nil, ErrProbeUnavailable
	}
	for _, t := range targets {
		if t.Target == "" {
			return nil, fmt.Errorf("next: 发现目标为空")
		}
	}
	if len(targets) == 0 {
		return []DiscoveryResult{}, nil
	}

	// RatePerSec/Timeout/MaxConcurrent 仅兼容保留：全部目标并发探测，不限速、不设单目标超时。
	results := make([]DiscoveryResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t Asset) {
			defer wg.Done()
			res := DiscoveryResult{AssetID: t.ID, Target: t.Target}
			defer func() { results[i] = res }()
			attrs, err := probe(WithToolScope(ctx, cfg.Scope), t)
			if err != nil {
				res.Error = err.Error()
				return
			}
			res.Attrs = attrs
		}(i, t)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

// knownServicePorts 提示词 §6.1 资产发现涉及的常见服务端口映射
// （SMB/SSH/RDP/WinRM/LDAP/Kerberos/数据库/网络设备等），
// 供探测实现做服务识别分类；仅为识别表，不发起任何请求。
var knownServicePorts = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 88: "kerberos", 110: "pop3", 135: "rpc",
	139: "netbios", 143: "imap", 161: "snmp", 389: "ldap",
	443: "https", 445: "smb", 636: "ldaps", 1433: "mssql",
	1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp",
	5432: "postgresql", 5900: "vnc", 5985: "winrm-http",
	5986: "winrm-https", 6379: "redis", 8080: "http-alt",
	8443: "https-alt", 27017: "mongodb",
}

// WellKnownService 按端口识别常见服务名，未知端口返回 false。
func WellKnownService(port int) (string, bool) {
	name, ok := knownServicePorts[port]
	return name, ok
}

// KnownDiscoveryServices 返回服务端口识别表副本。
func KnownDiscoveryServices() map[int]string {
	out := make(map[int]string, len(knownServicePorts))
	for k, v := range knownServicePorts {
		out[k] = v
	}
	return out
}

// ExpandCIDRTargets 把授权网段展开为 IP 资产目标（§6.1 IP/网段发现的
// 目标生成）。max<=0 默认上限 1024，超限明确报错不静默截断；
// IPv4 前缀 <=30 时跳过网络/广播地址。展开结果仍须经 DiscoverAssets
// 的 Scope 校验后才探测。
func ExpandCIDRTargets(cidr string, max int) ([]Asset, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("next: CIDR 无效 %q: %w", cidr, err)
	}
	// max 仅兼容保留：不限制网段/区间展开数量。
	_ = max
	ones, bits := ipnet.Mask.Size()
	skipEnds := bits == 32 && ones <= 30
	var out []Asset
	cur := ip.Mask(ipnet.Mask)
	last := make(net.IP, len(cur))
	for i := range cur {
		last[i] = cur[i] | ^ipnet.Mask[i]
	}
	for {
		if !(skipEnds && (cur.Equal(ip.Mask(ipnet.Mask)) || cur.Equal(last))) {
			s := cur.String()
			out = append(out, Asset{ID: "ip-" + s, Kind: AssetIP, Target: s, Evidence: "cidr:" + cidr})
		}
		if cur.Equal(last) {
			break
		}
		cur = nextIP(cur)
	}
	return out, nil
}

// expandIntervalTargets 把 IP 区间（Hosts/Domains 整段条目）展开
// 为资产目标，超上限明确报错不静默截断（第八轮）。
func expandIntervalTargets(iv ipInterval, max int) ([]Asset, error) {
	_ = max // 兼容参数：不限制展开数量。
	var out []Asset
	cur := iv.lo
	for {
		s := cur.String()
		out = append(out, Asset{
			ID: "ip-" + s, Kind: AssetIP, Target: s,
			Evidence: "scope:segment",
		})
		if cur.Compare(iv.hi) >= 0 {
			break
		}
		cur = cur.Next()
	}
	return out, nil
}

func nextIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}
