// 真实资产发现探测接线（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：ARTEX-Pro（资产发现）、artex-Intranet-Extended-Edition
// （recon 思路）；本实现独立重写，只做接线与门控，不内置扫描载荷。
//
// 安全边界：默认关闭；启用后仍须 Scope 非空且每个目标在授权范围内，
// 任一越界整轮拒绝且不发出任何探测；限速 + 并发上限 + 单目标超时。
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

// ErrDiscoveryDisabled 资产发现未启用（默认关，须显式 Enabled=true）。
var ErrDiscoveryDisabled = errors.New("next: 资产发现未启用（默认关闭）")

// ErrProbeUnavailable 未注入探测实现。
var ErrProbeUnavailable = errors.New("next: 资产发现探测实现未配置（unavailable）")

// DiscoverConfig 资产发现配置。零值 = 关闭。
type DiscoverConfig struct {
	Enabled       bool          // 默认 false
	Scope         Scope         // 授权范围，空=全拒
	RatePerSec    int           // 探测起始限速；0=默认 10，<0 视为配置错误
	Timeout       time.Duration // 单目标超时；0=默认 15s
	MaxConcurrent int           // 并发上限；0=默认 4，用户设置不硬编码截断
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
// 顺序：启用校验 → probe 存在性 → Scope/目标全量校验（越界整轮拒，
// 零探测）→ 限速+并发上限执行。结果与 targets 同序返回；
// 单目标失败记入结果 Error；ctx 取消时返回已完成结果与 ctx 错误。
func DiscoverAssets(ctx context.Context, cfg DiscoverConfig, targets []Asset, probe ProbeFunc) ([]DiscoveryResult, error) {
	if !cfg.Enabled {
		return nil, ErrDiscoveryDisabled
	}
	if probe == nil {
		return nil, ErrProbeUnavailable
	}
	if cfg.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if cfg.RatePerSec < 0 {
		return nil, errors.New("next: RatePerSec 不能为负")
	}
	for _, t := range targets {
		if t.Target == "" || !cfg.Scope.Allows(t.Target) {
			return nil, fmt.Errorf("%w: 发现目标 %s", ErrOutOfScope, t.Target)
		}
	}
	if len(targets) == 0 {
		return []DiscoveryResult{}, nil
	}

	rate := cfg.RatePerSec
	if rate == 0 {
		rate = 10
	}
	interval := time.Second / time.Duration(rate)
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 4
	}
	if maxConc > len(targets) {
		maxConc = len(targets) // 超过目标数的并发无意义，非覆盖用户设置
	}

	results := make([]DiscoveryResult, len(targets))
	sem := make(chan struct{}, maxConc)
	base := time.Now()
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		// 按序号预约起始时刻，保证相邻探测起始间隔 >= interval。
		startAt := base.Add(time.Duration(i) * interval)
		go func(i int, t Asset, startAt time.Time) {
			defer wg.Done()
			res := DiscoveryResult{AssetID: t.ID, Target: t.Target}
			defer func() { results[i] = res }()
			if d := time.Until(startAt); d > 0 {
				timer := time.NewTimer(d)
				select {
				case <-ctx.Done():
					timer.Stop()
					res.Error = ctx.Err().Error()
					return
				case <-timer.C:
				}
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				res.Error = ctx.Err().Error()
				return
			}
			pctx, cancel := context.WithTimeout(WithToolScope(ctx, cfg.Scope), timeout)
			defer cancel()
			attrs, err := probe(pctx, t)
			if err != nil {
				res.Error = err.Error()
				return
			}
			res.Attrs = attrs
		}(i, t, startAt)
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
	if max <= 0 {
		max = 1024
	}
	ones, bits := ipnet.Mask.Size()
	total := 1
	for i := 0; i < bits-ones; i++ {
		total *= 2
		if total > max+2 { // 提前止损，避免大网段展开
			return nil, fmt.Errorf("next: 网段 %s 地址数超上限 %d，请缩小范围或调高 max", cidr, max)
		}
	}
	skipEnds := bits == 32 && ones <= 30
	var out []Asset
	cur := ip.Mask(ipnet.Mask)
	for n := 0; n < total; n++ {
		if !(skipEnds && (n == 0 || n == total-1)) {
			s := cur.String()
			out = append(out, Asset{
				ID: "ip-" + s, Kind: AssetIP, Target: s,
				Evidence: "cidr:" + cidr,
			})
			if len(out) > max {
				return nil, fmt.Errorf("next: 网段 %s 地址数超上限 %d", cidr, max)
			}
		}
		cur = nextIP(cur)
	}
	return out, nil
}

// expandIntervalTargets 把 IP 区间（Hosts/Domains 整段条目）展开
// 为资产目标，超上限明确报错不静默截断（第八轮）。
func expandIntervalTargets(iv ipInterval, max int) ([]Asset, error) {
	if max <= 0 {
		max = 1024
	}
	var out []Asset
	cur := iv.lo
	for {
		s := cur.String()
		out = append(out, Asset{
			ID: "ip-" + s, Kind: AssetIP, Target: s,
			Evidence: "scope:segment",
		})
		if len(out) > max {
			return nil, fmt.Errorf("next: 网段 %s 地址数超上限 %d，请缩小范围或调高 max",
				segmentString(iv), max)
		}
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
