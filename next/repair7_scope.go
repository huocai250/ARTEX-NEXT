// 第七轮修复 H1/M2：CIDR/区间/通配整段 Scope 覆盖与排除重叠、
// ScopeWithin/Intersect 域名-CIDR 交叉排除。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - 目标为整段形态（10.0.0.0/7、10.0.0.1-10.0.1.254、
//     10.0.0.1-254、10.0.*.*、10.0.1-5.1、*.example.com）时，
//     必须整段被允许名单覆盖且与排除名单零重叠，只查段首
//     地址不再放行超网/跨段扫描。
//   - Scope 条目本身也可写区间/通配形态（Hosts/CIDRs 内），
//     按整段区间参与匹配。
//   - 交叉排除：域名条目与排除 CIDR（IP 字面域名）、CIDR 条目
//     与排除域名/主机（IP/CIDR 字面域名、排除主机 IP 在段内）、
//     通配域名内含排除子域/主机，任一重叠即越界。
package next

import (
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ipInterval IP 闭区间 [lo,hi]（同族）。
type ipInterval struct {
	lo, hi netip.Addr
}

func addrInt(a netip.Addr) *big.Int {
	b := a.As16()
	return new(big.Int).SetBytes(b[:])
}

func (iv ipInterval) contains(a netip.Addr) bool {
	return a.Is4() == iv.lo.Is4() && iv.lo.Compare(a) <= 0 && a.Compare(iv.hi) <= 0
}

func (iv ipInterval) overlaps(o ipInterval) bool {
	return iv.lo.Is4() == o.lo.Is4() &&
		iv.lo.Compare(o.hi) <= 0 && o.lo.Compare(iv.hi) <= 0
}

// parseIPSegment 解析整段目标/条目：CIDR、完整区间、末段简写
// 区间、通配/八位组区间（nmap 形态）、单 IP。返回闭区间。
func parseIPSegment(s string) (ipInterval, bool) {
	s = strings.TrimSpace(strings.Trim(s, "[]"))
	if s == "" {
		return ipInterval{}, false
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return ipInterval{}, false
		}
		pfx = pfx.Masked()
		lo := pfx.Addr()
		bits := lo.BitLen()
		hostBits := bits - pfx.Bits()
		hiInt := new(big.Int).Add(addrInt(lo),
			new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(hostBits)), big.NewInt(1)))
		hi := intAddr(hiInt, lo.Is4())
		return ipInterval{lo, hi}, true
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ipInterval{ip, ip}, true
	}
	// 完整区间 a-b（IPv4；IPv6 区间含冒号，单独处理）。
	if i := strings.LastIndex(s, "-"); i > 0 {
		left, right := s[:i], s[i+1:]
		if lo, err := netip.ParseAddr(left); err == nil {
			if hi, err := netip.ParseAddr(right); err == nil && lo.Is4() == hi.Is4() {
				if lo.Compare(hi) <= 0 {
					return ipInterval{lo, hi}, true
				}
				return ipInterval{}, false
			}
			// 末段简写 10.0.0.1-254。
			if lo.Is4() {
				if n, err := strconv.Atoi(right); err == nil && n >= 0 && n <= 255 {
					b := lo.As4()
					if int(b[3]) <= n {
						b[3] = byte(n)
						return ipInterval{lo, netip.AddrFrom4(b)}, true
					}
					return ipInterval{}, false
				}
			}
		}
	}
	// 通配/八位组区间：10.0.*.*、10.0.1-5.1、10.*.0.1。
	parts := strings.Split(s, ".")
	if len(parts) == 4 {
		var loB, hiB [4]byte
		segment := false
		for i, p := range parts {
			switch {
			case p == "*":
				loB[i], hiB[i] = 0, 255
				segment = true
			case strings.Contains(p, "-"):
				ab := strings.SplitN(p, "-", 2)
				a, err1 := strconv.Atoi(ab[0])
				b, err2 := strconv.Atoi(ab[1])
				if err1 != nil || err2 != nil || a < 0 || b > 255 || a > b {
					return ipInterval{}, false
				}
				loB[i], hiB[i] = byte(a), byte(b)
				segment = true
			default:
				n, err := strconv.Atoi(p)
				if err != nil || n < 0 || n > 255 || p == "" {
					return ipInterval{}, false
				}
				loB[i], hiB[i] = byte(n), byte(n)
			}
		}
		if segment {
			return ipInterval{netip.AddrFrom4(loB), netip.AddrFrom4(hiB)}, true
		}
	}
	return ipInterval{}, false
}

func intAddr(v *big.Int, is4 bool) netip.Addr {
	b := v.Bytes()
	var buf [16]byte
	copy(buf[16-len(b):], b)
	if is4 {
		var b4 [4]byte
		copy(b4[:], buf[12:])
		return netip.AddrFrom4(b4)
	}
	return netip.AddrFrom16(buf)
}

// isSegmentTarget 目标是否为整段形态（非单主机）。
func isSegmentTarget(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "*.") {
		return true
	}
	iv, ok := parseIPSegment(s)
	return ok && iv.lo.Compare(iv.hi) != 0
}

// entryIntervals 把名单条目（主机/IP/CIDR/区间/通配，域名名单
// 里的 IP 字面条目一并）转成 IP 区间集。
func entryIntervals(lists ...[]string) []ipInterval {
	var out []ipInterval
	for _, list := range lists {
		for _, e := range list {
			e = hostOf(strings.TrimSpace(e))
			if iv, ok := parseIPSegment(e); ok {
				out = append(out, iv)
			}
		}
	}
	return out
}

// segmentCovered 整段须被允许区间并集完全覆盖，且与排除区间
// 零重叠（H1）。
func segmentCovered(seg ipInterval, allowed, excluded []ipInterval) bool {
	for _, ex := range excluded {
		if seg.overlaps(ex) {
			return false
		}
	}
	var rel []ipInterval
	for _, a := range allowed {
		if a.lo.Is4() == seg.lo.Is4() && a.overlaps(seg) {
			rel = append(rel, a)
		}
	}
	sort.Slice(rel, func(i, j int) bool { return rel[i].lo.Compare(rel[j].lo) < 0 })
	cursor := addrInt(seg.lo)
	hi := addrInt(seg.hi)
	one := big.NewInt(1)
	for _, a := range rel {
		aLo, aHi := addrInt(a.lo), addrInt(a.hi)
		if aLo.Cmp(new(big.Int).Add(cursor, one)) > 0 {
			return false // 覆盖有缺口
		}
		if next := new(big.Int).Add(aHi, one); next.Cmp(cursor) > 0 {
			cursor = next
		}
		if cursor.Cmp(hi) > 0 {
			return true
		}
	}
	return cursor.Cmp(hi) > 0
}

// normDomain 域名归一（小写、去首尾点）。
func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), ".")), ".")
}

// normDomainEntry 域名条目基域归一（剥 "*." 通配前缀+
// normDomain）。第九轮 L1 通配语义区分：条目 "*.example.com"
// 只含真子域（api.example.com，不含基域 example.com），条目
// "example.com" 含基域+全部子域——此前两者同义，排除
// "*.evil.com" 误杀基域、允许 "*.example.com" 误放基域、
// 精确主机条目误授通配扫描。判定一律走 parseDomainEntry /
// domainEntryMatches / domainEntryCovers / domainEntriesOverlap，
// normDomainEntry 仅取基域（发现/egress 构建须另判通配）。
// NormDomainEntry 导出别名（server egress 同口径）。
func NormDomainEntry(d string) string { return normDomainEntry(d) }

func normDomainEntry(d string) string {
	base, _ := parseDomainEntry(d)
	return base
}

// parseDomainEntry 解析域名条目：返回 (基域, 是否通配)。
// DomainEntryParts 导出别名（server egress 白/黑名单构建：
// 通配条目只补 "*.base"，裸域补 base+"*.base"）。
func DomainEntryParts(d string) (string, bool) { return parseDomainEntry(d) }

func parseDomainEntry(d string) (string, bool) {
	d = strings.TrimSpace(d)
	wild := false
	for strings.HasPrefix(d, "*.") {
		wild = true
		d = d[2:]
	}
	return normDomain(d), wild
}

// domainEntryMatches 条目是否命中单主机：通配只命中真子域，
// 裸域命中基域与全部子域（L1）。
func domainEntryMatches(entry, host string) bool {
	base, wild := parseDomainEntry(entry)
	if base == "" || host == "" {
		return false
	}
	if wild {
		return strings.HasSuffix(host, "."+base)
	}
	return host == base || strings.HasSuffix(host, "."+base)
}

// domainEntryCovers 条目集合是否覆盖子条目集合（L1）：
// 裸域父覆盖基域在域内的任意子条目；通配父覆盖基域在域内
// 的通配子条目、以及基域为真子域的裸域子条目（其基域本身
// 是真子域）；裸域子条目基域==通配父基域时不覆盖（基域
// 本身不在通配集合内）。
func domainEntryCovers(entry, child string) bool {
	eb, ewild := parseDomainEntry(entry)
	cb, cwild := parseDomainEntry(child)
	if eb == "" || cb == "" {
		return false
	}
	if !ewild {
		return cb == eb || strings.HasSuffix(cb, "."+eb)
	}
	if cwild {
		return cb == eb || strings.HasSuffix(cb, "."+eb)
	}
	return strings.HasSuffix(cb, "."+eb)
}

// domainEntriesOverlap 两条目集合是否相交（L1）：基域互为
// 祖先/相等即相交（通配与裸域同判：*.example.com 与
// example.com 共享全部子域；*.bad.example.com 与
// example.com 共享 bad 的子域）。
func domainEntriesOverlap(a, b string) bool {
	ab, _ := parseDomainEntry(a)
	bb, _ := parseDomainEntry(b)
	if ab == "" || bb == "" {
		return false
	}
	return ab == bb || strings.HasSuffix(ab, "."+bb) ||
		strings.HasSuffix(bb, "."+ab)
}

// domainExcludedOverlap 域名条目（裸域/通配）与排除名单重叠：
// 排除域名条目集合相交、排除主机落在条目集合内（排除主机
// 写通配形态按条目相交）、IP 字面域名命中排除 CIDR/区间
// （M2 交叉排除）。
func domainExcludedOverlap(domain string, excludedHosts, excludedDomains, excludedCIDRs []string) bool {
	base, _ := parseDomainEntry(domain)
	if base == "" {
		return true
	}
	for _, ed := range excludedDomains {
		if domainEntriesOverlap(domain, ed) {
			return true
		}
		// 排除域名写成 IP/CIDR 字面时与 IP 字面域名交叉。
		if iv, ok := parseIPSegment(normDomainEntry(ed)); ok {
			if dv, ok2 := parseIPSegment(base); ok2 && dv.overlaps(iv) {
				return true
			}
		}
	}
	for _, eh := range excludedHosts {
		if strings.HasPrefix(strings.TrimSpace(eh), "*.") {
			if domainEntriesOverlap(domain, eh) {
				return true
			}
			continue
		}
		if domainEntryMatches(domain, hostOf(eh)) {
			return true
		}
	}
	// IP 字面域名命中排除 CIDR/区间。
	if dv, ok := parseIPSegment(base); ok {
		for _, ex := range entryIntervals(excludedCIDRs, excludedHosts) {
			if dv.overlaps(ex) {
				return true
			}
		}
	}
	return false
}

// segmentExcludedOverlap IP 整段与排除名单重叠：排除 CIDR/区间、
// 排除主机 IP、排除域名里的 IP/CIDR 字面（M2 交叉排除）。
func segmentExcludedOverlap(seg ipInterval, excludedHosts, excludedDomains, excludedCIDRs []string) bool {
	for _, ex := range entryIntervals(excludedCIDRs, excludedHosts, excludedDomains) {
		if seg.overlaps(ex) {
			return true
		}
	}
	return false
}

// scopeAllowsTarget 目标范围判定（不含时间窗/紧急停止）：
// 整段/通配域名整段覆盖+排除零重叠；单主机走名单匹配
// （条目可为区间/通配形态）。
func scopeAllowsTarget(s Scope, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	// 通配域名 *.example.com：基域须被域名名单覆盖（或精确主机），
	// 且域内无排除子域/主机。
	if strings.HasPrefix(t, "*.") {
		// 第九轮 L1：通配目标须被条目集合整段覆盖——裸域条目
		// （基域在域内）或通配条目覆盖；精确主机条目是单主机，
		// 不授通配扫描。
		if normDomain(t[2:]) == "" ||
			domainExcludedOverlap(t, s.ExcludedHosts, s.ExcludedDomains, s.ExcludedCIDRs) {
			return false
		}
		for _, d := range s.Domains {
			if domainEntryCovers(d, t) {
				return true
			}
		}
		for _, h := range s.Hosts {
			if strings.HasPrefix(strings.TrimSpace(h), "*.") &&
				domainEntryCovers(h, t) {
				return true
			}
		}
		return false
	}
	host := hostOf(t)
	if iv, ok := parseIPSegment(host); ok && iv.lo.Compare(iv.hi) != 0 {
		allowed := entryIntervals(s.CIDRs, s.Hosts, s.Domains)
		excluded := entryIntervals(s.ExcludedCIDRs, s.ExcludedHosts, s.ExcludedDomains)
		return segmentCovered(iv, allowed, excluded)
	}
	if matchHostLists(host, s.ExcludedHosts, s.ExcludedDomains, s.ExcludedCIDRs) {
		return false
	}
	return matchHostLists(host, s.Hosts, s.Domains, s.CIDRs)
}

// subtractIntervals 区间减去排除区间集，返回剩余子区间
// （第八轮 Intersect 部分重叠：交集段被排除部分切掉、其余保留，
// 不再整段丢弃）。
func subtractIntervals(iv ipInterval, excluded []ipInterval) []ipInterval {
	parts := []ipInterval{iv}
	for _, ex := range excluded {
		if ex.lo.Is4() != iv.lo.Is4() {
			continue
		}
		var next []ipInterval
		one := big.NewInt(1)
		for _, p := range parts {
			if !p.overlaps(ex) {
				next = append(next, p)
				continue
			}
			if p.lo.Compare(ex.lo) < 0 {
				hi := intAddr(new(big.Int).Sub(addrInt(ex.lo), one), p.lo.Is4())
				next = append(next, ipInterval{p.lo, hi})
			}
			if ex.hi.Compare(p.hi) < 0 {
				lo := intAddr(new(big.Int).Add(addrInt(ex.hi), one), p.lo.Is4())
				next = append(next, ipInterval{lo, p.hi})
			}
		}
		parts = next
		if len(parts) == 0 {
			break
		}
	}
	return parts
}

// intersectIntervals 两区间交集（无重叠返回 false）。
func intersectIntervals(a, b ipInterval) (ipInterval, bool) {
	if !a.overlaps(b) {
		return ipInterval{}, false
	}
	lo, hi := a.lo, a.hi
	if b.lo.Compare(lo) > 0 {
		lo = b.lo
	}
	if b.hi.Compare(hi) < 0 {
		hi = b.hi
	}
	return ipInterval{lo, hi}, true
}

// segmentString 整段目标的规范字符串（提取去重/审批目标用）。
func segmentString(iv ipInterval) string {
	if iv.lo.Compare(iv.hi) == 0 {
		return iv.lo.String()
	}
	return iv.lo.String() + "-" + iv.hi.String()
}

// parseAddr 解析 IP 字面（IPv4-in-IPv6 归一为 IPv4）。
func parseAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				return netip.AddrFrom4([4]byte(ip4)), nil
			}
			return netip.AddrFrom16([16]byte(ip.To16())), nil
		}
		return netip.Addr{}, err
	}
	return a.Unmap(), nil
}
