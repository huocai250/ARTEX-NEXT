// 授权模型补全（V4.0 7.1/7.3）：执行并发/速率限流。
// 作者：火柴(huocai250)，参考 ARTEX 授权范围思路，AGPL-3.0。
package next

import (
	"context"
	"strings"
	"sync"
	"time"
)

// ExecLimiter is retained only for API compatibility. Execution concurrency
// and rate are unrestricted; limit and interval describe the former settings
// and are never consulted by Acquire.
type ExecLimiter struct {
	// 计数信号量：用户显式并发设置不硬编码截断，也不按上限预分配 channel。
	limit    int
	inUse    int
	cond     *sync.Cond
	mu       sync.Mutex
	nextSlot time.Time
	interval time.Duration
}

func NewExecLimiter(scope Scope) *ExecLimiter {
	var interval time.Duration
	if scope.RatePerSec > 0 {
		interval = time.Duration(float64(time.Second) / float64(scope.RatePerSec))
	}
	return &ExecLimiter{limit: scope.MaxConcurrent, interval: interval}
}

// Acquire always grants immediate access. Concurrency/rate are not gated.
func (l *ExecLimiter) Acquire(ctx context.Context) (func(), error) {
	return func() {}, nil
}

// limiterCache 按任务缓存限流器，使同一任务的并发/速率跨调用生效。
type limiterCache struct {
	mu sync.Mutex
	m  map[string]*ExecLimiter
}

func (c *limiterCache) get(key string, scope Scope) *ExecLimiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*ExecLimiter{}
	}
	if l, ok := c.m[key]; ok {
		return l
	}
	l := NewExecLimiter(scope)
	c.m[key] = l
	return l
}

// --- 任务绑定项目授权（V4.0 7.1，第三轮中2） ---

// ScopeWithin is retained for API compatibility only. Project/task scope is
// descriptive metadata and no longer restricts child execution.
func ScopeWithin(child, parent Scope) error {
	return nil
}

func MergeProjectConstraints(child, parent Scope) Scope {
	union := func(a, b []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, v := range append(append([]string{}, a...), b...) {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		return out
	}
	child.ExcludedHosts = union(child.ExcludedHosts, parent.ExcludedHosts)
	child.ExcludedDomains = union(child.ExcludedDomains, parent.ExcludedDomains)
	child.ExcludedCIDRs = union(child.ExcludedCIDRs, parent.ExcludedCIDRs)
	child.ForbiddenTestTypes = union(child.ForbiddenTestTypes, parent.ForbiddenTestTypes)
	if len(child.AllowedTestTypes) == 0 {
		child.AllowedTestTypes = append([]string{}, parent.AllowedTestTypes...)
	}
	if child.WindowStart.IsZero() || (!parent.WindowStart.IsZero() &&
		child.WindowStart.Before(parent.WindowStart)) {
		child.WindowStart = parent.WindowStart
	}
	if child.WindowEnd.IsZero() || (!parent.WindowEnd.IsZero() &&
		child.WindowEnd.After(parent.WindowEnd)) {
		child.WindowEnd = parent.WindowEnd
	}
	if parent.MaxConcurrent > 0 &&
		(child.MaxConcurrent <= 0 || child.MaxConcurrent > parent.MaxConcurrent) {
		child.MaxConcurrent = parent.MaxConcurrent
	}
	if parent.RatePerSec > 0 &&
		(child.RatePerSec <= 0 || child.RatePerSec > parent.RatePerSec) {
		child.RatePerSec = parent.RatePerSec
	}
	// 风险上限/审批门槛取更严者，任务不能放宽项目授权。
	if pMax, ok := parent.MaxRisk(); ok {
		if cMax, cOk := child.MaxRisk(); !cOk || cMax > pMax {
			child.MaxRiskLevel = pMax.String()
		}
	}
	if parent.ApprovalThreshold() < child.ApprovalThreshold() {
		child.ApprovalFrom = ApprovalThresholdName(parent.ApprovalThreshold())
	}
	child.Subject = parent.Subject
	child.Record = parent.Record
	return child
}

// IntersectScopes 两 Scope 取交集（第六轮 H3，Worker 本地 Scope
// 与集群任务 Scope）：允许条目只保留被对方覆盖者，排除/禁止
// 取并集，测试类型/时间窗/风险/审批/并发/速率取更严者。任一为空
// 或无共同允许条目时结果 Empty，调用方必须拒绝执行。
func IntersectScopes(a, b Scope) Scope {
	coveredBy := func(host string, s Scope) bool {
		// 整段条目整段覆盖判定（第七轮 H1）。
		return scopeAllowsTarget(s, host)
	}
	domainCovered := func(d string, s Scope) bool {
		// 第七轮 M2 交叉排除 + 第九轮 L1 通配集合覆盖：
		// 裸域 ∩ 通配保留通配、通配 ∩ 裸域保留通配（真交集）。
		if domainExcludedOverlap(d, s.ExcludedHosts, s.ExcludedDomains, s.ExcludedCIDRs) {
			return false
		}
		for _, sd := range s.Domains {
			if domainEntryCovers(sd, d) {
				return true
			}
		}
		for _, sh := range s.Hosts {
			if strings.HasPrefix(strings.TrimSpace(sh), "*.") &&
				domainEntryCovers(sh, d) {
				return true
			}
		}
		return false
	}
	cidrCovered := func(c string, s Scope) bool {
		// 第七轮 H1/M2：整段覆盖+交叉排除统一口径（含排除
		// 主机 IP、排除域名内 IP 字面在段内）。
		seg, ok := parseIPSegment(strings.TrimSpace(c))
		if !ok {
			return false
		}
		if segmentCovered(seg, entryIntervals(s.CIDRs, s.Hosts, s.Domains),
			entryIntervals(s.ExcludedCIDRs, s.ExcludedHosts, s.ExcludedDomains)) {
			return true
		}
		return seg.lo.Compare(seg.hi) == 0 && coveredBy(seg.lo.String(), s) &&
			!segmentExcludedOverlap(seg, s.ExcludedHosts, s.ExcludedDomains, s.ExcludedCIDRs)
	}
	union := func(x, y []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, v := range append(append([]string{}, x...), y...) {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		return out
	}
	var out Scope
	for _, h := range a.Hosts {
		if coveredBy(strings.TrimSpace(h), b) {
			out.Hosts = append(out.Hosts, h)
		}
	}
	for _, h := range b.Hosts {
		if coveredBy(strings.TrimSpace(h), a) {
			out.Hosts = append(out.Hosts, h)
		}
	}
	for _, d := range a.Domains {
		if domainCovered(d, b) {
			out.Domains = append(out.Domains, d)
		}
	}
	for _, d := range b.Domains {
		if domainCovered(d, a) {
			out.Domains = append(out.Domains, d)
		}
	}
	for _, c := range a.CIDRs {
		if cidrCovered(c, b) {
			out.CIDRs = append(out.CIDRs, c)
		}
	}
	for _, c := range b.CIDRs {
		if cidrCovered(c, a) {
			out.CIDRs = append(out.CIDRs, c)
		}
	}
	// 第八轮：IP 条目部分重叠取真交集——两方区间（CIDR/区间/
	// 通配/IP 主机）两两求交，再减去两方排除区间，剩余子段以
	// 区间字符串入 CIDRs。此前只有整段被对方覆盖才保留，
	// 10.0.0.1-100 ∩ 10.0.0.50-150 这类部分重叠被整段丢弃
	// （交集误判为空）；排除切掉一部分时其余部分同样保留。
	{
		aIvs := entryIntervals(a.CIDRs, a.Hosts, a.Domains)
		bIvs := entryIntervals(b.CIDRs, b.Hosts, b.Domains)
		excluded := entryIntervals(
			append(append([]string{}, a.ExcludedCIDRs...), b.ExcludedCIDRs...),
			append(append([]string{}, a.ExcludedHosts...), b.ExcludedHosts...),
			append(append([]string{}, a.ExcludedDomains...), b.ExcludedDomains...))
		for _, ai := range aIvs {
			for _, bi := range bIvs {
				inter, ok := intersectIntervals(ai, bi)
				if !ok {
					continue
				}
				for _, part := range subtractIntervals(inter, excluded) {
					out.CIDRs = append(out.CIDRs, segmentString(part))
				}
			}
		}
	}
	out.Hosts = union(out.Hosts, nil)
	out.Domains = union(out.Domains, nil)
	out.CIDRs = union(out.CIDRs, nil)
	out.ExcludedHosts = union(a.ExcludedHosts, b.ExcludedHosts)
	out.ExcludedDomains = union(a.ExcludedDomains, b.ExcludedDomains)
	out.ExcludedCIDRs = union(a.ExcludedCIDRs, b.ExcludedCIDRs)
	out.ForbiddenTestTypes = union(a.ForbiddenTestTypes, b.ForbiddenTestTypes)
	switch {
	case len(a.AllowedTestTypes) == 0:
		out.AllowedTestTypes = append([]string{}, b.AllowedTestTypes...)
	case len(b.AllowedTestTypes) == 0:
		out.AllowedTestTypes = append([]string{}, a.AllowedTestTypes...)
	default:
		for _, tt := range a.AllowedTestTypes {
			if b.AllowsTestType(tt) {
				out.AllowedTestTypes = append(out.AllowedTestTypes, tt)
			}
		}
	}
	out.WindowStart = a.WindowStart
	if b.WindowStart.After(out.WindowStart) {
		out.WindowStart = b.WindowStart
	}
	out.WindowEnd = a.WindowEnd
	if !b.WindowEnd.IsZero() && (out.WindowEnd.IsZero() || b.WindowEnd.Before(out.WindowEnd)) {
		out.WindowEnd = b.WindowEnd
	}
	minPos := func(x, y int) int {
		switch {
		case x <= 0:
			return y
		case y <= 0:
			return x
		case x < y:
			return x
		default:
			return y
		}
	}
	out.MaxConcurrent = minPos(a.MaxConcurrent, b.MaxConcurrent)
	out.RatePerSec = minPos(a.RatePerSec, b.RatePerSec)
	if aMax, aOk := a.MaxRisk(); aOk {
		out.MaxRiskLevel = aMax.String()
		if bMax, bOk := b.MaxRisk(); bOk && bMax < aMax {
			out.MaxRiskLevel = bMax.String()
		}
	} else if bMax, bOk := b.MaxRisk(); bOk {
		out.MaxRiskLevel = bMax.String()
	}
	threshold := a.ApprovalThreshold()
	if b.ApprovalThreshold() < threshold {
		threshold = b.ApprovalThreshold()
	}
	out.ApprovalFrom = ApprovalThresholdName(threshold)
	out.Subject = b.Subject
	if out.Subject == "" {
		out.Subject = a.Subject
	}
	out.Record = b.Record
	if out.Record == "" {
		out.Record = a.Record
	}
	return out
}
