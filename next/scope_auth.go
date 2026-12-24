// 授权模型补全（V4.0 7.1/7.3）：紧急停止注册表 + 执行并发/速率限流。
// 作者：火柴(huocai250)，参考 ARTEX 授权范围思路，AGPL-3.0。
package next

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// ErrEmergencyStop 紧急停止已触发，全部执行拒绝（V4.0 7.1/7.3）。
var ErrEmergencyStop = errors.New("next: 紧急停止已触发，拒绝执行")

var emergencyStops = struct {
	sync.RWMutex
	stopped map[string]bool
}{stopped: map[string]bool{}}

func (s Scope) stopID() string {
	if id := strings.TrimSpace(s.EmergencyStopID); id != "" {
		return id
	}
	if s.Subject != "" || s.Record != "" {
		return s.Subject + "|" + s.Record
	}
	return ""
}

// EmergencyStopped 静态开关或注册表命中即停。
func (s Scope) EmergencyStopped() bool {
	if s.EmergencyStop {
		return true
	}
	id := s.stopID()
	if id == "" {
		return false
	}
	emergencyStops.RLock()
	defer emergencyStops.RUnlock()
	return emergencyStops.stopped[id]
}

// StopEmergency 触发紧急停止（按 Scope 的 stopID）。返回实际使用的 ID。
func StopEmergency(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	emergencyStops.Lock()
	emergencyStops.stopped[id] = true
	emergencyStops.Unlock()
	return id
}

// ResumeEmergency 解除紧急停止（须经管理 API/人工确认后调用）。
func ResumeEmergency(id string) {
	emergencyStops.Lock()
	delete(emergencyStops.stopped, strings.TrimSpace(id))
	emergencyStops.Unlock()
}

// EmergencyStopStatus 查询某 ID 是否处于紧急停止。
func EmergencyStopStatus(id string) bool {
	emergencyStops.RLock()
	defer emergencyStops.RUnlock()
	return emergencyStops.stopped[strings.TrimSpace(id)]
}

// ExecLimiter 按 Scope 的并发/速率上限限流（工具与探测共用）。
// 零值上限用安全默认：并发 4、速率 10/s。Acquire 阻塞等待或 ctx 取消。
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
	conc := scope.MaxConcurrent
	if conc <= 0 {
		conc = 4
	}
	rate := scope.RatePerSec
	if rate <= 0 {
		rate = 10
	}
	l := &ExecLimiter{limit: conc,
		interval: time.Duration(float64(time.Second) / float64(rate))}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// Acquire 占用一个执行槽（并发+速率双门），返回释放函数。
func (l *ExecLimiter) Acquire(ctx context.Context) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	l.mu.Lock()
	now := time.Now()
	slot := l.nextSlot
	if slot.Before(now) {
		slot = now
	}
	l.nextSlot = slot.Add(l.interval)
	l.mu.Unlock()
	if d := time.Until(slot); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	l.mu.Lock()
	if l.cond == nil {
		l.cond = sync.NewCond(&l.mu)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			l.mu.Lock()
			l.cond.Broadcast()
			l.mu.Unlock()
		case <-done:
		}
	}()
	for l.inUse >= l.limit && ctx.Err() == nil {
		l.cond.Wait()
	}
	close(done)
	if ctx.Err() != nil {
		l.mu.Unlock()
		return nil, ctx.Err()
	}
	l.inUse++
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		l.inUse--
		l.cond.Broadcast()
		l.mu.Unlock()
	}, nil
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

// ScopeWithin 校验 child 是否为 parent（项目授权范围）的子集：
// 每个主机/域名/CIDR 条目都须被 parent 覆盖且不命中 parent 排除
// 名单；测试类型不得超出 parent 允许集、不得命中 parent 禁止集；
// 时间窗不得超出 parent 时间窗。任一越界返回带原因错误。
func ScopeWithin(child, parent Scope) error {
	covered := func(host string) bool {
		if matchHostLists(host, parent.ExcludedHosts, parent.ExcludedDomains, parent.ExcludedCIDRs) {
			return false
		}
		return matchHostLists(host, parent.Hosts, parent.Domains, parent.CIDRs)
	}
	for _, h := range child.Hosts {
		// 第九轮 L1：主机条目写通配 "*.example.com" 按域名
		// 条目集合判定覆盖+排除重叠。
		if strings.HasPrefix(strings.TrimSpace(h), "*.") {
			ok := false
			for _, pd := range parent.Domains {
				if domainEntryCovers(pd, h) {
					ok = true
				}
			}
			for _, ph := range parent.Hosts {
				if strings.HasPrefix(strings.TrimSpace(ph), "*.") &&
					domainEntryCovers(ph, h) {
					ok = true
				}
			}
			if domainExcludedOverlap(h, parent.ExcludedHosts,
				parent.ExcludedDomains, parent.ExcludedCIDRs) {
				ok = false
			}
			if !ok {
				return fmt.Errorf("%w: 主机通配 %s 超出项目授权范围（含排除重叠）", ErrOutOfScope, h)
			}
			continue
		}
		// 第七轮 H1/M2：主机条目写成 CIDR/区间/通配整段时，
		// 整段须被 parent 覆盖且与排除零重叠（含交叉排除）。
		if iv, ok := parseIPSegment(hostOf(h)); ok && iv.lo.Compare(iv.hi) != 0 {
			allowed := entryIntervals(parent.CIDRs, parent.Hosts, parent.Domains)
			if !segmentCovered(iv, allowed,
				entryIntervals(parent.ExcludedCIDRs, parent.ExcludedHosts, parent.ExcludedDomains)) {
				return fmt.Errorf("%w: 主机段 %s 超出项目授权范围（含排除重叠）", ErrOutOfScope, h)
			}
			continue
		}
		if !covered(hostOf(h)) {
			return fmt.Errorf("%w: 主机 %s 超出项目授权范围", ErrOutOfScope, h)
		}
	}
	for _, d := range child.Domains {
		// 第九轮 L1：通配/裸域集合覆盖判定（domainEntryCovers）；
		// 父精确主机条目是单主机，不覆盖子域名条目集合。
		ok := false
		for _, pd := range parent.Domains {
			if domainEntryCovers(pd, d) {
				ok = true
			}
		}
		for _, ph := range parent.Hosts {
			if strings.HasPrefix(strings.TrimSpace(ph), "*.") &&
				domainEntryCovers(ph, d) {
				ok = true
			}
		}
		// 第六轮低3+第七轮 M2：排除重叠与交叉排除——child 域名
		// 包含 parent 排除子域/主机、IP 字面域名命中排除 CIDR，
		// 任一重叠即越界（domainExcludedOverlap 统一口径）。
		if domainExcludedOverlap(d, parent.ExcludedHosts, parent.ExcludedDomains, parent.ExcludedCIDRs) {
			ok = false
		}
		if !ok {
			return fmt.Errorf("%w: 域名 %s 超出项目授权范围（含排除重叠）", ErrOutOfScope, d)
		}
	}
	for _, c := range child.CIDRs {
		_, childNet, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			// 第七轮 H1：CIDR 名单内可写区间/通配整段形态。
			if seg, segOK := parseIPSegment(strings.TrimSpace(c)); segOK {
				if !segmentCovered(seg,
					entryIntervals(parent.CIDRs, parent.Hosts, parent.Domains),
					entryIntervals(parent.ExcludedCIDRs, parent.ExcludedHosts, parent.ExcludedDomains)) {
					return fmt.Errorf("%w: CIDR %s 超出项目授权范围（含排除重叠）", ErrOutOfScope, c)
				}
				continue
			}
			return fmt.Errorf("%w: CIDR %s 无效", ErrOutOfScope, c)
		}
		// 第七轮 H1/M2：整段覆盖（parent 条目可为 CIDR/区间/
		// 通配并集）+ 交叉排除（排除 CIDR/主机 IP/域名内 IP
		// 字面任一重叠即越界），segmentCovered 统一口径。
		seg, segOK := parseIPSegment(strings.TrimSpace(c))
		ok := segOK && segmentCovered(seg,
			entryIntervals(parent.CIDRs, parent.Hosts, parent.Domains),
			entryIntervals(parent.ExcludedCIDRs, parent.ExcludedHosts, parent.ExcludedDomains))
		if !ok && childNet.IP != nil {
			// /32、/128 单 IP 网段可被 parent 主机/域名条目覆盖
			// （排除重叠已在 segmentCovered 内判定，单 IP 段
			// 同样受其约束，此处仅补域名覆盖形态）。
			ones, bits := childNet.Mask.Size()
			if ones == bits && covered(childNet.IP.String()) &&
				!segmentExcludedOverlap(seg, parent.ExcludedHosts, parent.ExcludedDomains, parent.ExcludedCIDRs) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("%w: CIDR %s 超出项目授权范围（含排除重叠）", ErrOutOfScope, c)
		}
	}
	if len(parent.AllowedTestTypes) > 0 {
		for _, tt := range child.AllowedTestTypes {
			if !parent.AllowsTestType(tt) {
				return fmt.Errorf("%w: 测试类型 %s 超出项目授权", ErrOutOfScope, tt)
			}
		}
	}
	for _, tt := range child.AllowedTestTypes {
		for _, f := range parent.ForbiddenTestTypes {
			if strings.EqualFold(tt, f) {
				return fmt.Errorf("%w: 测试类型 %s 为项目禁止类型", ErrOutOfScope, tt)
			}
		}
	}
	if !parent.WindowStart.IsZero() && !child.WindowStart.IsZero() &&
		child.WindowStart.Before(parent.WindowStart) {
		return fmt.Errorf("%w: 任务时间窗早于项目授权窗", ErrOutOfScope)
	}
	if !parent.WindowEnd.IsZero() && !child.WindowEnd.IsZero() &&
		child.WindowEnd.After(parent.WindowEnd) {
		return fmt.Errorf("%w: 任务时间窗晚于项目授权窗", ErrOutOfScope)
	}
	if err := child.ValidateRiskFields(); err != nil {
		return err
	}
	// 第八轮 H3：parent 风险字段同样校验，项目上限写 NONE/无效
	// 时 fail-closed 报错，不按未设上限放行子任务。
	if err := parent.ValidateRiskFields(); err != nil {
		return err
	}
	if pMax, ok := parent.MaxRisk(); ok {
		if cMax, cOk := child.MaxRisk(); !cOk || cMax > pMax {
			return fmt.Errorf("%w: 任务操作风险上限超出项目授权 %s", ErrOutOfScope, pMax)
		}
	}
	if child.ApprovalThreshold() > parent.ApprovalThreshold() {
		return fmt.Errorf("%w: 任务审批门槛宽于项目审批规则", ErrOutOfScope)
	}
	return nil
}

// MergeProjectConstraints 把项目级约束并入任务 Scope：排除/禁止
// 名单取并集，允许测试类型/时间窗/并发/速率取更严者，主体/记录
// 以项目为准。任务只能收窄、不能放宽项目授权。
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
	if parent.EmergencyStop {
		child.EmergencyStop = true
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
// 取并集，测试类型/时间窗/风险/审批/并发/速率取更严者，紧急
// 停止任一触发即停。任一为空或无共同允许条目时结果 Empty，
// 调用方必须拒绝执行。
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
	out.EmergencyStop = a.EmergencyStop || b.EmergencyStop ||
		a.EmergencyStopped() || b.EmergencyStopped()
	out.Subject = b.Subject
	if out.Subject == "" {
		out.Subject = a.Subject
	}
	out.Record = b.Record
	if out.Record == "" {
		out.Record = a.Record
	}
	out.EmergencyStopID = b.EmergencyStopID
	if out.EmergencyStopID == "" {
		out.EmergencyStopID = a.EmergencyStopID
	}
	return out
}
