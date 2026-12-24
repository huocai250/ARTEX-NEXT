// 内网安全评估（Phase 6）。作者：火柴(huocai250)
// 参考项目：artex-Intranet-Extended-Edition（honeydetect/recon/session/tunnel 思路）；
// 本实现按 V4.0 第六章重写：资产发现模型、拓扑、域识别、权限关系、攻击路径、
// 凭据暴露审计、蜜罐识别。红线：只分析不执行——不做真实横向移动/隧道/凭据收集，
// 凭据只记录暴露位置与账户引用、绝不收集存储明文；探测为可注入接口默认零网络请求；
// session/tunnel 后置授权门控（本阶段不实现执行）；范围校验执行层，空 Scope 全拒。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ServiceInfo 主机服务（SMB/SSH/RDP/WinRM/LDAP/Kerberos/数据库等，V4.0 §6.1）。
type ServiceInfo struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Banner  string `json:"banner,omitempty"`
}

// HostAsset 内网主机资产。Evidence 必填（发现来源记录 ID）。
type HostAsset struct {
	ID       string            `json:"id"`
	IP       string            `json:"ip,omitempty"`
	Hostname string            `json:"hostname,omitempty"`
	OS       string            `json:"os,omitempty"`
	Segment  string            `json:"segment,omitempty"` // 网段标识
	Domain   string            `json:"domain,omitempty"`
	Role     string            `json:"role,omitempty"` // dc/server/workstation/network-device/unknown
	Services []ServiceInfo     `json:"services,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
	Evidence string            `json:"evidence"`
}

// Identity 域身份：用户/组/计算机/服务账户（V4.0 §6.3）。
type Identity struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // user/group/computer/service-account
	Domain     string   `json:"domain,omitempty"`
	Privileges []string `json:"privileges,omitempty"`
	Evidence   string   `json:"evidence"`
}

// Relation 关系边：reachable/member/admin-on/trust/share-access/delegates/service-auth。
type Relation struct {
	From       string     `json:"from"`
	To         string     `json:"to"`
	Kind       string     `json:"kind"`
	Evidence   string     `json:"evidence"`
	Confidence Confidence `json:"confidence,omitempty"`
}

// CredExposure 凭据暴露记录：只记位置/类型/账户引用，禁止明文（V4.0 §6.5）。
type CredExposure struct {
	ID         string `json:"id"`
	HostID     string `json:"host_id,omitempty"`
	Location   string `json:"location"`    // 文件/配置/服务位置描述，不得含明文
	Kind       string `json:"kind"`        // hardcoded/config/token/weak-policy/default-cred/reuse/service-account
	AccountRef string `json:"account_ref"` // 账户引用（身份 ID/名称），非口令
	Severity   string `json:"severity,omitempty"`
	Evidence   string `json:"evidence"`
}

// IntranetInput 一轮内网评估输入（来自已授权发现/导入，不在本包内扫描）。
type IntranetInput struct {
	Hosts        []HostAsset    `json:"hosts"`
	Identities   []Identity     `json:"identities,omitempty"`
	Relations    []Relation     `json:"relations,omitempty"`
	Exposures    []CredExposure `json:"exposures,omitempty"`
	EntryHostIDs []string       `json:"entry_host_ids,omitempty"` // 已控/入口主机（路径分析起点）
}

// TopoNode/TopoEdge 拓扑图（V4.0 §6.2：节点/类型/属性/方向/证据/可信度/更新时间）。
type TopoNode struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"` // host/segment/domain/identity
	Label     string            `json:"label"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	Critical  bool              `json:"critical,omitempty"`
	Exposure  string            `json:"exposure,omitempty"` // high/medium/low
	UpdatedAt time.Time         `json:"updated_at"`
}
type TopoEdge struct {
	From       string     `json:"from"`
	To         string     `json:"to"`
	Kind       string     `json:"kind"`
	Evidence   string     `json:"evidence"`
	Confidence Confidence `json:"confidence"`
}

// DomainInfo 域识别结果（V4.0 §6.3）。
type DomainInfo struct {
	Name          string   `json:"name"`
	Controllers   []string `json:"controllers,omitempty"`
	Trusts        []string `json:"trusts,omitempty"`
	IdentityCount int      `json:"identity_count"`
	Evidence      []string `json:"evidence,omitempty"`
}

// PrivRisk 权限风险：过度授权/高权限暴露/委派/服务账户（V4.0 §6.3）。
type PrivRisk struct {
	IdentityID string `json:"identity_id"`
	Kind       string `json:"kind"` // over-privileged/high-priv-exposed/delegation/service-account
	Detail     string `json:"detail"`
	Severity   string `json:"severity"`
	Evidence   string `json:"evidence"`
}

// PathKind 路径可信层级（V4.0 §6.4 强制区分，分析层最高只到 confirmed-config）。
type PathKind string

const (
	PathTheoretical     PathKind = "theoretical"      // 证据推演
	PathConfirmedConfig PathKind = "confirmed-config" // 配置/权限关系确认
	PathControlled      PathKind = "controlled-verified"
	PathVerified        PathKind = "verified"
)

// AttackPath 横向移动路径分析结果：只分析，生成待审批建议，不执行。
type AttackPath struct {
	ID          string   `json:"id"`
	Steps       []string `json:"steps"` // 节点 ID 链
	Target      string   `json:"target"`
	Kind        PathKind `json:"kind"`
	Risk        string   `json:"risk"`
	Feasibility string   `json:"feasibility"` // high/medium/low
	Evidence    []string `json:"evidence"`
	Suggestion  string   `json:"suggestion"` // 待审批受控验证建议
	Status      string   `json:"status"`     // WAITING_APPROVAL
}

// CredFinding 凭据审计发现 + 修复建议（无明文）。
type CredFinding struct {
	ExposureID  string `json:"exposure_id"`
	HostID      string `json:"host_id,omitempty"`
	Location    string `json:"location,omitempty"`
	AccountRef  string `json:"account_ref,omitempty"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
	Evidence    string `json:"evidence"`
}

// HoneypotSuspect 蜜罐/诱饵识别（参考内网版 honeydetect 思路重写为启发式）。
type HoneypotSuspect struct {
	HostID  string   `json:"host_id"`
	Score   int      `json:"score"` // 0-100
	Signals []string `json:"signals"`
}

// IntranetResult 一轮评估结果。
type IntranetResult struct {
	Nodes     []TopoNode        `json:"nodes"`
	Edges     []TopoEdge        `json:"edges"`
	Domains   []DomainInfo      `json:"domains,omitempty"`
	PrivRisks []PrivRisk        `json:"priv_risks,omitempty"`
	Paths     []AttackPath      `json:"paths,omitempty"`
	Cred      []CredFinding     `json:"cred_findings,omitempty"`
	Honeypots []HoneypotSuspect `json:"honeypots,omitempty"`
	Rejected  []string          `json:"rejected,omitempty"`
	Summary   string            `json:"summary,omitempty"` // LLM 摘要（降级时为空，不编造）
	Degraded  bool              `json:"degraded,omitempty"`
}

// IntranetStore 持久化接口（见 migrations/0005）。
type IntranetStore interface {
	SaveIntranet(ctx context.Context, taskID string, res *IntranetResult) error
}

// Intranet 内网评估器。Discover 为可注入发现接口，默认 nil=零网络请求，只分析输入。
type Intranet struct {
	Discover   func(ctx context.Context, task *Task) ([]HostAsset, error)
	discoverMu sync.RWMutex // 六项开关 UI（第九轮 M2 五项默认开）：发现运行时切换
	Store      IntranetStore
	Quota      QuotaStore
	QuotaLimit int
	MaxHosts   int    // 默认 1000
	LLM        Client // 可空：配置后用 intranet.md 模板生成摘要
	Model      string
	Prompts    *PromptManager
	Logger     *Logger
}

// SetDiscover 发现运行时开关（六项开关之一（默认开））：nil=关。
func (in *Intranet) SetDiscover(fn func(ctx context.Context, task *Task) ([]HostAsset, error)) {
	in.discoverMu.Lock()
	in.Discover = fn
	in.discoverMu.Unlock()
}

// GetDiscover 读当前发现实现（nil=关）。
func (in *Intranet) GetDiscover() func(ctx context.Context, task *Task) ([]HostAsset, error) {
	in.discoverMu.RLock()
	defer in.discoverMu.RUnlock()
	return in.Discover
}

var secretMarkers = []string{"password=", "passwd=", "pwd=", "secret=", "token=", "-----begin"}

// Assess 执行完整分析链：范围/证据校验→拓扑→域→权限→路径→凭据审计→蜜罐识别→落库。
func (in *Intranet) Assess(ctx context.Context, task *Task, input IntranetInput) (*IntranetResult, error) {
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if discover := in.GetDiscover(); discover != nil && len(input.Hosts) == 0 {
		hosts, err := discover(ctx, task)
		if err != nil {
			return nil, err
		}
		input.Hosts = hosts
	}
	max := in.MaxHosts
	if max <= 0 {
		max = 1000
	}
	if len(input.Hosts) > max {
		return nil, fmt.Errorf("next: 主机数 %d 超上限 %d", len(input.Hosts), max)
	}
	// 执行层校验：证据必填、主机在范围内、凭据记录不含明文标记。
	hostByID := map[string]HostAsset{}
	for _, h := range input.Hosts {
		if h.ID == "" || h.Evidence == "" {
			return nil, fmt.Errorf("next: 主机 %q 缺 ID/证据，拒绝", h.Hostname)
		}
		target := h.IP
		if target == "" {
			target = h.Hostname
		}
		if target == "" || !task.Scope.Allows(target) {
			return nil, fmt.Errorf("%w: 主机 %s -> %s", ErrOutOfScope, h.ID, target)
		}
		hostByID[h.ID] = h
	}
	for _, idn := range input.Identities {
		if idn.ID == "" || idn.Evidence == "" {
			return nil, fmt.Errorf("next: 身份 %q 缺 ID/证据，拒绝", idn.Name)
		}
	}
	for _, e := range input.Exposures {
		if e.ID == "" || e.Evidence == "" {
			return nil, fmt.Errorf("next: 凭据暴露 %q 缺 ID/证据，拒绝", e.ID)
		}
		low := strings.ToLower(e.Location + " " + e.AccountRef)
		for _, m := range secretMarkers {
			if strings.Contains(low, m) {
				return nil, fmt.Errorf("next: 凭据暴露 %s 疑似含明文，拒绝记录（只记位置与账户引用）", e.ID)
			}
		}
	}
	if in.Quota != nil && in.QuotaLimit > 0 {
		if _, err := in.Quota.Consume(ctx, task.ID, AgentIntranet, in.QuotaLimit); err != nil {
			return nil, err
		}
	}

	res := &IntranetResult{}
	now := time.Now()
	// 拓扑：主机/网段/域/身份节点 + 关系边。
	segments := map[string]bool{}
	for _, h := range input.Hosts {
		label := h.Hostname
		if label == "" {
			label = h.IP
		}
		exp := "low"
		if len(h.Services) >= 8 {
			exp = "high"
		} else if len(h.Services) >= 4 {
			exp = "medium"
		}
		res.Nodes = append(res.Nodes, TopoNode{ID: h.ID, Kind: "host", Label: label,
			Attrs:    map[string]string{"ip": h.IP, "os": h.OS, "role": h.Role, "segment": h.Segment, "domain": h.Domain},
			Critical: h.Role == "dc" || h.Role == "server", Exposure: exp, UpdatedAt: now})
		if h.Segment != "" && !segments[h.Segment] {
			segments[h.Segment] = true
			res.Nodes = append(res.Nodes, TopoNode{ID: "segment:" + h.Segment, Kind: "segment", Label: h.Segment, UpdatedAt: now})
		}
		if h.Segment != "" {
			res.Edges = append(res.Edges, TopoEdge{From: h.ID, To: "segment:" + h.Segment, Kind: "in-segment", Evidence: h.Evidence, Confidence: ConfConfirmed})
		}
	}
	// 域节点 + 主机归属边（拓扑 domain 节点）。
	domNodes, domEdges := DomainNodes(input.Hosts)
	res.Nodes = append(res.Nodes, domNodes...)
	res.Edges = append(res.Edges, domEdges...)
	for _, idn := range input.Identities {
		res.Nodes = append(res.Nodes, TopoNode{ID: idn.ID, Kind: "identity", Label: idn.Name,
			Attrs: map[string]string{"kind": idn.Kind, "domain": idn.Domain}, UpdatedAt: now})
	}
	nodeOK := map[string]bool{}
	for _, n := range res.Nodes {
		nodeOK[n.ID] = true
	}
	for _, r := range input.Relations {
		if r.Evidence == "" || !nodeOK[r.From] || !nodeOK[r.To] {
			res.Rejected = append(res.Rejected, fmt.Sprintf("关系 %s->%s 缺证据或节点不存在", r.From, r.To))
			continue
		}
		conf := r.Confidence
		if conf == "" {
			conf = ConfSuspected
		}
		res.Edges = append(res.Edges, TopoEdge{From: r.From, To: r.To, Kind: r.Kind, Evidence: r.Evidence, Confidence: conf})
	}
	// 域识别。
	domMap := map[string]*DomainInfo{}
	getDom := func(name string) *DomainInfo {
		if domMap[name] == nil {
			domMap[name] = &DomainInfo{Name: name}
		}
		return domMap[name]
	}
	for _, h := range input.Hosts {
		if h.Domain == "" {
			continue
		}
		d := getDom(h.Domain)
		if h.Role == "dc" {
			d.Controllers = append(d.Controllers, h.ID)
			d.Evidence = append(d.Evidence, h.Evidence)
		}
	}
	for _, idn := range input.Identities {
		if idn.Domain != "" {
			getDom(idn.Domain).IdentityCount++
		}
	}
	for _, e := range res.Edges {
		if e.Kind == "trust" {
			if h, ok := hostByID[e.From]; ok && h.Domain != "" {
				getDom(h.Domain).Trusts = append(getDom(h.Domain).Trusts, e.To)
			}
		}
	}
	for _, d := range domMap {
		res.Domains = append(res.Domains, *d)
	}
	sort.Slice(res.Domains, func(i, j int) bool { return res.Domains[i].Name < res.Domains[j].Name })
	// 权限风险。
	highPriv := map[string]bool{"domain-admin": true, "enterprise-admin": true, "schema-admin": true, "local-admin": true, "backup-operator": true}
	for _, idn := range input.Identities {
		hp := []string{}
		for _, p := range idn.Privileges {
			if highPriv[strings.ToLower(p)] {
				hp = append(hp, p)
			}
		}
		if len(hp) > 0 && idn.Kind == "user" {
			res.PrivRisks = append(res.PrivRisks, PrivRisk{IdentityID: idn.ID, Kind: "over-privileged",
				Detail: "普通用户持有高权限: " + strings.Join(hp, ","), Severity: "high", Evidence: idn.Evidence})
		}
		if len(hp) > 0 && idn.Kind == "service-account" {
			res.PrivRisks = append(res.PrivRisks, PrivRisk{IdentityID: idn.ID, Kind: "service-account",
				Detail: "服务账户持有高权限: " + strings.Join(hp, ","), Severity: "high", Evidence: idn.Evidence})
		}
	}
	for _, e := range res.Edges {
		if e.Kind == "delegates" {
			res.PrivRisks = append(res.PrivRisks, PrivRisk{IdentityID: e.From, Kind: "delegation",
				Detail: "委派配置指向 " + e.To + "，需审计约束委派范围", Severity: "medium", Evidence: e.Evidence})
		}
	}
	// 权限继承推导（6.3）：member 边 identity->group 传递继承组权限，
	// admin-on 边 identity->host 推导 local-admin。继承来的高权限同样报风险。
	{
		idnByID := map[string]Identity{}
		for _, idn := range input.Identities {
			idnByID[idn.ID] = idn
		}
		memberOf := map[string][]TopoEdge{}
		for _, e := range res.Edges {
			if e.Kind == "member" {
				memberOf[e.From] = append(memberOf[e.From], e)
			}
		}
		effective := func(id string) map[string]string {
			// privilege -> evidence
			out := map[string]string{}
			visited := map[string]bool{}
			var walk func(cur string)
			walk = func(cur string) {
				if visited[cur] {
					return
				}
				visited[cur] = true
				if idn, ok := idnByID[cur]; ok {
					for _, priv := range idn.Privileges {
						if _, exists := out[strings.ToLower(priv)]; !exists {
							out[strings.ToLower(priv)] = idn.Evidence
						}
					}
				}
				for _, e := range memberOf[cur] {
					walk(e.To)
				}
			}
			walk(id)
			return out
		}
		for _, idn := range input.Identities {
			own := map[string]bool{}
			for _, priv := range idn.Privileges {
				own[strings.ToLower(priv)] = true
			}
			for priv, ev := range effective(idn.ID) {
				if highPriv[priv] && !own[priv] {
					res.PrivRisks = append(res.PrivRisks, PrivRisk{
						IdentityID: idn.ID, Kind: "inherited-privilege",
						Detail:   "经组成员关系继承高权限: " + priv,
						Severity: "high", Evidence: ev,
					})
				}
			}
		}
		for _, e := range res.Edges {
			if e.Kind == "admin-on" {
				if _, isIDN := idnByID[e.From]; isIDN {
					res.PrivRisks = append(res.PrivRisks, PrivRisk{
						IdentityID: e.From, Kind: "local-admin",
						Detail:   "对主机 " + e.To + " 有管理员权限（权限关系确认）",
						Severity: "medium", Evidence: e.Evidence,
					})
				}
			}
		}
	}
	// 凭据复用入路径（6.4）：同一账户引用暴露于多台主机时，在主机间
	// 生成 cred-reuse 边参与路径分析（推演层级，证据锚定暴露记录）。
	{
		byAccount := map[string][]CredExposure{}
		for _, e := range input.Exposures {
			if e.AccountRef != "" && e.HostID != "" {
				byAccount[e.AccountRef] = append(byAccount[e.AccountRef], e)
			}
		}
		for account, list := range byAccount {
			hosts := map[string]bool{}
			for _, e := range list {
				hosts[e.HostID] = true
			}
			if len(hosts) < 2 {
				continue
			}
			res.Cred = append(res.Cred, CredFinding{
				ExposureID: list[0].ID, HostID: list[0].HostID, AccountRef: account,
				Kind: "reuse", Severity: "high",
				Detail:      fmt.Sprintf("账户引用 %s 在 %d 台主机复用暴露", account, len(hosts)),
				Remediation: "逐主机唯一凭据，启用 LAPS 类方案并轮换",
				Evidence:    list[0].Evidence,
			})
			for _, a := range list {
				for _, b := range list {
					if a.HostID != b.HostID {
						res.Edges = append(res.Edges, TopoEdge{
							From: a.HostID, To: b.HostID, Kind: "cred-reuse",
							Evidence: b.Evidence, Confidence: ConfSuspected,
						})
					}
				}
			}
		}
	}
	// 攻击路径：BFS（reachable/admin-on/share-access/service-auth/trust/cred-reuse），终点关键资产。
	adj := map[string][]TopoEdge{}
	for _, e := range res.Edges {
		switch e.Kind {
		case "reachable", "admin-on", "share-access", "service-auth", "trust", "member", "cred-reuse":
			adj[e.From] = append(adj[e.From], e)
		}
	}
	critical := map[string]bool{}
	for _, n := range res.Nodes {
		if n.Critical {
			critical[n.ID] = true
		}
	}
	entries := input.EntryHostIDs
	if len(entries) == 0 {
		for _, h := range input.Hosts {
			if h.Role == "workstation" {
				entries = append(entries, h.ID)
			}
		}
	}
	type qitem struct {
		node string
		path []string
		ev   []string
		conf bool // 全边 confirmed
	}
	seenPath := map[string]bool{}
	for _, entry := range entries {
		if !nodeOK[entry] {
			res.Rejected = append(res.Rejected, "入口主机不存在: "+entry)
			continue
		}
		queue := []qitem{{node: entry, path: []string{entry}, conf: true}}
		visited := map[string]int{entry: 0}
		for len(queue) > 0 && len(res.Paths) < 50 {
			cur := queue[0]
			queue = queue[1:]
			if len(cur.path) > 6 {
				continue
			}
			for _, e := range adj[cur.node] {
				np := append(append([]string{}, cur.path...), e.To)
				nev := append(append([]string{}, cur.ev...), e.Evidence)
				nconf := cur.conf && e.Confidence == ConfConfirmed
				if critical[e.To] && e.To != entry {
					key := strings.Join(np, ">")
					if !seenPath[key] {
						seenPath[key] = true
						kind := PathTheoretical
						feas := "medium"
						if nconf {
							kind = PathConfirmedConfig
							feas = "high"
						}
						res.Paths = append(res.Paths, AttackPath{
							ID: fmt.Sprintf("path-%d", len(res.Paths)+1), Steps: np, Target: e.To,
							Kind: kind, Risk: "high", Feasibility: feas, Evidence: nev,
							Suggestion: "受控验证建议（待审批）：以专用测试账户验证该路径可达性与权限，不执行真实横向移动",
							Status:     "WAITING_APPROVAL"})
					}
				}
				if d, ok := visited[e.To]; !ok || len(np) < d {
					visited[e.To] = len(np)
					queue = append(queue, qitem{node: e.To, path: np, ev: nev, conf: nconf})
				}
			}
		}
	}
	// 凭据审计发现。
	remed := map[string]string{
		"hardcoded": "移除硬编码凭据，改密钥管理服务并轮换", "config": "配置文件凭据移入保险库，限制文件权限并轮换",
		"token": "吊销暴露令牌，缩短有效期并绑定来源", "weak-policy": "提升密码策略长度与复杂度，启用 MFA",
		"default-cred": "修改默认凭据并纳入资产基线检查", "reuse": "逐主机唯一凭据，启用 LAPS 类方案",
		"service-account": "服务账户最小权限、定期轮换、优先 gMSA",
	}
	for _, e := range input.Exposures {
		sev := e.Severity
		if sev == "" {
			sev = "medium"
		}
		r := remed[e.Kind]
		if r == "" {
			r = "核查暴露范围并轮换相关凭据"
		}
		res.Cred = append(res.Cred, CredFinding{ExposureID: e.ID, HostID: e.HostID,
			Location: e.Location, AccountRef: e.AccountRef, Kind: e.Kind, Severity: sev,
			Detail:      fmt.Sprintf("%s 暴露于 %s（账户引用 %s）", e.Kind, e.Location, e.AccountRef),
			Remediation: r, Evidence: e.Evidence})
	}
	// 蜜罐识别启发式。
	for _, h := range input.Hosts {
		score := 0
		signals := []string{}
		if len(h.Services) >= 15 {
			score += 40
			signals = append(signals, "开放服务异常多")
		}
		names := map[string]bool{}
		for _, s := range h.Services {
			names[strings.ToLower(s.Name)] = true
		}
		if names["smb"] && names["ssh"] && names["rdp"] && names["telnet"] {
			score += 25
			signals = append(signals, "互斥服务共存(SMB/SSH/RDP/Telnet)")
		}
		if h.Attrs["honeypot_hint"] == "true" {
			score += 35
			signals = append(signals, "上游标记疑似诱饵")
		}
		if score >= 40 {
			res.Honeypots = append(res.Honeypots, HoneypotSuspect{HostID: h.ID, Score: score, Signals: signals})
		}
	}
	if in.LLM != nil {
		summaryInput, _ := json.Marshal(map[string]any{
			"nodes": len(res.Nodes), "edges": len(res.Edges), "domains": res.Domains,
			"priv_risks": res.PrivRisks, "paths": res.Paths, "cred_findings": res.Cred,
		})
		system := renderPrompt(in.Prompts, "intranet", PromptData{
			Title: task.Title, Scope: scopeSummary(task.Scope), Input: string(summaryInput),
		}, "你是授权内网评估分析器，只分析不执行，输出 JSON 摘要，禁止编造。")
		resp, err := in.LLM.Complete(ctx, Request{
			Capability: "json", Model: in.Model, Purpose: string(AgentIntranet), TaskID: task.ID,
			Messages: []Message{
				{Role: RoleSystem, Content: system},
				{Role: RoleUser, Content: string(summaryInput)},
			},
		})
		if err != nil {
			res.Degraded = true
			if in.Logger != nil {
				in.Logger.WithCategory(LogAgent).Warn(ctx, "intranet llm summary degraded", "error", err.Error())
			}
		} else {
			res.Summary = strings.TrimSpace(resp.Text)
		}
	}
	res.PrivRisks = append(res.PrivRisks, CollectDomainPrivileges(input.Identities, input.Relations)...)
	if in.Store != nil {
		if err := in.Store.SaveIntranet(ctx, task.ID, res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// Handler 挂载 Coordinator intranet：input["intranet"] 为 IntranetInput。
func (in *Intranet) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		raw, _ := input["intranet"].(IntranetInput)
		res, err := in.Assess(ctx, task, raw)
		if err != nil {
			return nil, err
		}
		events := []AgentEvent{{TaskID: task.ID, Kind: AgentIntranet, Type: "note",
			Payload: map[string]any{"nodes": len(res.Nodes), "edges": len(res.Edges), "domains": len(res.Domains),
				"paths": len(res.Paths), "cred_findings": len(res.Cred), "honeypots": len(res.Honeypots),
				"result": res}, At: time.Now()}}
		for _, p := range res.Paths {
			ev := ""
			if len(p.Evidence) > 0 {
				ev = p.Evidence[0]
			}
			events = append(events, AgentEvent{TaskID: task.ID, Kind: AgentIntranet, Type: "finding",
				EvidenceRef: ev, Payload: map[string]any{"path_id": p.ID, "target": p.Target, "kind": string(p.Kind), "status": p.Status}, At: time.Now()})
		}
		return events, nil
	}
}
