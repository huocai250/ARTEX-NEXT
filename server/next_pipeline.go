// ARTEX NEXT 旧任务主闭环接线（第二轮修复 H2）：
// 旧任务 -> UnifiedTasks 统一任务 -> FeedLegacy 喂资产/findings ->
// Coordinator.RunPipeline（攻击面/参谋/策略/续跳 + LOW/MEDIUM 自动
// 执行、HIGH/CRITICAL 审批）-> WritebackSink 回写旧 findings/assets。
// 作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/next"
	"golang.org/x/net/publicsuffix"
)

// legacyWriteback 把三大 AI 产出回写旧系统表（findings/assets）。
type legacyWriteback struct {
	s       *Server
	unified *next.UnifiedTasks
}

func (wb *legacyWriteback) legacyTaskID(nextTaskID string) (int64, bool) {
	legacyID, ok := wb.unified.LegacyID(nextTaskID)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(legacyID, 10, 64)
	return id, err == nil
}

// WriteEntry 攻击面条目回写为旧资产（域名/IP 资产 upsert，带任务关联）。
func (wb *legacyWriteback) WriteEntry(ctx context.Context, taskID string, entry next.SurfaceEntry) error {
	legacyID, ok := wb.legacyTaskID(taskID)
	if !ok || wb.s.m == nil || wb.s.m.assets == nil {
		return nil // 非旧任务映射的 next 任务不回写
	}
	target := entry.Target
	if target == "" {
		return nil
	}
	host := target
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	host = strings.Split(host, "/")[0]
	host = strings.Split(host, ":")[0]
	if host == "" {
		return nil
	}
	if ip := parseIPLoose(host); ip != "" {
		_, err := wb.s.m.assets.UpsertIP(pgdb.UpsertIPReq{
			IP: ip, TaskID: legacyID,
		})
		return err
	}
	_, err := wb.s.m.assets.UpsertSubdomain(pgdb.UpsertSubdomainReq{
		Domain: host, TaskID: legacyID,
	})
	return err
}

// WriteFinding 三大 AI finding 回写旧 findings 表（证据完整不打码）。
func (wb *legacyWriteback) WriteFinding(ctx context.Context, taskID string, f next.Finding) error {
	legacyID, ok := wb.legacyTaskID(taskID)
	if !ok || wb.s.m == nil || wb.s.m.pg == nil {
		return nil
	}
	sev := f.Severity
	if sev == "" {
		sev = "info"
	}
	evidence := f.EvidenceRef
	if f.Target != "" {
		evidence = "target=" + f.Target + " " + evidence
	}
	_, err := wb.s.m.pg.AddFinding(legacyID, 0, "next-ai", f.Title, sev,
		f.Title, evidence, "artex-next", nil)
	return err
}

func parseIPLoose(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return ""
	}
	for _, p := range parts {
		if p == "" {
			return ""
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return ""
			}
		}
	}
	return host
}

// scopeFromLegacyTask 旧 task_scope -> next Scope（授权范围唯一来源）。
func (s *Server) scopeFromLegacyTask(legacyID int64) (next.Scope, error) {
	rows, err := s.m.assets.ListTaskScopeWithSources(legacyID)
	if err != nil {
		return next.Scope{}, err
	}
	var scope next.Scope
	for _, row := range rows {
		switch row.Kind {
		case "root_domain", "subdomain":
			if row.Domain != "" {
				scope.Domains = append(scope.Domains, row.Domain)
			}
		case "ip":
			if row.Value != "" {
				scope.Hosts = append(scope.Hosts, row.Value)
			} else if row.Net != "" {
				scope.Hosts = append(scope.Hosts, strings.Split(row.Net, "/")[0])
			}
		case "cidr":
			if row.Net != "" {
				scope.CIDRs = append(scope.CIDRs, row.Net)
			} else if row.Value != "" {
				scope.CIDRs = append(scope.CIDRs, row.Value)
			}
		case "company":
			if row.CompanyName != "" {
				scope.Subject = row.CompanyName
			}
		}
	}
	return scope, nil
}

// autoPipelineStatus 旧任务自动下发三大 AI 的状态（AI 控制中心回显）。
type autoPipelineStatus struct {
	LegacyTaskID     int64    `json:"legacy_task_id"`
	NextTaskID       string   `json:"next_task_id,omitempty"`
	Title            string   `json:"title,omitempty"`
	Targets          []string `json:"targets,omitempty"`
	Status           string   `json:"status"` // running|done|failed
	Stages           []string `json:"stages,omitempty"`
	StopNote         string   `json:"stop_note,omitempty"`
	Error            string   `json:"error,omitempty"`
	PendingApprovals int      `json:"pending_approvals"`
	Executions       int      `json:"executions,omitempty"`
	StartedAt        string   `json:"started_at,omitempty"`
	FinishedAt       string   `json:"finished_at,omitempty"`
}

func (s *Server) setAutoStatus(st autoPipelineStatus) {
	if s.nextSys == nil {
		return
	}
	s.nextSys.autoMu.Lock()
	defer s.nextSys.autoMu.Unlock()
	if s.nextSys.auto == nil {
		s.nextSys.auto = map[int64]autoPipelineStatus{}
	}
	if old, ok := s.nextSys.auto[st.LegacyTaskID]; ok {
		if st.NextTaskID == "" {
			st.NextTaskID = old.NextTaskID
		}
		if st.Title == "" {
			st.Title = old.Title
		}
		if len(st.Targets) == 0 {
			st.Targets = old.Targets
		}
		if st.StartedAt == "" {
			st.StartedAt = old.StartedAt
		}
	}
	s.nextSys.auto[st.LegacyTaskID] = st
}

func (s *Server) autoStatuses() []autoPipelineStatus {
	if s.nextSys == nil {
		return []autoPipelineStatus{} // 非 nil：前端按数组 length 判空
	}
	s.nextSys.autoMu.Lock()
	defer s.nextSys.autoMu.Unlock()
	out := make([]autoPipelineStatus, 0, len(s.nextSys.auto))
	for _, st := range s.nextSys.auto {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LegacyTaskID > out[j].LegacyTaskID })
	return out
}

var (
	reAutoURL    = regexp.MustCompile(`https?://[^\s'"<>\])}，。；;]+`)
	reAutoCIDR   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	reAutoIP     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	reAutoDomain = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d{1,5})?\b`)
)

// plausibleAutoDomain 过滤自由文本里编号列表误当域名的词（如「4.CSRF」「16.URL」）。
// 公共后缀表能识别真实 TLD 及带点的私有后缀；单标签且非 ICANN 的「后缀」不是域名。
func plausibleAutoDomain(host string) bool {
	suffix, icann := publicsuffix.PublicSuffix(strings.ToLower(strings.TrimSuffix(host, ".")))
	if icann || strings.Contains(suffix, ".") {
		return true
	}
	switch suffix {
	case "local", "internal", "corp", "lan", "home", "intranet", "test", "example":
		return true
	}
	return false
}

// deriveTargetsFromText 从任务目标/描述自由文本提取目标（URL/IP/CIDR/域名），
// 用户在「任务」里填的目标即授权范围来源，不再要求去 NEXT 页手填 Scope。
// 精确主机入 Hosts（不扩成域名后缀），LLM 网关主机排除。
func (s *Server) deriveTargetsFromText(text string) (hosts, cidrs, targets []string) {
	seen := map[string]bool{}
	add := func(host, target string) {
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" || seen[host] {
			return
		}
		// LLM 网关排除按 host:port：同主机不同端口的本地靶场不误伤。
		port := 0
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			port = portOr(u.Port(), defaultPort(u.Scheme))
		} else if i := strings.LastIndex(target, ":"); i > 0 {
			port, _ = strconv.Atoi(target[i+1:])
		}
		if s.isLLMGateway(host, port) {
			return
		}
		seen[host] = true
		hosts = append(hosts, host)
		targets = append(targets, target)
	}
	rest := text
	for _, m := range reAutoURL.FindAllString(text, -1) {
		m = strings.TrimRight(m, ".,;:!?，。；：！？")
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			add(u.Hostname(), m)
		}
		rest = strings.Replace(rest, m, " ", 1)
	}
	for _, m := range reAutoCIDR.FindAllString(rest, -1) {
		if _, _, err := net.ParseCIDR(m); err == nil && !seen[m] {
			seen[m] = true
			cidrs = append(cidrs, m)
			targets = append(targets, m)
		}
		rest = strings.Replace(rest, m, " ", 1)
	}
	for _, m := range reAutoIP.FindAllString(rest, -1) {
		host := strings.Split(m, ":")[0]
		if net.ParseIP(host) != nil {
			add(host, m)
		}
		rest = strings.Replace(rest, m, " ", 1)
	}
	for _, m := range reAutoDomain.FindAllString(rest, -1) {
		host := strings.Split(m, ":")[0]
		if !plausibleAutoDomain(host) {
			continue
		}
		add(host, m)
	}
	return hosts, cidrs, targets
}

func mergeScope(dst *next.Scope, hosts, cidrs []string) {
	seenH := map[string]bool{}
	for _, h := range dst.Hosts {
		seenH[strings.ToLower(h)] = true
	}
	for _, h := range hosts {
		if !seenH[h] {
			dst.Hosts = append(dst.Hosts, h)
			seenH[h] = true
		}
	}
	seenC := map[string]bool{}
	for _, c := range dst.CIDRs {
		seenC[c] = true
	}
	for _, c := range cidrs {
		if !seenC[c] {
			dst.CIDRs = append(dst.CIDRs, c)
			seenC[c] = true
		}
	}
}

// scopeForLegacyTaskFull 任务授权范围全口径：task_scope + 任务目标、
// 描述与名称文本推导 + env 声明合并。用户在「任务」里设好目标即
// 自动授权，不必手填 .env 或去 NEXT 页填 Scope。
func (s *Server) scopeForLegacyTaskFull(legacyID int64) (next.Scope, []string, error) {
	task, err := s.m.pg.GetTask(legacyID)
	if err != nil {
		return next.Scope{}, nil, fmt.Errorf("旧任务 %d 读取失败: %w", legacyID, err)
	}
	scope, err := s.scopeFromLegacyTask(legacyID)
	if err != nil {
		return next.Scope{}, nil, err
	}
	hosts, cidrs, targets := s.deriveTargetsFromText(task.Goal + "\n" + task.Description + "\n" + task.Name)
	mergeScope(&scope, hosts, cidrs)
	// 任务文本明确含子域名（目标列表在 Goal、说明在
	// Description 时也要认）：目标主机去 www 后入域名范围，
	// 子域名探活不再被精确主机 Scope 误拒。未声明时仍
	// 精确主机，不擅自扩围。
	scopeText := task.Goal + " " + task.Description + " " + task.Name
	if strings.Contains(scopeText, "子域名") || strings.Contains(scopeText, "子域") ||
		strings.Contains(strings.ToLower(scopeText), "subdomain") ||
		strings.Contains(scopeText, "*.") {
		for _, h := range hosts {
			if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
				continue
			}
			d := strings.TrimPrefix(h, "www.")
			found := false
			for _, old := range scope.Domains {
				if strings.EqualFold(old, d) {
					found = true
				}
			}
			if !found {
				scope.Domains = append(scope.Domains, d)
			}
		}
	}
	env := next.ScopeFromEnv(nil)
	mergeScope(&scope, env.Hosts, env.CIDRs)
	for _, d := range env.Domains {
		found := false
		for _, old := range scope.Domains {
			if strings.EqualFold(old, d) {
				found = true
			}
		}
		if !found {
			scope.Domains = append(scope.Domains, d)
		}
	}
	scope.ExcludedHosts = append(scope.ExcludedHosts, env.ExcludedHosts...)
	scope.ExcludedDomains = append(scope.ExcludedDomains, env.ExcludedDomains...)
	scope.ExcludedCIDRs = append(scope.ExcludedCIDRs, env.ExcludedCIDRs...)
	if scope.Subject == "" {
		scope.Subject = env.Subject
	}
	if scope.Record == "" {
		scope.Record = env.Record
	}
	return scope, targets, nil
}

// authorizeTaskScope 任务创建/启动时解析该任务的目标范围。
func (s *Server) authorizeTaskScope(legacyID int64) next.Scope {
	if s.m == nil || s.m.pg == nil {
		return next.Scope{}
	}
	scope, _, err := s.scopeForLegacyTaskFull(legacyID)
	if err != nil || scope.Empty() {
		return scope
	}
	return scope
}

// taskGateScope LegacyGate 动态 Scope：执行 ctx 带 TaskID 时用该任务
// 目标自动授权（15 秒缓存，目标改动很快生效）；无任务（启动预初始化/
// 对话）返回 false 走全局 Scope，不报错。
func (s *Server) taskGateScope(ctx context.Context) (next.Scope, bool) {
	legacyID := agent.RunInfoFrom(ctx).TaskID
	if legacyID <= 0 || s.m == nil || s.m.pg == nil {
		return next.Scope{}, false
	}
	if s.nextSys != nil {
		s.nextSys.scopeMu.Lock()
		if c, ok := s.nextSys.scopeCache[legacyID]; ok && time.Since(c.at) < 15*time.Second {
			s.nextSys.scopeMu.Unlock()
			return c.scope, !c.scope.Empty()
		}
		s.nextSys.scopeMu.Unlock()
	}
	scope := s.authorizeTaskScope(legacyID)
	if s.nextSys != nil {
		s.nextSys.scopeMu.Lock()
		if s.nextSys.scopeCache == nil {
			s.nextSys.scopeCache = map[int64]cachedTaskScope{}
		}
		s.nextSys.scopeCache[legacyID] = cachedTaskScope{scope: scope, at: time.Now()}
		s.nextSys.scopeMu.Unlock()
	}
	return scope, !scope.Empty()
}

// runLegacyPipeline 旧任务进三大 AI 主闭环（同步执行，调用方控超时）。
func (s *Server) runLegacyPipeline(ctx context.Context, legacyID int64) (*next.PipelineResult, error) {
	ns := s.nextSys
	if ns == nil || ns.unified == nil || ns.coord == nil {
		return nil, fmt.Errorf("next 子系统未初始化")
	}
	task, err := s.m.pg.GetTask(legacyID)
	if err != nil {
		return nil, fmt.Errorf("旧任务 %d 读取失败: %w", legacyID, err)
	}
	// 自动配置：Scope 从任务目标推导并自动授权 egress，
	// 用户不需要去 NEXT 页手填。
	scope, targets, err := s.scopeForLegacyTaskFull(legacyID)
	if err != nil {
		return nil, err
	}
	s.authorizeTaskScope(legacyID)
	title0 := task.Name
	if title0 == "" {
		title0 = task.Description
	}
	s.setAutoStatus(autoPipelineStatus{
		LegacyTaskID: legacyID, Title: title0, Targets: targets,
		Status: "running", StartedAt: time.Now().Format(time.RFC3339),
	})
	title := task.Name
	if title == "" {
		title = task.Description
	}
	nt, err := ns.unified.Ensure(next.LegacyTaskRef{
		LegacyID: strconv.FormatInt(legacyID, 10), Title: title, Scope: scope,
	})
	if err != nil {
		return nil, err
	}
	s.setAutoStatus(autoPipelineStatus{
		LegacyTaskID: legacyID, NextTaskID: nt.ID, Title: title,
		Targets: targets, Status: "running",
	})
	// 自动启动：Ensure 建的任务是 pending，Dispatch 要求 running，
	// 不启动三大 AI 一步都跑不了（此前自动流水线在此静默失败）。
	if nt.State == next.TaskPending || nt.State == next.TaskPaused {
		if err := ns.tasks.Transition(nt.ID, next.TaskRunning); err != nil {
			return nil, fmt.Errorf("next 任务 %s 自动启动失败: %w", nt.ID, err)
		}
	}
	// 旧资产/findings 喂入。
	var legacyAssets []next.LegacyAsset
	if assets, err := s.m.assets.QueryByTask(legacyID, "", 500, 0); err == nil {
		for _, a := range assets {
			target := a.URL
			if target == "" {
				target = a.Domain
			}
			if target == "" {
				target = a.IP
			}
			if target == "" {
				continue
			}
			attrs := map[string]string{}
			if len(a.Technologies) > 0 {
				attrs["technologies"] = strings.Join(a.Technologies, ",")
			}
			if a.PageTitle != "" {
				attrs["title"] = a.PageTitle
			}
			legacyAssets = append(legacyAssets, next.LegacyAsset{
				ID: fmt.Sprintf("legacy-asset-%d", a.ID), Kind: a.Type,
				Target: target, Attrs: attrs,
			})
		}
	}
	var legacyFindings []next.LegacyFinding
	// 按任务过滤查（此前先全局截最新 500 再过滤，本任务的旧 finding 会被
	// 其它任务的新 finding 挤掉且无任何提示）；上限 1000，超出记日志明示。
	if findings, total, err := s.m.pg.ListFindingsPage(pgdb.FindingFilter{TaskID: i64s(legacyID)}, 1, 1000); err == nil {
		if total > len(findings) {
			log.Printf("[next] legacy pipeline task=%d findings truncated: %d/%d", legacyID, len(findings), total)
		}
		for _, f := range findings {
			legacyFindings = append(legacyFindings, next.LegacyFinding{
				ID: fmt.Sprintf("legacy-finding-%d", f.ID), Title: f.Name,
				Severity: f.Severity, Evidence: f.Evidence,
			})
		}
	}
	// 创建瞬间旧资产还没被 seed/agent 发现：用推导目标合成资产喂攻击面。
	if len(legacyAssets) == 0 {
		for i, tg := range targets {
			kind := "domain"
			host := tg
			if u, err := url.Parse(tg); err == nil && u.Hostname() != "" {
				kind, host = "url", u.Hostname()
			} else if net.ParseIP(strings.Split(tg, ":")[0]) != nil {
				kind = "ip"
			}
			_ = host
			legacyAssets = append(legacyAssets, next.LegacyAsset{
				ID:   fmt.Sprintf("auto-target-%d-%d", legacyID, i),
				Kind: kind, Target: tg,
				Attrs: map[string]string{"source": "task-goal"},
			})
		}
	}
	assets, _ := next.FeedLegacy(ctx, ns.hub, nt.ID, legacyAssets, legacyFindings)
	objective := task.Goal
	if objective == "" {
		objective = task.Description
	}
	return ns.coord.RunPipeline(ctx, nt.ID, objective, assets)
}

// handleLegacyPipeline POST /api/next/legacy/tasks/{id}/pipeline
func (s *Server) handleLegacyPipeline(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	res, err := s.runLegacyPipeline(ctx, id)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// maybeAutoPipeline 自动流水线（第十一轮 M4 默认开，=off 关）旧任务创建后自动跑闭环。
func (s *Server) maybeAutoPipeline(legacyID int64) {
	// 入口先落 running 记录：runLegacyPipeline 前段（子系统检查/
	// 读任务/推导 Scope）失败时也要有记录，不能只剩日志。
	s.setAutoStatus(autoPipelineStatus{
		LegacyTaskID: legacyID, Status: "running",
		StartedAt: time.Now().Format(time.RFC3339),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	res, err := s.runLegacyPipeline(ctx, legacyID)
	if err != nil {
		s.setAutoStatus(autoPipelineStatus{
			LegacyTaskID: legacyID, Status: "failed", Error: err.Error(),
			FinishedAt: time.Now().Format(time.RFC3339),
		})
		log.Printf("[next] 自动流水线任务 %d 失败: %v", legacyID, err)
		return
	}
	s.setAutoStatus(autoPipelineStatus{
		LegacyTaskID: legacyID, NextTaskID: res.TaskID, Status: "done",
		Stages: res.Stages, StopNote: res.StopNote,
		PendingApprovals: res.PendingApprovals, Executions: len(res.Executions),
		FinishedAt: time.Now().Format(time.RFC3339),
	})
	raw, _ := json.Marshal(res)
	log.Printf("[next] 自动流水线任务 %d 完成: %s", legacyID, string(raw))
}

// handleAutoPipelines GET /api/next/legacy/pipelines
// AI 控制中心回显：旧任务自动下发三大 AI 的状态列表。
func (s *Server) handleAutoPipelines(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"pipelines": s.autoStatuses()})
}
