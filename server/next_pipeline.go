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
	"net/http"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/next"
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
	scope, err := s.scopeFromLegacyTask(legacyID)
	if err != nil {
		return nil, err
	}
	if scope.Empty() {
		// 回退全局 Scope（env 声明）；两者皆空明确报错不假装跑。
		scope = next.ScopeFromEnv(nil)
	}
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
	if findings, err := s.m.pg.ListFindings(500); err == nil {
		for _, f := range findings {
			if f.TaskID == nil || *f.TaskID != legacyID {
				continue
			}
			legacyFindings = append(legacyFindings, next.LegacyFinding{
				ID: fmt.Sprintf("legacy-finding-%d", f.ID), Title: f.Name,
				Severity: f.Severity, Evidence: f.Evidence,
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
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "任务 id 无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	res, err := s.runLegacyPipeline(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// maybeAutoPipeline 自动流水线（第十一轮 M4 默认开，=off 关）旧任务创建后自动跑闭环。
func (s *Server) maybeAutoPipeline(legacyID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	res, err := s.runLegacyPipeline(ctx, legacyID)
	if err != nil {
		log.Printf("[next] 自动流水线任务 %d 失败: %v", legacyID, err)
		return
	}
	raw, _ := json.Marshal(res)
	log.Printf("[next] 自动流水线任务 %d 完成: %s", legacyID, string(raw))
}
