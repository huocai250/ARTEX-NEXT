package server

import (
	"fmt"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"net/http"
	"time"
)

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	// 报告默认最多列 1000 条 finding；?limit= 可调（封顶 10000）。
	// 截断时响应头 X-Total-Count/X-Truncated 标注，正文末尾也明示，
	// 不再静默少报。
	reportLimit := min(max(atoiDefault(r.URL.Query().Get("limit"), 1000), 1), 10000)
	findings, _ := t.Store.ListByKind(db.KindFinding, reportLimit) // 纯漏洞（事实是独立的 KindFact，不进报告）
	total, totalErr := t.Store.CountByKindState(db.KindFinding, "")
	truncated := len(findings) >= reportLimit
	if totalErr == nil {
		truncated = total > len(findings)
		setListTruncationHeaders(w, total, truncated)
	} else {
		setListTruncationHeaders(w, -1, truncated)
	}
	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	})
	if truncated {
		if totalErr == nil {
			md += fmt.Sprintf("\n> ⚠️ 本报告仅列出 %d / %d 条确认发现（已截断）。如需全量，请加大 ?limit= 参数重新导出。\n", len(findings), total)
		} else {
			md += fmt.Sprintf("\n> ⚠️ 本报告仅列出前 %d 条确认发现（已截断，总量未知）。如需全量，请加大 ?limit= 参数重新导出。\n", len(findings))
		}
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is not yet implemented in the new asset store. Report that honestly
// instead of a fake success (removed: 0), so callers don't believe a
// collection ran.
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusNotImplemented, "gc not implemented in the new asset store")
}
