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
	// 资产计数走一条 GROUP BY（CountsByTypeContext），不再按类型逐个把
	// 最多 10 万行资产拉进内存只为 len()（6 次全量查询 -> 1 次聚合）。
	counts := map[string]int{}
	if byType, err := s.m.Assets().CountsByTypeContext(r.Context()); err == nil {
		for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
			if byType[ty] > 0 {
				counts[ty] = byType[ty]
			}
		}
	}
	in := report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	}
	// ?format=md（默认）| html | pdf。截断提示在三种格式里都要明示。
	format := r.URL.Query().Get("format")
	switch format {
	case "html":
		if truncated {
			in.Goal += truncationNote(len(findings), total, totalErr)
		}
		html, err := report.ReportHTML(in)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(html))
		return
	case "pdf":
		if truncated {
			in.Goal += truncationNote(len(findings), total, totalErr)
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="artex-report.pdf"`)
		w.WriteHeader(200)
		_, _ = w.Write(report.ReportPDF(in))
		return
	case "", "md", "markdown":
	default:
		writeErr(w, 400, "format must be md, html or pdf")
		return
	}
	md := report.Markdown(in)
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

// truncationNote renders the "report truncated" warning shared by formats.
func truncationNote(shown, total int, totalErr error) string {
	if totalErr == nil {
		return fmt.Sprintf("\n\n⚠️ 本报告仅列出 %d / %d 条确认发现（已截断）。如需全量，请加大 ?limit= 参数重新导出。", shown, total)
	}
	return fmt.Sprintf("\n\n⚠️ 本报告仅列出前 %d 条确认发现（已截断，总量未知）。如需全量，请加大 ?limit= 参数重新导出。", shown)
}
