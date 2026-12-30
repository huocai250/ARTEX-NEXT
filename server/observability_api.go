package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/observability"
)

// 可观测性接口（优化 6/14）：慢请求统计、token 成本汇总、pprof。
// 全部注册在 /api/* 下，走既有 JWT + Basic Auth 边界，不新增审批/门控。

// registerObservabilityRoutes mounts pprof + observability JSON endpoints.
func (s *Server) registerObservabilityRoutes(mux *http.ServeMux) {
	observability.RegisterPprof(mux, "/api/debug/pprof")
	mux.HandleFunc("GET /api/observability/http", s.observabilityHTTP)
	mux.HandleFunc("GET /api/observability/token-cost", s.observabilityTokenCost)
}

// observabilityHTTP returns request counters, latency percentiles and the
// most recent slow requests recorded by observability.Middleware.
func (s *Server) observabilityHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, observability.DefaultRecorder().Snapshot())
}

// observabilityTokenCost returns token volume + estimated cost over the
// last ?days= days (default 30), grouped by model/profile/worker/day.
// Prices come from ARTEX_MODEL_PRICES_JSON; unpriced models are listed
// explicitly instead of being costed at zero.
func (s *Server) observabilityTokenCost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	book, priceErr := observability.PriceBookFromEnv()
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{
			"currency": book.Currency, "priced_models": book.PricedModels(),
			"by_model": []db.CostBucket{}, "by_profile": []db.CostBucket{},
			"by_worker": []db.CostBucket{}, "daily": []db.CostBucket{},
			"unpriced_models": []string{},
		})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	sum, err := pg.TokenCostSummary(r.Context(), days, book)
	if err != nil {
		observability.Component("http").ErrorContext(r.Context(),
			"token cost summary failed", "error", err.Error())
		writeErr(w, 500, err.Error())
		return
	}
	if priceErr != nil {
		// 价格表解析失败不吞掉：成本数字不可信，必须让调用方看见原因。
		writeJSON(w, 200, map[string]any{
			"summary": sum, "price_config_error": priceErr.Error(),
		})
		return
	}
	writeJSON(w, 200, sum)
}
