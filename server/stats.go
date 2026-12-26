package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// --- handlers ---

// health requires the optional Basic Auth gate but no admin JWT, and exposes no
// application fingerprints. It really checks the DB (PingContext with a short
// deadline derived from the request context): a dead/unreachable PostgreSQL or
// an exhausted pool yields 503 {"ok":false} instead of a static ok, so probes
// and load balancers stop routing to an instance that cannot serve queries.
// The error detail stays in the server log — this endpoint is reachable with
// only the Basic Auth gate, so it must not leak internals.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var err error
	switch {
	case s.healthPing != nil:
		err = s.healthPing(ctx)
	case s.m != nil && s.m.pg != nil:
		err = s.m.pg.HealthCheck(ctx)
	default:
		err = errors.New("database not configured")
	}
	if err != nil {
		log.Printf("[health] DB 检查失败: %v", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// version is protected by the normal JWT middleware and optional Basic Auth gate.
func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"version": BuildVersion})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := map[string]any{}
	// SSE slow-consumer drop totals (see sse_drop.go): non-zero/growing means
	// some live-stream client cannot keep up and is silently missing the tail.
	sseDropped := map[string]any{
		"logs":    logSink.droppedCount(),
		"logs_db": logSink.dbDroppedCount(),
		"update":  updHub.droppedCount(),
	}
	if s.engine != nil && s.engine.Broadcaster() != nil {
		sseDropped["activity"] = s.engine.Broadcaster().Dropped()
	}
	out["sse_dropped"] = sseDropped
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByTypeContext(ctx); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.StatsContext(ctx)
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	// COUNT in the DB instead of loading up to 100k intents (and 10k goals)
	// into memory just to tally states; this also drops the old caps, which
	// silently undercounted beyond them.
	inFlight, _ := t.Store.CountByKindStateContext(ctx, db.KindIntent, "running")
	goalsTotal, _ := t.Store.CountByKindStateContext(ctx, db.KindGoal, "")
	goalsMet, _ := t.Store.CountByKindStateContext(ctx, db.KindGoal, "met")
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   goalsTotal,
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}
