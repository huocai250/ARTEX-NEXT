package server

// Optimisation items 17-20 HTTP wiring. All decision logic lives in the
// automation and notify packages; this file only adapts stored data to it.
// No approval/gating is added: every endpoint acts immediately, like the
// existing template/retest/notify endpoints.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/automation"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// --- 17: task template one-click rerun -----------------------------------

type taskTemplateRunRequest struct {
	Variables       map[string]string `json:"variables"`
	Name            *string           `json:"name"`
	Description     *string           `json:"description"`
	Goal            *string           `json:"goal"`
	Remark          *string           `json:"remark"`
	WorkerCount     *int              `json:"worker_count"`
	CategoryID      *int64            `json:"category_id"`
	SeedFirstIntent *bool             `json:"seed_first_intent"`
	DryRun          bool              `json:"dry_run"`
}

// POST /api/task-templates/{id}/run — instantiate a template as a new task
// in one call. {{variable}} placeholders in name/description/goal/remark are
// substituted from "variables"; a missing variable is a 400 naming it, never
// a task launched with a literal placeholder. dry_run returns the rendered
// plan without creating anything.
func (s *Server) runTaskTemplate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad task template id")
		return
	}
	var req taskTemplateRunRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTaskTemplateRequestBytes)).Decode(&req); err != nil {
			writeErr(w, 400, "bad json: "+err.Error())
			return
		}
	}
	tpl, err := pg.GetTaskTemplate(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tpl == nil {
		writeErr(w, 404, "task template not found")
		return
	}
	plan, err := automation.BuildRunPlan(
		automation.TemplateFields{Name: tpl.Name, Description: tpl.Description, Goal: tpl.Goal, Remark: tpl.Remark, WorkerCount: tpl.WorkerCount},
		automation.RunOverrides{Name: req.Name, Description: req.Description, Goal: req.Goal, Remark: req.Remark, WorkerCount: req.WorkerCount},
		req.Variables,
	)
	if err != nil {
		var mv *automation.MissingVariablesError
		if errors.As(err, &mv) {
			writeJSON(w, 400, map[string]any{"error": err.Error(), "missing_variables": mv.Missing})
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	categoryID := tpl.CategoryID
	if req.CategoryID != nil {
		categoryID = req.CategoryID
	}
	if req.DryRun {
		writeJSON(w, 200, map[string]any{"dry_run": true, "template_id": id, "plan": plan, "category_id": categoryID})
		return
	}
	rules := make([]taskInterceptRuleReq, 0, len(tpl.InterceptRules))
	for _, rule := range tpl.InterceptRules {
		rules = append(rules, taskInterceptRuleReq{Enabled: rule.Enabled, Action: rule.Action, Kind: rule.Kind, Pattern: rule.Pattern, Note: rule.Note})
	}
	t, cerr := s.createTaskFromRequest(createTaskReq{
		Name: plan.Name, Description: plan.Description, Goal: plan.Goal, Remark: plan.Remark,
		WorkerCount: plan.WorkerCount, CategoryID: categoryID, InterceptRules: rules,
		SeedFirstIntent: req.SeedFirstIntent,
	})
	if cerr != nil {
		writeErr(w, cerr.Status, cerr.Msg)
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	s.applyTaskProxyDTO(&dto)
	writeJSON(w, 201, map[string]any{"template_id": id, "plan": plan, "task": dto})
}

// --- 18: finding retest closure ------------------------------------------

// GET /api/exploration/findings/{id}/retest-closure — where this finding
// stands in the retest loop: latest run, the closure decision it implies
// (close/reopen/keep/retry/wait), and whether a confirmation retest is due.
func (s *Server) findingRetestClosure(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	retests, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var latest *db.FindingRetest
	if len(retests) > 0 {
		latest = retests[0]
	}
	decision := automation.ClosureDecision{NextStatus: f.Status, Action: "keep", Reason: "尚无复测记录"}
	candidate := automation.RetestCandidate{FindingID: id, Status: f.Status, Severity: f.Severity}
	if latest != nil {
		decision = automation.DecideRetestOutcome(f.Status, latest.Status, latest.Verdict, 0)
		candidate.ActiveRetest = latest.Status == automation.RetestPending || latest.Status == automation.RetestRunning
		if latest.FinishedAt != nil {
			candidate.LastRetestAt = *latest.FinishedAt
		} else {
			candidate.LastRetestAt = latest.CreatedAt
		}
	}
	due := automation.PlanRetests([]automation.RetestCandidate{candidate}, time.Now(), 0, 0)
	writeJSON(w, 200, map[string]any{
		"finding_id": id, "status": f.Status, "severity": f.Severity,
		"latest_retest": latest, "decision": decision,
		"retest_due": len(due) > 0, "due_reason": dueReason(due),
	})
}

func dueReason(due []automation.PlannedRetest) string {
	if len(due) == 0 {
		return ""
	}
	return due[0].Reason
}

type retestPlanRequest struct {
	Candidates    []automation.RetestCandidate `json:"candidates"`
	IntervalHours int                          `json:"interval_hours"`
	Limit         int                          `json:"limit"`
}

// POST /api/exploration/findings/retests/plan — bulk-select findings due for
// a (confirmation) retest from caller-supplied candidates, severity first.
func (s *Server) planFindingRetests(w http.ResponseWriter, r *http.Request) {
	var req retestPlanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	planned := automation.PlanRetests(req.Candidates, time.Now(), time.Duration(req.IntervalHours)*time.Hour, req.Limit)
	if planned == nil {
		planned = []automation.PlannedRetest{}
	}
	writeJSON(w, 200, map[string]any{"planned": planned, "count": len(planned)})
}

// --- 19: WeCom / DingTalk / Telegram generic broadcast --------------------

type notifyBroadcastRequest struct {
	Event      notify.GenericEvent `json:"event"`
	ChannelIDs []int64             `json:"channel_ids"` // empty = all enabled channels
	Kinds      []string            `json:"kinds"`       // e.g. ["wecom","dingtalk","telegram"]; empty = all
}

// notifyTargets resolves stored, enabled channels to broadcast targets,
// optionally filtered by id and/or kind.
func (s *Server) notifyTargets(r *http.Request, pg *db.DB, ids []int64, kinds []string) ([]notify.Target, error) {
	channels, err := pg.ListNotificationChannels(r.Context())
	if err != nil {
		return nil, err
	}
	idSet := map[int64]bool{}
	for _, id := range ids {
		idSet[id] = true
	}
	kindSet := map[string]bool{}
	for _, k := range kinds {
		kindSet[strings.ToLower(strings.TrimSpace(k))] = true
	}
	targets := []notify.Target{}
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		if len(idSet) > 0 && !idSet[ch.ID] {
			continue
		}
		if len(kindSet) > 0 && !kindSet[ch.Kind] {
			continue
		}
		var cfg map[string]any
		if len(ch.Config) > 0 {
			_ = json.Unmarshal(ch.Config, &cfg)
		}
		targets = append(targets, notify.Target{ID: ch.ID, Name: ch.Name, Kind: ch.Kind, Config: cfg})
	}
	return targets, nil
}

// POST /api/notify/broadcast — push one generic event (task done, retest
// verdict, asset change, ...) to the configured 企业微信/钉钉/Telegram (or
// any enabled) channels. Per-channel results are reported; one bad channel
// does not block the rest.
func (s *Server) notifyBroadcast(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req notifyBroadcastRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	targets, err := s.notifyTargets(r, pg, req.ChannelIDs, req.Kinds)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	results, err := notify.Broadcast(r.Context(), targets, req.Event, s.notifierBaseURL(pg))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sent := 0
	for _, res := range results {
		if res.OK {
			sent++
		}
	}
	writeJSON(w, 200, map[string]any{"results": results, "sent": sent, "total": len(results)})
}

// --- 20: asset change monitoring ------------------------------------------

// assetWatchMonitor is process-wide (see automation.Monitor for the
// re-baseline-on-restart semantics). last_seen is volatile and excluded.
var assetWatchMonitor = automation.NewMonitor(50, "last_seen")

type assetWatchObserveRequest struct {
	Scope  string                     `json:"scope"`   // e.g. "task:12" or "global"; default derived from task_id
	TaskID int64                      `json:"task_id"` // when >0 and assets empty, snapshot this task's DB assets
	Assets []automation.AssetSnapshot `json:"assets"`
	Notify bool                       `json:"notify"` // broadcast changes to wecom/dingtalk/telegram channels
	Kinds  []string                   `json:"kinds"`
	Reset  bool                       `json:"reset"` // drop baseline first (next observe re-baselines)
}

// dbAssetSnapshot converts a stored asset to a monitored snapshot. Auth and
// extra are deliberately excluded: credentials must never enter a diff or a
// notification body.
func dbAssetSnapshot(a *db.Asset) automation.AssetSnapshot {
	key := fmt.Sprintf("%s:%d", a.Type, a.ID)
	switch {
	case a.URL != "":
		key = a.URL
	case a.Domain != "":
		key = a.Domain
	case a.IP != "":
		key = a.IP
	}
	fields := map[string]any{"type": a.Type}
	if a.StatusCode != nil {
		fields["status_code"] = *a.StatusCode
	}
	if a.PageTitle != "" {
		fields["page_title"] = a.PageTitle
	}
	if len(a.Technologies) > 0 {
		fields["technologies"] = a.Technologies
	}
	if len(a.OpenPorts) > 0 {
		fields["open_ports"] = a.OpenPorts
	}
	if a.ServiceName != "" {
		fields["service_name"] = a.ServiceName
	}
	if len(a.RecordValue) > 0 {
		fields["record_value"] = a.RecordValue
	}
	if len(a.BoundDomains) > 0 {
		fields["bound_domains"] = a.BoundDomains
	}
	if a.Port != nil {
		fields["port"] = *a.Port
	}
	return automation.AssetSnapshot{Key: key, Fields: fields}
}

// POST /api/assets/watch/observe — feed the current asset set for a scope
// (explicitly, or from a task's stored assets) and get back what was added /
// removed / changed since the last observation. First observation only
// baselines. With notify=true, changes are broadcast to the configured
// 企业微信/钉钉/Telegram channels.
func (s *Server) assetWatchObserve(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req assetWatchObserveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" && req.TaskID > 0 {
		scope = fmt.Sprintf("task:%d", req.TaskID)
	}
	if scope == "" {
		scope = "global"
	}
	assets := req.Assets
	if len(assets) == 0 && req.TaskID > 0 {
		stored, err := pg.Assets().QueryByTaskContext(r.Context(), req.TaskID, "", 5000, 0)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets = make([]automation.AssetSnapshot, 0, len(stored))
		for _, a := range stored {
			assets = append(assets, dbAssetSnapshot(a))
		}
	}
	if req.Reset {
		assetWatchMonitor.Reset(scope)
	}
	cs := assetWatchMonitor.Observe(scope, assets)
	resp := map[string]any{"changes": cs, "summary": cs.Summary(), "fingerprint": automation.Fingerprint(assets)}
	if req.Notify && cs.Total() > 0 {
		kinds := req.Kinds
		if len(kinds) == 0 {
			kinds = []string{notify.KindWeCom, notify.KindDingTalk, notify.KindTelegram}
		}
		targets, err := s.notifyTargets(r, pg, nil, kinds)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		keys := make([]string, 0, cs.Total())
		for _, ch := range append(append(append([]automation.AssetChange{}, cs.Added...), cs.Removed...), cs.Changed...) {
			keys = append(keys, ch.Key)
		}
		results, err := notify.Broadcast(r.Context(), targets, notify.GenericEvent{
			Kind: notify.EventAssetChanged, Title: "资产变更监控 · " + scope,
			Body: cs.Summary(), Severity: "medium", Assets: keys,
		}, s.notifierBaseURL(pg))
		if err != nil {
			resp["notify_error"] = err.Error()
		} else {
			resp["notify_results"] = results
		}
	}
	writeJSON(w, 200, resp)
}

// GET /api/assets/watch/history?scope=task:12 — recorded change sets.
func (s *Server) assetWatchHistory(w http.ResponseWriter, r *http.Request) {
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	if scope == "" {
		writeJSON(w, 200, map[string]any{"scopes": assetWatchMonitor.Scopes()})
		return
	}
	history := assetWatchMonitor.History(scope)
	if history == nil {
		history = []automation.ChangeSet{}
	}
	writeJSON(w, 200, map[string]any{"scope": scope, "history": history})
}
