package server

import (
	"encoding/json"
	"fmt"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

var taskStatusSortRank = map[string]int{
	"created": 0,
	"queued":  1,
	"running": 2,
	"paused":  3,
	"done":    4,
	"failed":  5,
	"timeout": 6,
}

func compareTaskIDStrings(a, b string) int {
	ai, aErr := strconv.ParseInt(a, 10, 64)
	bi, bErr := strconv.ParseInt(b, 10, 64)
	if aErr == nil && bErr == nil {
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, limit, offset := parseListPageParams(q, defaultListPageSize, maxListPageSize)
	query := strings.ToLower(strings.TrimSpace(q.Get("q")))
	statusFilter := strings.TrimSpace(q.Get("status"))
	if statusFilter == "all" {
		statusFilter = ""
	}
	categoryFilter := strings.TrimSpace(q.Get("category"))
	if categoryFilter == "all" {
		categoryFilter = ""
	}
	sortField := strings.TrimSpace(q.Get("sort"))
	if sortField == "" {
		sortField = "id"
	}
	sortDir := strings.ToLower(strings.TrimSpace(q.Get("direction")))
	if sortDir == "" {
		sortDir = strings.ToLower(strings.TrimSpace(q.Get("order")))
	}
	if sortDir != "asc" {
		sortDir = "desc"
	}

	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	allTotal := len(list)
	statusCounts := make(map[string]int, 7)
	nowUnix := time.Now().Unix()

	type taskEntry struct {
		task      *Task
		lifecycle taskLifecycleState
		status    string
		duration  int64
		liveAct   int64
	}
	filtered := make([]taskEntry, 0, len(list))
	for _, t := range list {
		lc := t.lifecycleSnapshot()
		st := s.resolvedTaskStatusFromSnapshot(t, lc)
		statusCounts[st]++

		if statusFilter != "" && st != statusFilter {
			continue
		}
		if categoryFilter == "uncategorized" {
			if lc.CategoryID != nil {
				continue
			}
		} else if categoryFilter != "" {
			if lc.CategoryID == nil || strconv.FormatInt(*lc.CategoryID, 10) != categoryFilter {
				continue
			}
		}
		if query != "" {
			if !strings.Contains(strings.ToLower(lc.Name), query) &&
				!strings.Contains(strings.ToLower(lc.CategoryName), query) &&
				!strings.Contains(strings.ToLower(t.Description), query) &&
				!strings.Contains(strings.ToLower(t.Goal), query) &&
				!strings.Contains(strings.ToLower(t.ID), query) {
				continue
			}
		}
		dur := taskRunSeconds(lc.ActiveRunSeconds, lc.RunSegmentStartedAt, nowUnix, st, lc.Paused, lc.Queued)
		liveAct := s.engine.LastActivity(t.ID)
		filtered = append(filtered, taskEntry{
			task:      t,
			lifecycle: lc,
			status:    st,
			duration:  dur,
			liveAct:   liveAct,
		})
	}

	sort.Slice(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		if sortField != "activity" {
			aPinned, bPinned := a.lifecycle.PinnedAt > 0, b.lifecycle.PinnedAt > 0
			if aPinned != bPinned {
				return aPinned
			}
			if aPinned && a.lifecycle.PinnedAt != b.lifecycle.PinnedAt {
				return a.lifecycle.PinnedAt > b.lifecycle.PinnedAt
			}
		}
		var cmp int
		switch sortField {
		case "created":
			if a.task.CreatedAt < b.task.CreatedAt {
				cmp = -1
			} else if a.task.CreatedAt > b.task.CreatedAt {
				cmp = 1
			}
		case "duration":
			if a.duration < b.duration {
				cmp = -1
			} else if a.duration > b.duration {
				cmp = 1
			}
		case "status":
			cmp = taskStatusSortRank[a.status] - taskStatusSortRank[b.status]
		case "activity":
			aa := a.liveAct
			if aa == 0 {
				aa = a.task.CreatedAt
			}
			bb := b.liveAct
			if bb == 0 {
				bb = b.task.CreatedAt
			}
			if aa < bb {
				cmp = -1
			} else if aa > bb {
				cmp = 1
			}
		default:
			cmp = compareTaskIDStrings(a.task.ID, b.task.ID)
		}
		if cmp != 0 {
			if sortDir == "asc" {
				return cmp < 0
			}
			return cmp > 0
		}
		return compareTaskIDStrings(a.task.ID, b.task.ID) > 0
	})

	total := len(filtered)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	pageItems := filtered[start:end]

	expIDs := make([]int64, 0, len(pageItems))
	taskIDs := make([]int64, 0, len(pageItems))
	for _, item := range pageItems {
		if item.task.ExpID > 0 {
			expIDs = append(expIDs, item.task.ExpID)
		}
		if tid, err := strconv.ParseInt(item.task.ID, 10, 64); err == nil && tid > 0 {
			taskIDs = append(taskIDs, tid)
		}
	}

	metrics, _ := s.m.PG().TaskListMetricsFor(expIDs)
	distinct, _ := s.m.pg.DistinctFindingStatsByTasks(taskIDs)
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(pageItems))
	for _, item := range pageItems {
		t := item.task
		dto := taskDTO(t, item.status)
		dto.WorkerActualCount, dto.WorkerTargetCount = s.engine.WorkerCounts(t)
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		s.applyTaskProxyDTO(&dto)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for activity display.
		dto.LastActivity = metric.LastActivity
		if item.liveAct > dto.LastActivity {
			dto.LastActivity = item.liveAct
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.DistinctFindings = distinct[t.ID]
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{
		"tasks":         dtos,
		"active":        active,
		"total":         total,
		"all_total":     allTotal,
		"page":          page,
		"page_size":     limit,
		"has_more":      end < total,
		"status_counts": statusCounts,
	})
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	return s.resolvedTaskStatusFromSnapshot(t, lifecycle)
}

func (s *Server) resolvedTaskStatusFromSnapshot(t *Task, lifecycle taskLifecycleState) string {
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// 排队中的任务:仅设为活跃可查看,不启动引擎(维持并发上限,由 reconcile 补位)。
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// resumeTask resumes a paused task or reopens a terminal task (done/failed/timeout)
// in place when it still has open goals or open intents.
func (s *Server) resumeTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupTask(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	result, err := s.resumeOrReopenTask(t, agent.AbortPausedByUser)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法控制意图")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // cancel(删除)时必填:删除原因
		Mode   string `json:"mode"`   // cancel 专用:soft(默认,假删除)| hard(真删除,级联移除独占子孙)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent 重跑一条没跑成功的意图(blocked/exhausted/stopped):把它置回 open,worker
// 会重新认领、从头再跑(已写回图谱的 fact/finding/asset 保留);若任务已终态/暂停则顺带复活。
// 用于「出错的 work 点击继续运行」——网络/LLM 抖动导致 blocked 后可一键重试。
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "该意图不是可重跑状态(仅 blocked/exhausted/stopped 可重跑)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s 意图 #%d 已重开(重跑)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked 批量重跑本任务全部 blocked 意图(适合一次网络/LLM 断连导致多条 blocked 后
// 一键全部重试),置回 open 并复活任务;返回重开的条数。
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s 批量重开 %d 条 blocked 意图", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}
