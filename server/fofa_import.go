package server

// FOFA 批量导入：一次请求内完成批量检索、规范化去重、持久台账查重、分批创建旧任务。
// 旧任务沿 createTaskFromRequest 进入既有 launchTask / OnTaskCreated 自动流水线，
// 不另造绕过授权范围和执行策略的旁路。作者：火柴(huocai250)，AGPL-3.0。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/next"
)

type fofaAPI struct {
	Config next.FofaConfig
	HTTP   *http.Client
	Ledger next.FofaLedger
	// CreateTask 必须在成功返回前已创建并启动任务，返回旧任务 ID。
	CreateTask func(title, goal string, targets []next.FofaTarget) (string, error)
	mu         sync.Mutex
}

type fofaImportRequest struct {
	Queries   []string `json:"queries"`
	Page      int      `json:"page"`
	Pages     *int     `json:"pages"`
	PageSize  int      `json:"page_size"`
	GroupSize int      `json:"group_size"`
}

type fofaTaskResult struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Targets []string `json:"targets"`
}

type fofaImportResult struct {
	SearchedPages   int              `json:"searched_pages"`
	Received        int              `json:"received"`
	Invalid         int              `json:"invalid"`
	Duplicates      int              `json:"duplicates"`
	AlreadyImported int              `json:"already_imported"`
	NewTargets      int              `json:"new_targets"`
	Imported        int              `json:"imported"`
	Truncated       bool             `json:"truncated"`
	Tasks           []fofaTaskResult `json:"tasks"`
	Warnings        []string         `json:"warnings"`
}

func (a *fofaAPI) status() map[string]any {
	return map[string]any{
		"configured": a.Config.Configured(), "email_configured": strings.TrimSpace(a.Config.Email) != "",
		"endpoint": a.Config.Endpoint,
		"limits": map[string]int{
			"max_queries": next.FofaMaxQueries, "max_pages": next.FofaMaxPages,
			"max_page_size": next.FofaMaxPageSize, "max_targets": next.FofaMaxTargets,
			"max_group_size": next.FofaMaxGroupSize, "default_group_size": next.FofaDefaultGroup,
		},
	}
}

func (a *fofaAPI) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sub := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/next/fofa"), "/")
		switch sub {
		case "", "status":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "仅支持 GET"})
				return
			}
			writeJSON(w, http.StatusOK, a.status())
		case "import":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "仅支持 POST"})
				return
			}
			a.importTargets(w, r)
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知 FOFA 导入接口"})
		}
	})
}

func cleanFOFAQueries(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("至少填写一条 FOFA 查询语句")
	}
	if len(raw) > next.FofaMaxQueries {
		return nil, fmt.Errorf("一次最多提交 %d 条查询语句", next.FofaMaxQueries)
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for i, q := range raw {
		q = strings.TrimSpace(q)
		if q == "" {
			return nil, fmt.Errorf("第 %d 条查询语句为空", i+1)
		}
		if len([]rune(q)) > 1024 {
			return nil, fmt.Errorf("第 %d 条查询语句超过 1024 字符", i+1)
		}
		if strings.ContainsAny(q, "\r\n\x00") {
			return nil, fmt.Errorf("第 %d 条查询语句不能包含换行或控制字符", i+1)
		}
		if seen[q] {
			return nil, fmt.Errorf("第 %d 条查询语句与前面重复", i+1)
		}
		seen[q] = true
		out = append(out, q)
	}
	return out, nil
}

func (a *fofaAPI) importTargets(w http.ResponseWriter, r *http.Request) {
	var req fofaImportRequest
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求 JSON 无效或过大"})
		return
	}
	queries, err := cleanFOFAQueries(req.Queries)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !a.Config.Configured() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "FOFA 未配置：请在服务端环境变量设置 FOFA_KEY（可选 FOFA_EMAIL、FOFA_API_URL）",
		})
		return
	}
	if a.Ledger == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "FOFA 导入需要 PostgreSQL 去重台账，当前存储未接线"})
		return
	}
	if a.CreateTask == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "任务创建器未接线"})
		return
	}
	if req.Page == 0 {
		req.Page = 1
	}
	if req.Page < 1 || req.Page > 10000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "page 必须在 1–10000 之间"})
		return
	}
	pages := 1
	if req.Pages != nil {
		pages = *req.Pages
	}
	if pages < 0 || pages > next.FofaMaxPages {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("pages 必须在 0–%d 之间（0 表示自动翻到末尾或上限）", next.FofaMaxPages)})
		return
	}
	if req.PageSize == 0 {
		req.PageSize = next.FofaMaxPageSize
	}
	if req.PageSize < 1 || req.PageSize > next.FofaMaxPageSize {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("page_size 必须在 1–%d 之间", next.FofaMaxPageSize)})
		return
	}
	if req.GroupSize == 0 {
		req.GroupSize = next.FofaDefaultGroup
	}
	if req.GroupSize < 1 || req.GroupSize > next.FofaMaxGroupSize {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("group_size 必须在 1–%d 之间", next.FofaMaxGroupSize)})
		return
	}

	// 同步互斥串行化作业：台账查重→建任务→记账之间不允许另一个导入插队，避免并发重复建任务。
	a.mu.Lock()
	defer a.mu.Unlock()

	res := fofaImportResult{Tasks: []fofaTaskResult{}, Warnings: []string{}}
	client := next.NewFofaClient(a.Config, a.HTTP)
	seenFetched := map[string]bool{}
	fetched := make([]next.FofaTarget, 0)
	queryErrors := make([]string, 0)

collect:
	for qi, query := range queries {
		for fetchedIndex := 0; ; fetchedIndex++ {
			if pages > 0 && fetchedIndex >= pages {
				break
			}
			if fetchedIndex >= next.FofaMaxPages {
				res.Truncated = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("第 %d 条查询达到 %d 页上限，后续页未拉取", qi+1, next.FofaMaxPages))
				break
			}
			pageNo := req.Page + fetchedIndex
			if pageNo > 10000 {
				res.Truncated = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("第 %d 条查询超过 FOFA 页码上限 10000", qi+1))
				break
			}
			page, err := client.Search(r.Context(), query, pageNo, req.PageSize)
			if err != nil {
				msg := fmt.Sprintf("第 %d 条查询第 %d 页失败: %s", qi+1, pageNo, err.Error())
				res.Warnings = append(res.Warnings, msg)
				queryErrors = append(queryErrors, msg)
				break
			}
			res.SearchedPages++
			res.Received += len(page.Results)
			for _, row := range page.Results {
				target, err := next.NormalizeFofaResult(row, query)
				if err != nil {
					res.Invalid++
					continue
				}
				if seenFetched[target.Target] {
					res.Duplicates++
					continue
				}
				if len(fetched) >= next.FofaMaxTargets {
					res.Truncated = true
					break collect
				}
				seenFetched[target.Target] = true
				fetched = append(fetched, target)
			}
			if len(fetched) >= next.FofaMaxTargets {
				res.Truncated = true
				break collect
			}
			if len(page.Results) == 0 || len(page.Results) < req.PageSize {
				break
			}
			if page.Total > 0 && pageNo*req.PageSize >= page.Total {
				break
			}
		}
	}
	if res.Invalid > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d 条 FOFA 结果缺少有效主机会话/端口，已跳过", res.Invalid))
	}
	if res.Truncated {
		res.Warnings = append(res.Warnings, fmt.Sprintf("已达到安全上限或分页上限（最多保留 %d 个规范化端点），其余结果未导入", next.FofaMaxTargets))
	}
	if len(fetched) == 0 && len(queryErrors) > 0 {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": strings.Join(queryErrors, "；"), "result": res})
		return
	}
	if len(fetched) == 0 {
		writeJSON(w, http.StatusOK, res)
		return
	}

	targets := make([]string, len(fetched))
	for i, t := range fetched {
		targets[i] = t.Target
	}
	existing, err := a.Ledger.ExistingFofaTargets(r.Context(), targets)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "去重台账不可用，未创建任务: " + err.Error()})
		return
	}
	pending := make([]next.FofaTarget, 0, len(fetched))
	for _, t := range fetched {
		if existing[t.Target] {
			res.AlreadyImported++
			continue
		}
		pending = append(pending, t)
	}
	res.NewTargets = len(pending)
	batches := next.PackFofaBatches(pending, req.GroupSize)
	for i, batch := range batches {
		queryHint := batch[0].Query
		title := fmt.Sprintf("FOFA 批量 #%d · %s", i+1, clipRunes(queryHint, 60))
		goal := next.FofaGoal(queryHint, batch)
		id, err := a.CreateTask(title, goal, batch)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("第 %d 批（%d 个端点）创建任务失败，未记入台账可重试: %s", i+1, len(batch), err.Error()))
			continue
		}
		records := make([]next.FofaTargetRecord, 0, len(batch))
		endpoints := make([]string, 0, len(batch))
		for _, t := range batch {
			records = append(records, next.FofaTargetRecord{
				Target: t.Target, Host: t.Host, IP: t.IP, Port: t.Port,
				Protocol: t.Protocol, Title: t.Title, SourceQuery: t.Query, TaskID: id,
			})
			endpoints = append(endpoints, t.Endpoint)
		}
		res.Imported += len(batch)
		res.Tasks = append(res.Tasks, fofaTaskResult{ID: id, Title: title, Targets: endpoints})
		if err := a.Ledger.SaveFofaTargets(r.Context(), records); err != nil {
			// 任务已经创建并可能在跑，不能谎称未创建；明确警告并停止继续建任务，避免重复扩大。
			res.Warnings = append(res.Warnings, fmt.Sprintf("任务 %s 已创建，但写去重台账失败（再次导入可能重复）: %s", id, err.Error()))
			break
		}
	}
	writeJSON(w, http.StatusOK, res)
}

func clipRunes(s string, n int) string {
	rr := []rune(strings.TrimSpace(s))
	if len(rr) > n {
		return string(rr[:n]) + "…"
	}
	return string(rr)
}

func (s *Server) createFofaLegacyTask(title, goal string, _ []next.FofaTarget) (string, error) {
	task, cerr := s.createTaskFromRequest(createTaskReq{
		Name: title, Description: "FOFA 批量导入的授权端点，导入后自动开跑并沿既有主链路执行。", Goal: goal,
	})
	if cerr != nil {
		return "", fmt.Errorf("%s", cerr.Msg)
	}
	if task == nil || strings.TrimSpace(task.ID) == "" {
		return "", fmt.Errorf("任务创建器未返回任务 ID")
	}
	return task.ID, nil
}
