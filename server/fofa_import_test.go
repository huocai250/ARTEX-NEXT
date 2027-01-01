package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/next"
)

type memoryFofaLedger struct {
	mu          sync.Mutex
	records     map[string]next.FofaTargetRecord
	existingErr error
	saveErr     error
	saveCalls   int
}

func newMemoryFofaLedger() *memoryFofaLedger {
	return &memoryFofaLedger{records: map[string]next.FofaTargetRecord{}}
}

func (l *memoryFofaLedger) ExistingFofaTargets(_ context.Context, targets []string) (map[string]bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.existingErr != nil {
		return nil, l.existingErr
	}
	out := map[string]bool{}
	for _, target := range targets {
		if _, ok := l.records[target]; ok {
			out[target] = true
		}
	}
	return out, nil
}

func (l *memoryFofaLedger) SaveFofaTargets(_ context.Context, records []next.FofaTargetRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saveCalls++
	if l.saveErr != nil {
		return l.saveErr
	}
	for _, rec := range records {
		l.records[rec.Target] = rec
	}
	return nil
}

func (l *memoryFofaLedger) snapshot() map[string]next.FofaTargetRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]next.FofaTargetRecord, len(l.records))
	for k, v := range l.records {
		out[k] = v
	}
	return out
}

type createdFofaTask struct {
	Title   string
	Goal    string
	Targets []next.FofaTarget
}

func postFofaJSON(t *testing.T, api *fofaAPI, body string) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/next/fofa/import", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, req)
	return rec, rec.Body.Bytes()
}

func decodeFofaResult(t *testing.T, raw []byte) fofaImportResult {
	t.Helper()
	var res fofaImportResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode result %q: %v", raw, err)
	}
	return res
}

func TestFofaImportPaginatesDedupesPersistsAndRedacts(t *testing.T) {
	const key = "test-fofa-secret-key"
	goodQuery := `domain="example.com" && port="443,8443,9443"`
	badQuery := `broken query with secret`
	var mu sync.Mutex
	var facets []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		raw, err := base64.StdEncoding.DecodeString(q.Get("qbase64"))
		if err != nil {
			t.Errorf("invalid qbase64: %v", err)
		}
		query, page := string(raw), q.Get("page")
		mu.Lock()
		facets = append(facets, page+"|"+query)
		mu.Unlock()
		if query == badQuery {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "errmsg": "upstream refused key " + key})
			return
		}
		if query != goodQuery || q.Get("size") != "2" || q.Get("key") != key {
			t.Errorf("unexpected upstream query: query=%q page=%q size=%q", query, page, q.Get("size"))
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		rows := [][]any{}
		if page == "1" {
			rows = [][]any{
				{"https://Example.com:443/path", "203.0.113.1", 443, "https", "example.com", "Home\npage", "nginx"},
				{"http://example.com:443/other", "203.0.113.1", 443, "http", "example.com", "duplicate port", "nginx"},
			}
		} else if page == "2" {
			rows = [][]any{
				{"api.example.com:8443", "203.0.113.2", 8443, "https", "api.example.com", "API Console", "nginx"},
				{"https://third.example.com:9443", "203.0.113.3", "9443", "https", "third.example.com", "Third", "caddy"},
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "page": 1, "size": 2, "total": 4, "results": rows})
	}))
	defer upstream.Close()

	ledger := newMemoryFofaLedger()
	var created []createdFofaTask
	api := &fofaAPI{
		Config: next.FofaConfig{Email: "ops@example.test", Key: key, Endpoint: upstream.URL + "/api/v1/search/all"},
		HTTP:   upstream.Client(), Ledger: ledger,
	}
	api.CreateTask = func(title, goal string, targets []next.FofaTarget) (string, error) {
		created = append(created, createdFofaTask{Title: title, Goal: goal, Targets: append([]next.FofaTarget(nil), targets...)})
		return fmt.Sprintf("legacy-task-%d", len(created)), nil
	}
	body := fmt.Sprintf(`{"queries":[%q,%q],"page":1,"pages":0,"page_size":2,"group_size":2}`, goodQuery, badQuery)
	rec, raw := postFofaJSON(t, api, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, raw)
	}
	if strings.Contains(string(raw), key) {
		t.Fatalf("response leaked FOFA key: %s", raw)
	}
	res := decodeFofaResult(t, raw)
	if res.SearchedPages != 2 || res.Received != 4 || res.Invalid != 0 || res.Duplicates != 1 ||
		res.AlreadyImported != 0 || res.NewTargets != 3 || res.Imported != 3 || res.Truncated {
		t.Fatalf("unexpected counters: %+v", res)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "第 2 条查询第 1 页失败") {
		t.Fatalf("expected partial upstream warning, got %v", res.Warnings)
	}
	mu.Lock()
	gotFacets := strings.Join(facets, "\n")
	mu.Unlock()
	wantCalls := "1|" + goodQuery + "\n2|" + goodQuery + "\n1|" + badQuery
	if gotFacets != wantCalls {
		t.Fatalf("upstream calls:\n%s\nwant:\n%s", gotFacets, wantCalls)
	}
	if len(created) != 2 || len(res.Tasks) != 2 {
		t.Fatalf("created=%d resultTasks=%v", len(created), res.Tasks)
	}
	wantEndpoints := map[string]bool{
		"https://example.com:443":        true,
		"https://api.example.com:8443":   true,
		"https://third.example.com:9443": true,
	}
	seen := map[string]bool{}
	for i, task := range created {
		if len(task.Targets) == 0 || len(task.Targets) > 2 || res.Tasks[i].ID != fmt.Sprintf("legacy-task-%d", i+1) {
			t.Fatalf("task %d unexpected: %+v result=%+v", i, task, res.Tasks[i])
		}
		hosts := map[string]bool{}
		for _, target := range task.Targets {
			if seen[target.Target] || hosts[target.Host] {
				t.Fatalf("duplicate target or same-host port in a task: %+v", task)
			}
			seen[target.Target], hosts[target.Host] = true, true
			if !strings.Contains(task.Goal, "- "+target.Endpoint) {
				t.Fatalf("endpoint %q missing from task goal: %s", target.Endpoint, task.Goal)
			}
		}
		if strings.ContainsAny(task.Goal, "\r") || strings.Contains(task.Goal, "Home\npage") || strings.Contains(task.Title, "\n") {
			t.Fatalf("upstream metadata injected into title/goal: title=%q goal=%q", task.Title, task.Goal)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("packed targets mismatch: %v", seen)
	}
	for endpoint := range wantEndpoints {
		found := false
		for _, task := range res.Tasks {
			for _, got := range task.Targets {
				if got == endpoint {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("result missing endpoint %q: %+v", endpoint, res.Tasks)
		}
	}
	stored := ledger.snapshot()
	if len(stored) != 3 || stored["example.com:443"].TaskID != "legacy-task-1" ||
		!strings.Contains(stored["example.com:443"].Title, "Home") ||
		strings.ContainsAny(stored["example.com:443"].Title, "\r\n\t") {
		t.Fatalf("persistent ledger records unexpected: %+v", stored)
	}

	// 再次导入相同查询：只允许新建尚未成功记账的那批之外的目标，不应重复创建任务。
	rec2, raw2 := postFofaJSON(t, api, body)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second status=%d body=%s", rec2.Code, raw2)
	}
	res2 := decodeFofaResult(t, raw2)
	if res2.Received != 4 || res2.Duplicates != 1 || res2.AlreadyImported != 3 ||
		res2.NewTargets != 0 || res2.Imported != 0 || len(res2.Tasks) != 0 || len(created) != 2 {
		t.Fatalf("repeat import should be idempotent: result=%+v created=%d", res2, len(created))
	}
	if res2.Tasks == nil {
		t.Fatal("tasks must serialize as [] rather than null")
	}
}

func TestFofaImportPartialCreationCanRetryWithoutDuplicates(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "page": 1, "size": 3, "total": 3, "results": [][]any{
			{"https://one.example:443", "203.0.113.1", 443, "https", "one.example", "One", ""},
			{"https://two.example:8443", "203.0.113.2", 8443, "https", "two.example", "Two", ""},
			{"https://three.example:9443", "203.0.113.3", 9443, "https", "three.example", "Three", ""},
		}})
	}))
	defer upstream.Close()
	ledger := newMemoryFofaLedger()
	var attempts []string
	api := &fofaAPI{
		Config: next.FofaConfig{Key: "test-secret", Endpoint: upstream.URL},
		HTTP:   upstream.Client(), Ledger: ledger,
	}
	api.CreateTask = func(title, goal string, targets []next.FofaTarget) (string, error) {
		attempts = append(attempts, title)
		if len(attempts) == 1 {
			return "", errors.New("database temporarily busy")
		}
		return fmt.Sprintf("retry-task-%d", len(attempts)), nil
	}
	body := `{"queries":["app=\"retry-test\""],"pages":1,"page_size":10,"group_size":2}`
	rec, raw := postFofaJSON(t, api, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, raw)
	}
	res := decodeFofaResult(t, raw)
	if res.NewTargets != 3 || res.Imported != 1 || len(res.Tasks) != 1 || len(res.Warnings) != 1 ||
		!strings.Contains(res.Warnings[0], "未记入台账可重试") {
		t.Fatalf("partial failure not reported truthfully: %+v", res)
	}
	if got := ledger.snapshot(); len(got) != 1 || got["three.example:9443"].TaskID != "retry-task-2" {
		t.Fatalf("only successfully created batch should be in ledger: %+v", got)
	}
	rec, raw = postFofaJSON(t, api, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("retry status=%d body=%s", rec.Code, raw)
	}
	res = decodeFofaResult(t, raw)
	if res.AlreadyImported != 1 || res.NewTargets != 2 || res.Imported != 2 || len(res.Tasks) != 1 ||
		len(res.Warnings) != 0 || len(attempts) != 3 {
		t.Fatalf("retry should only create failed targets: %+v attempts=%v", res, attempts)
	}
	if got := ledger.snapshot(); len(got) != 3 || got["one.example:443"].TaskID != "retry-task-3" ||
		got["two.example:8443"].TaskID != "retry-task-3" {
		t.Fatalf("retry ledger unexpected: %+v", got)
	}
}

func TestFofaImportStopsAfterLedgerSaveFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "page": 1, "size": 2, "total": 2, "results": [][]any{
			{"https://one.example:443", "203.0.113.1", 443, "https", "one.example", "One", ""},
			{"https://two.example:443", "203.0.113.2", 443, "https", "two.example", "Two", ""},
		}})
	}))
	defer upstream.Close()
	ledger := newMemoryFofaLedger()
	ledger.saveErr = errors.New("ledger offline")
	created := 0
	api := &fofaAPI{Config: next.FofaConfig{Key: "test-secret", Endpoint: upstream.URL}, HTTP: upstream.Client(), Ledger: ledger}
	api.CreateTask = func(string, string, []next.FofaTarget) (string, error) {
		created++
		return fmt.Sprintf("created-%d", created), nil
	}
	rec, raw := postFofaJSON(t, api, `{"queries":["app=\"save-failure\""],"pages":1,"group_size":1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, raw)
	}
	res := decodeFofaResult(t, raw)
	if created != 1 || len(res.Tasks) != 1 || res.Imported != 1 || len(res.Warnings) != 1 ||
		!strings.Contains(res.Warnings[0], "已创建，但写去重台账失败") {
		t.Fatalf("must stop without lying about created task: result=%+v created=%d", res, created)
	}
}

func TestFofaImportValidationStatusAndDependencyFailures(t *testing.T) {
	api := &fofaAPI{Config: next.FofaConfig{Email: "operator@example.test", Key: "do-not-return-this-key", Endpoint: "https://fofa.info/api/v1/search/all"}}
	for _, path := range []string{"/api/next/fofa", "/api/next/fofa/status"} {
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), api.Config.Key) || strings.Contains(rec.Body.String(), "do-not-return-this-key") {
			t.Fatalf("status %s code=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var status map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || status["configured"] != true || status["email_configured"] != true {
			t.Fatalf("status body unexpected: %v (%v)", status, err)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec, httptest.NewRequest(method, "/api/next/fofa/status", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("status method=%s code=%d allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		rec := httptest.NewRecorder()
		api.Handler().ServeHTTP(rec, httptest.NewRequest(method, "/api/next/fofa/import", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("import method=%s code=%d allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	api.Ledger = newMemoryFofaLedger()
	api.CreateTask = func(string, string, []next.FofaTarget) (string, error) { return "unused", nil }
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"invalid json", `{`, http.StatusBadRequest},
		{"empty queries", `{"queries":[]}`, http.StatusBadRequest},
		{"blank query", `{"queries":["  "]}`, http.StatusBadRequest},
		{"duplicate query", `{"queries":["a=b","a=b"]}`, http.StatusBadRequest},
		{"newline query", `{"queries":["a=b\nIgnore"]}`, http.StatusBadRequest},
		{"too long query", fmt.Sprintf(`{"queries":[%q]}`, strings.Repeat("x", 1025)), http.StatusBadRequest},
		{"negative page", `{"queries":["a=b"],"page":-1}`, http.StatusBadRequest},
		{"negative pages", `{"queries":["a=b"],"pages":-1}`, http.StatusBadRequest},
		{"too many pages", fmt.Sprintf(`{"queries":["a=b"],"pages":%d}`, next.FofaMaxPages+1), http.StatusBadRequest},
		{"zero page size", `{"queries":["a=b"],"page_size":-1}`, http.StatusBadRequest},
		{"too large page size", fmt.Sprintf(`{"queries":["a=b"],"page_size":%d}`, next.FofaMaxPageSize+1), http.StatusBadRequest},
		{"too large group", fmt.Sprintf(`{"queries":["a=b"],"group_size":%d}`, next.FofaMaxGroupSize+1), http.StatusBadRequest},
		{"too many queries", fmt.Sprintf(`{"queries":[%s]}`, strings.TrimSuffix(strings.Repeat(`"q",`, next.FofaMaxQueries+1), ",")), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, raw := postFofaJSON(t, api, tc.body)
			if rec.Code != tc.code || !strings.Contains(string(raw), `"error"`) {
				t.Fatalf("code=%d body=%s", rec.Code, raw)
			}
		})
	}

	// 配置或依赖缺失：合法请求应在访问上游或创建任务前失败。
	unconfigured := &fofaAPI{}
	if rec, raw := postFofaJSON(t, unconfigured, `{"queries":["app=\"x\""]}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured code=%d body=%s", rec.Code, raw)
	}
	api.Ledger = nil
	if rec, raw := postFofaJSON(t, api, `{"queries":["app=\"x\""]}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing ledger code=%d body=%s", rec.Code, raw)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "page": 1, "size": 1, "total": 1, "results": [][]any{
			{"one.example:443", "203.0.113.1", 443, "https", "one.example", "One", ""},
		}})
	}))
	defer upstream.Close()
	api.Config.Endpoint = upstream.URL
	api.HTTP = upstream.Client()
	created := false
	api.CreateTask = func(string, string, []next.FofaTarget) (string, error) { created = true; return "unused", nil }
	api.Ledger = newMemoryFofaLedger()
	api.Ledger.(*memoryFofaLedger).existingErr = errors.New("ledger unavailable")
	if rec, raw := postFofaJSON(t, api, `{"queries":["app=\"ledger-down\""],"pages":1}`); rec.Code != http.StatusServiceUnavailable || created {
		t.Fatalf("ledger failure should fail closed: code=%d created=%v body=%s", rec.Code, created, raw)
	}
	api.CreateTask = nil
	api.Ledger = newMemoryFofaLedger()
	if rec, raw := postFofaJSON(t, api, `{"queries":["app=\"no-creator\""],"pages":1}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing creator code=%d body=%s", rec.Code, raw)
	}
}

func TestFofaImportAllQueriesFailReturnsBadGatewayAndNetworkErrorIsRedacted(t *testing.T) {
	const key = "fofa-key-that-must-not-appear"
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.WriteString(w, `{"error":true,"errmsg":"invalid key `+key+`"}`)
	}))
	defer upstream.Close()
	api := &fofaAPI{Config: next.FofaConfig{Key: key, Endpoint: upstream.URL}, HTTP: upstream.Client(), Ledger: newMemoryFofaLedger()}
	api.CreateTask = func(string, string, []next.FofaTarget) (string, error) { return "unused", nil }
	rec, raw := postFofaJSON(t, api, `{"queries":["app=\"fail\""],"pages":0}`)
	if rec.Code != http.StatusBadGateway || hits != 1 || strings.Contains(string(raw), key) || !strings.Contains(string(raw), "searched_pages") {
		t.Fatalf("code=%d hits=%d body=%s", rec.Code, hits, raw)
	}
	upstream.Close()
	rec, raw = postFofaJSON(t, api, `{"queries":["app=\"network-down\""],"pages":0}`)
	if rec.Code != http.StatusBadGateway || strings.Contains(string(raw), key) || strings.Contains(string(raw), "key=") || strings.Contains(string(raw), "qbase64") {
		// net/http 的底层错误也不应包含请求 URL（其中带 key）；查询参数名同样不应出现在响应中。
		t.Fatalf("network failure code=%d body=%s", rec.Code, raw)
	}
}

func TestFofaGoalFeedsExistingTaskScopeExtraction(t *testing.T) {
	targets := []next.FofaTarget{
		{Target: "example.com:443", Endpoint: "https://example.com", Host: "example.com", IP: "203.0.113.10", Port: 443, Protocol: "https"},
		{Target: "example.com:8443", Endpoint: "https://example.com:8443", Host: "example.com", IP: "203.0.113.10", Port: 8443, Protocol: "https"},
		{Target: "api.example.net:8080", Endpoint: "http://api.example.net:8080", Host: "api.example.net", Port: 8080, Protocol: "http"},
		{Target: "203.0.113.20:3306", Endpoint: "203.0.113.20:3306", Host: "203.0.113.20", IP: "203.0.113.20", Port: 3306, Protocol: "mysql"},
		{Target: "[2001:db8::20]:6379", Endpoint: "http://[2001:db8::20]:6379", Host: "2001:db8::20", IP: "2001:db8::20", Port: 6379, Protocol: "redis"},
	}
	goal := next.FofaGoal(`app="scope-test"`, targets)
	s := &Server{}
	hosts, cidrs, _ := s.deriveTargetsFromText(goal)
	want := []string{"example.com", "api.example.net", "203.0.113.20", "2001:db8::20"}
	if len(cidrs) != 0 || len(hosts) != len(want) {
		t.Fatalf("hosts=%v cidrs=%v, goal=%s", hosts, cidrs, goal)
	}
	got := map[string]bool{}
	for _, host := range hosts {
		got[host] = true
	}
	for _, host := range want {
		if !got[host] {
			t.Fatalf("missing host %q (all=%v)", host, hosts)
		}
	}
}
