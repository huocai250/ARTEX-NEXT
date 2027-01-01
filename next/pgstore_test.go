// Phase 9 PGStore fake DB 测试（作者：火柴(huocai250)）。无真实 PG 时验证 SQL 路径。
package next

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeRows struct {
	data [][]any
	i    int
}

func (r *fakeRows) Next() bool {
	if r.i >= len(r.data) {
		return false
	}
	r.i++
	return true
}
func (r *fakeRows) Scan(dest ...any) error {
	row := r.data[r.i-1]
	for i, d := range dest {
		switch p := d.(type) {
		case *int:
			*p = row[i].(int)
		case *int64:
			*p = row[i].(int64)
		case *sql.NullTime:
			*p = row[i].(sql.NullTime)
		case *string:
			*p = row[i].(string)
		case *bool:
			*p = row[i].(bool)
		case *float64:
			*p = row[i].(float64)
		case *time.Time:
			*p = row[i].(time.Time)
		case *sql.NullString:
			if row[i] == nil {
				p.Valid = false
			} else {
				p.String = row[i].(string)
				p.Valid = true
			}
		default:
			return errors.New("unsupported scan")
		}
	}
	return nil
}
func (r *fakeRows) Close() error { return nil }
func (r *fakeRows) Err() error   { return nil }

type fakePGDB struct {
	execs    []string
	applied  map[int]string
	quota    map[string]int
	limit    int
	txCount  int
	fofaRows [][]any
	fofaExec [][]any
}

func newFakePGDB() *fakePGDB { return &fakePGDB{applied: map[int]string{}, quota: map[string]int{}} }

func (f *fakePGDB) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	f.execs = append(f.execs, q)
	if strings.Contains(q, "INSERT INTO next_schema_migrations") {
		f.applied[args[0].(int)] = args[2].(string)
	}
	if strings.Contains(q, "DELETE FROM next_schema_migrations") {
		delete(f.applied, args[0].(int))
	}
	if strings.Contains(q, "DROP TABLE IF EXISTS next_schema_migrations") {
		f.applied = map[int]string{}
	}
	if strings.Contains(q, "INSERT INTO next_fofa_targets") {
		f.fofaExec = append(f.fofaExec, args)
	}
	return nil, nil
}
func (f *fakePGDB) QueryContext(ctx context.Context, q string, args ...any) (RowsI, error) {
	switch {
	case strings.Contains(q, "FROM next_schema_migrations"):
		var data [][]any
		for v, sum := range f.applied {
			data = append(data, []any{v, sum})
		}
		return &fakeRows{data: data}, nil
	case strings.Contains(q, "next_agent_quota") && strings.Contains(q, "RETURNING"):
		key := args[0].(string) + "|" + args[1].(string)
		limit := 0
		if len(args) > 2 {
			limit = args[2].(int)
		}
		if limit > 0 && f.quota[key] >= limit {
			return &fakeRows{}, nil
		}
		f.quota[key]++
		return &fakeRows{data: [][]any{{f.quota[key]}}}, nil
	case strings.Contains(q, "to_regclass"):
		return &fakeRows{data: [][]any{{false}}}, nil
	case strings.Contains(q, "FROM next_usage") && strings.Contains(q, "GROUP BY"):
		return &fakeRows{}, nil
	case strings.Contains(q, "FROM next_usage") && strings.Contains(q, "ORDER BY created_at DESC"):
		return &fakeRows{}, nil
	case strings.Contains(q, "FROM next_usage") && strings.Contains(q, "sum(input_tokens)"):
		// UsageSummary 聚合列序见 usage_summary.go（Stats 的 count(*) 走下面）。
		return &fakeRows{data: [][]any{{int64(2), int64(100), int64(50),
			int64(0), int64(0), int64(0), 0.01, int64(0), int64(0),
			int64(0), int64(0), int64(0)}}}, nil
	case strings.Contains(q, "FROM next_fofa_targets"):
		return &fakeRows{data: f.fofaRows}, nil
	case strings.Contains(q, "count(*)"):
		return &fakeRows{data: [][]any{{3}}}, nil
	default:
		return &fakeRows{}, nil
	}
}
func (f *fakePGDB) BeginTx(ctx context.Context, opts *sql.TxOptions) (TxI, error) {
	f.txCount++
	return &fakeTx{f: f}, nil
}

type fakeTx struct{ f *fakePGDB }

func (t *fakeTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return t.f.ExecContext(ctx, q, args...)
}
func (t *fakeTx) QueryContext(ctx context.Context, q string, args ...any) (RowsI, error) {
	return t.f.QueryContext(ctx, q, args...)
}
func (t *fakeTx) Commit() error   { return nil }
func (t *fakeTx) Rollback() error { return nil }

func TestPGMigrateAndRollback(t *testing.T) {
	f := newFakePGDB()
	s := &PGStore{DB: f}
	done, err := s.Migrate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 12 || f.txCount != 12 { // 0001-0012
		t.Fatalf("migrate done=%v tx=%d", done, f.txCount)
	}
	// 幂等：再跑无待迁移
	done, err = s.Migrate(context.Background())
	if err != nil || len(done) != 0 {
		t.Fatalf("idempotent done=%v err=%v", done, err)
	}
	// 备份点已记
	found := false
	for _, q := range f.execs {
		if strings.Contains(q, "INSERT INTO next_migration_backups") {
			found = true
		}
	}
	if !found {
		t.Fatal("backup point not recorded")
	}
	rolled, err := s.RollbackTo(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolled) != 7 || rolled[0] != 12 || rolled[1] != 11 || rolled[2] != 10 || rolled[3] != 9 || rolled[4] != 8 || rolled[5] != 7 || rolled[6] != 6 {
		t.Fatalf("rollback=%v", rolled)
	}
	if _, ok := f.applied[7]; ok {
		t.Fatal("v7 still applied")
	}
}

func TestPGQuotaAndStores(t *testing.T) {
	f := newFakePGDB()
	s := &PGStore{DB: f}
	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		used, err := s.Consume(ctx, "task-1", AgentAdvisor, 2)
		if err != nil || used != i {
			t.Fatalf("consume %d used=%d err=%v", i, used, err)
		}
	}
	// 旧的代理配额上限已移除；超出历史 limit 仍只记录真实用量，不拒绝调用。
	used, err := s.Consume(ctx, "task-1", AgentAdvisor, 2)
	if err != nil || used != 3 {
		t.Fatalf("legacy quota must only account usage: used=%d err=%v", used, err)
	}
	if err := s.SaveEntries(ctx, "task-1", []SurfaceEntry{{ID: "e1", AssetID: "a1", EvidenceRef: "ev1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveToolAudit(ctx, ToolAuditRecord{TaskID: "task-1", ToolName: "dns_lookup",
		Risk: "LOW", Status: "denied", Reason: "token=abc123"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(&Task{ID: "task-1", Title: "t", State: TaskRunning,
		Scope: Scope{Domains: []string{"example.com"}}, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	stats, err := s.Stats(ctx)
	if err != nil || stats["tasks"] != 3 {
		t.Fatalf("stats=%v err=%v", stats, err)
	}
}

func TestQueryAPI(t *testing.T) {
	f := newFakePGDB()
	s := &PGStore{DB: f}
	tasks := NewTaskManager(s)
	api := &QueryAPI{Store: s, Tasks: tasks}
	h := api.Handler()
	// 创建任务（范围门控已移除：空 scope 也可创建）
	req := httptest.NewRequest("POST", "/api/next/tasks", strings.NewReader(`{"title":"x","scope":{}}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("empty scope code=%d", rec.Code)
	}
	req = httptest.NewRequest("POST", "/api/next/tasks",
		strings.NewReader(`{"title":"x","scope":{"domains":["example.com"],"subject":"测试单位","record":"AUTH-1"}}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create code=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/next/stats", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("stats code=%d", rec.Code)
	}
	// 无 store 明确 503
	api2 := &QueryAPI{Tasks: tasks}
	req = httptest.NewRequest("GET", "/api/next/stats", nil)
	rec = httptest.NewRecorder()
	api2.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no store code=%d", rec.Code)
	}
}
