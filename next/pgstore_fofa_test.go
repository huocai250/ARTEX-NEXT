package next

import (
	"context"
	"testing"
)

func TestPGStoreFofaLedger(t *testing.T) {
	f := newFakePGDB()
	f.fofaRows = [][]any{{"example.com:443"}, {"example.com:8443"}}
	s := &PGStore{DB: f}
	existing, err := s.ExistingFofaTargets(context.Background(), []string{"example.com:443", "example.com:8443", "new.example:80"})
	if err != nil {
		t.Fatal(err)
	}
	if !existing["example.com:443"] || !existing["example.com:8443"] || existing["new.example:80"] {
		t.Fatalf("existing=%v", existing)
	}
	// 空批次不应访问数据库。
	before := len(f.execs)
	if err := s.SaveFofaTargets(context.Background(), nil); err != nil || len(f.execs) != before {
		t.Fatalf("empty save touched db: %v", err)
	}
	records := []FofaTargetRecord{
		{Target: "new.example:443", Host: "new.example", IP: "203.0.113.10", Port: 443, Protocol: "https", Title: "New", SourceQuery: "domain=\"new.example\"", TaskID: "17"},
		{Target: "new.example:8443", Host: "new.example", IP: "203.0.113.10", Port: 8443, Protocol: "https", Title: "Admin", SourceQuery: "domain=\"new.example\"", TaskID: "17"},
	}
	if err := s.SaveFofaTargets(context.Background(), records); err != nil {
		t.Fatal(err)
	}
	if f.txCount != 1 || len(f.fofaExec) != 2 {
		t.Fatalf("transactions=%d inserts=%d", f.txCount, len(f.fofaExec))
	}
	got := f.fofaExec[0]
	if got[0] != "new.example:443" || got[3] != 443 || got[7] != "17" {
		t.Fatalf("first insert args=%v", got)
	}
	if err := s.SaveFofaTargets(context.Background(), []FofaTargetRecord{{Target: "new.example:443"}}); err == nil {
		t.Fatal("record without task ID must fail")
	}
}
