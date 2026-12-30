package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 18: bulk retest planning endpoint (no DB needed).
func TestPlanFindingRetestsEndpoint(t *testing.T) {
	s := &Server{}
	body := `{"candidates":[
		{"finding_id":1,"status":"fixed","severity":"low","last_retest_at":"2020-01-01T00:00:00Z"},
		{"finding_id":2,"status":"fixed","severity":"critical","active_retest":true},
		{"finding_id":3,"status":"confirmed","severity":"high"}
	],"interval_hours":168}`
	rec := httptest.NewRecorder()
	s.planFindingRetests(rec, httptest.NewRequest(http.MethodPost, "/api/exploration/findings/retests/plan", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	var resp struct {
		Count   int `json:"count"`
		Planned []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"planned"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Count != 2 || resp.Planned[0].FindingID != 3 || resp.Planned[1].FindingID != 1 {
		t.Fatalf("resp=%+v", resp)
	}
}

// 20: DB asset snapshots must never carry credentials into diffs/notifications.
func TestDBAssetSnapshotExcludesAuth(t *testing.T) {
	code := 200
	snap := dbAssetSnapshot(&db.Asset{
		ID: 7, Type: "http_service", URL: "https://a.example.com", StatusCode: &code,
		PageTitle: "A", Technologies: []string{"nginx"},
		Auth:  []map[string]any{{"username": "admin", "password": "secret"}},
		Extra: map[string]any{"token": "secret"},
	})
	if snap.Key != "https://a.example.com" || snap.Fields["status_code"] != 200 {
		t.Fatalf("snap=%+v", snap)
	}
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "admin") {
		t.Fatalf("snapshot leaked credentials: %s", raw)
	}
}

// 20: history endpoint lists scopes without a scope parameter.
func TestAssetWatchHistoryScopes(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.assetWatchHistory(rec, httptest.NewRequest(http.MethodGet, "/api/assets/watch/history", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "scopes") {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
}
