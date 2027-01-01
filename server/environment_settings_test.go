package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
)

type fakeEnvironmentSettingsSource struct {
	view       config.RuntimeSettingsView
	updateView config.RuntimeSettingsView
	updateErr  error
	calls      int
	expected   uint64
	changes    map[string]*string
}

func (f *fakeEnvironmentSettingsSource) View() config.RuntimeSettingsView { return f.view }

func (f *fakeEnvironmentSettingsSource) Update(expected uint64, changes map[string]*string) (config.RuntimeSettingsView, error) {
	f.calls++
	f.expected = expected
	f.changes = changes
	if f.updateErr != nil {
		return config.RuntimeSettingsView{}, f.updateErr
	}
	return f.updateView, nil
}

func TestEnvironmentSettingsHandlerReadsAndUpdates(t *testing.T) {
	source := &fakeEnvironmentSettingsSource{
		view: config.RuntimeSettingsView{Revision: 3, Items: []config.RuntimeEnvItem{{
			Name: "DEEPSEEK_API_KEY", Secret: true, HasValue: true, Editable: true, Kind: "secret", Apply: "restart",
		}}},
		updateView: config.RuntimeSettingsView{Revision: 4},
	}
	restarted := 0
	handler := newEnvironmentSettingsHandler(source, func() { restarted++ })
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := serve(http.MethodGet, "/api/settings/environment", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET status=%d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-value") || !strings.Contains(rec.Body.String(), `"revision":3`) {
		t.Fatalf("GET body=%s", rec.Body.String())
	}

	newValue := "Agent/2.0"
	rec = serve(http.MethodPut, "/api/settings/environment",
		`{"expected_revision":3,"values":{"ARTEX_HTTP_USER_AGENT":"Agent/2.0","DEEPSEEK_API_KEY":null}}`)
	if rec.Code != http.StatusOK || source.calls != 1 || source.expected != 3 ||
		source.changes["ARTEX_HTTP_USER_AGENT"] == nil || *source.changes["ARTEX_HTTP_USER_AGENT"] != newValue {
		t.Fatalf("PUT status=%d calls=%d source=%+v body=%s", rec.Code, source.calls, source, rec.Body.String())
	}
	if value, present := source.changes["DEEPSEEK_API_KEY"]; !present || value != nil {
		t.Fatalf("explicit reset was not preserved: %#v", source.changes)
	}
	if restarted != 0 {
		t.Fatal("saving settings unexpectedly restarted the process")
	}

	rec = serve(http.MethodPost, "/api/settings/environment/restart", "")
	if rec.Code != http.StatusAccepted || restarted != 1 || !strings.Contains(rec.Body.String(), `"restarting":true`) {
		t.Fatalf("restart status=%d count=%d body=%s", rec.Code, restarted, rec.Body.String())
	}
}

func TestEnvironmentSettingsHandlerRejectsMalformedAndConflictingUpdates(t *testing.T) {
	newConflict := func() error {
		return &config.RuntimeEnvUpdateError{Conflict: true, Expected: 1, Actual: 4}
	}
	tests := []struct {
		name     string
		method   string
		body     string
		err      error
		wantCode int
		code     string
	}{
		{"unknown field", http.MethodPut, `{"expected_revision":1,"values":{},"extra":true}`, nil, 400, "invalid_request"},
		{"missing expected revision", http.MethodPut, `{"values":{}}`, nil, 400, "invalid_request"},
		{"missing values", http.MethodPut, `{"expected_revision":1}`, nil, 400, "invalid_request"},
		{"values wrong shape", http.MethodPut, `{"expected_revision":1,"values":{"ARTEX_PORT":8787}}`, nil, 400, "invalid_request"},
		{"trailing object", http.MethodPut, `{"expected_revision":1,"values":{}}{"x":1}`, nil, 400, "invalid_request"},
		{"stale revision", http.MethodPut, `{"expected_revision":1,"values":{}}`, newConflict(), 409, "revision_conflict"},
		{"invalid environment values", http.MethodPut, `{"expected_revision":1,"values":{"ARTEX_PORT":"bad"}}`,
			&config.RuntimeEnvUpdateError{Fields: map[string]string{"ARTEX_PORT": "端口无效"}}, 400, "invalid_environment"},
		{"persistence failure", http.MethodPut, `{"expected_revision":1,"values":{}}`, os.ErrPermission, 500, "settings_save_failed"},
		{"method not allowed", http.MethodDelete, "", nil, 405, "method_not_allowed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			source := &fakeEnvironmentSettingsSource{updateErr: tc.err}
			handler := newEnvironmentSettingsHandler(source, nil)
			req := httptest.NewRequest(tc.method, "/api/settings/environment", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var envelope map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("non-JSON error response: %v body=%s", err, rec.Body.String())
			}
			if rec.Code != tc.wantCode || envelope["code"] != tc.code {
				t.Fatalf("status=%d code=%v body=%s, want %d %s", rec.Code, envelope["code"], rec.Body.String(), tc.wantCode, tc.code)
			}
			if _, leaked := envelope["request_id"]; !leaked {
				t.Fatalf("error envelope missing request_id: %s", rec.Body.String())
			}
			if tc.name == "persistence failure" && strings.Contains(rec.Body.String(), "permission denied") {
				t.Fatal("raw persistence error leaked to client")
			}
		})
	}
}

func TestEnvironmentSettingsHandlerUnavailableWithoutManager(t *testing.T) {
	handler := newEnvironmentSettingsHandler(nil, func() {})
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/settings/environment"},
		{http.MethodPut, "/api/settings/environment"},
		{http.MethodPost, "/api/settings/environment/restart"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestEnvironmentSettingsHTTPEndToEndRedactionConflictAndPersistence(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "fresh-api-secret-must-not-leak")
	t.Setenv("ARTEX_HTTP_USER_AGENT", "OriginalAgent/1.0")
	dir := t.TempDir()
	manager := config.NewRuntimeSettings(dir)
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	handler := newEnvironmentSettingsHandler(manager, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings/environment", nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "fresh-api-secret-must-not-leak") {
		t.Fatalf("GET leaked baseline secret or failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	update := `{"expected_revision":0,"values":{"ARTEX_HTTP_USER_AGENT":"UpdatedAgent/2.0","DEEPSEEK_API_KEY":"new-secret-must-not-leak"}}`
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings/environment", strings.NewReader(update)))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "new-secret-must-not-leak") {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	if value, ok := os.LookupEnv("ARTEX_HTTP_USER_AGENT"); !ok || value != "UpdatedAgent/2.0" {
		t.Fatalf("hot setting not applied: (%q,%v)", value, ok)
	}
	if value, ok := os.LookupEnv("DEEPSEEK_API_KEY"); !ok || value != "fresh-api-secret-must-not-leak" {
		t.Fatalf("restart-class secret changed before restart: (%q,%v)", value, ok)
	}
	var view config.RuntimeSettingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil || view.Revision != 1 {
		t.Fatalf("updated view err=%v revision=%d body=%s", err, view.Revision, rec.Body.String())
	}
	foundPending, foundHot := false, false
	for _, item := range view.Items {
		if item.Name == "DEEPSEEK_API_KEY" && item.Secret && item.PendingRestart && item.Overridden {
			foundPending = true
		}
		if item.Name == "ARTEX_HTTP_USER_AGENT" && !item.PendingRestart && item.Kind != "" {
			foundHot = true
		}
	}
	if !foundPending || !foundHot {
		t.Fatalf("updated response omitted pending/hot metadata: %s", rec.Body.String())
	}

	// A second client still holding revision 0 must not overwrite the change
	// above. Its attempted value must not reach the process env.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings/environment",
		strings.NewReader(`{"expected_revision":0,"values":{"ARTEX_HTTP_USER_AGENT":"StaleClient/9"}}`)))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"actual_revision":1`) {
		t.Fatalf("stale write status=%d body=%s", rec.Code, rec.Body.String())
	}
	if value := os.Getenv("ARTEX_HTTP_USER_AGENT"); value != "UpdatedAgent/2.0" {
		t.Fatalf("stale write changed process env to %q", value)
	}

	// One invalid value rejects the complete batch, including a valid sibling.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings/environment",
		strings.NewReader(`{"expected_revision":1,"values":{"ARTEX_HTTP_USER_AGENT":"ShouldNotApply/3","ARTEX_PORT":"not-a-port"}}`)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ARTEX_PORT") {
		t.Fatalf("invalid batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	if value := os.Getenv("ARTEX_HTTP_USER_AGENT"); value != "UpdatedAgent/2.0" {
		t.Fatalf("invalid batch partially applied env: %q", value)
	}

	// A fresh manager simulates process restart and proves both overlays are
	// actually durable, not just kept in the handler's memory.
	restarted := config.NewRuntimeSettings(dir)
	if err := restarted.Load(); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, item := range restarted.View().Items {
		if item.Name == "DEEPSEEK_API_KEY" && item.HasValue && !item.PendingRestart && item.Overridden && item.Value == "" {
			found++
		}
		if item.Name == "ARTEX_HTTP_USER_AGENT" && !item.PendingRestart && item.Overridden {
			found++
		}
	}
	if restarted.View().Revision != 1 || found != 2 {
		t.Fatalf("restarted manager did not restore overlays: revision=%d found=%d", restarted.View().Revision, found)
	}
}
