package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// PATCH routes exist, so the CORS preflight must advertise PATCH or
// cross-origin PATCH requests are blocked by the browser.
func TestCORSPreflightAllowsPatch(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("preflight must not reach the next handler")
	}))
	req := httptest.NewRequest(http.MethodOptions, "/api/anything", nil)
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("Access-Control-Request-Method", http.MethodPatch)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	methods := rec.Header().Get("Access-Control-Allow-Methods")
	for _, want := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if !strings.Contains(methods, want) {
			t.Errorf("Access-Control-Allow-Methods = %q, missing %s", methods, want)
		}
	}
}

// /api/gc must not fake success while GC is unimplemented.
func TestGCNotImplemented(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/gc", nil)
	rec := httptest.NewRecorder()
	s.gc(rec, req)

	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("gc status = %d, want %d; body=%s", rec.Code, http.StatusNotImplemented, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("gc body not JSON: %v (%s)", err, rec.Body.String())
	}
	msg, _ := body["error"].(string)
	if !strings.Contains(msg, "not implemented") {
		t.Errorf("gc error = %q, want it to say not implemented", msg)
	}
	if _, ok := body["removed"]; ok {
		t.Errorf("gc body must not claim removed count: %v", body)
	}
}
