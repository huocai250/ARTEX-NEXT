package observability

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPRequestLoggingUsesLiveBooleanDialect(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelInfo}))
	rec := NewRecorder(time.Second)
	handler := MiddlewareWith(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), rec, logger)
	request := func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/settings/environment", nil))
		if response.Code != http.StatusNoContent {
			t.Fatalf("status=%d, want 204", response.Code)
		}
	}

	t.Setenv("ARTEX_LOG_HTTP", "off")
	request()
	if strings.Contains(output.String(), "http request") {
		t.Fatalf("disabled request logging emitted output: %s", output.String())
	}

	// Both the unified true spellings and re-evaluation on the next request
	// matter: an enum-validated hot toggle that only recognized "1" would lie.
	for _, value := range []string{"yes", "on", "1"} {
		output.Reset()
		t.Setenv("ARTEX_LOG_HTTP", value)
		request()
		if !strings.Contains(output.String(), "http request") {
			t.Fatalf("ARTEX_LOG_HTTP=%q emitted no successful request log: %s", value, output.String())
		}
	}

	output.Reset()
	t.Setenv("ARTEX_LOG_HTTP", "no")
	request()
	if strings.Contains(output.String(), "http request") {
		t.Fatalf("turning logging off did not take effect on the next request: %s", output.String())
	}
}
