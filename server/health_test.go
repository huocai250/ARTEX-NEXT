package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthGateAndResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		gate bool
		auth string
		want int
	}{
		{name: "gate disabled", want: http.StatusOK},
		{name: "anonymous", gate: true, want: http.StatusUnauthorized},
		{name: "wrong credentials", gate: true, auth: "wrong", want: http.StatusUnauthorized},
		{name: "valid credentials", gate: true, auth: "basic", want: http.StatusOK},
		{name: "valid gate cookie", gate: true, auth: "cookie", want: http.StatusOK},
		{name: "admin JWT only", gate: true, auth: "jwt", want: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := basicAuthTestServer(t)
			var cookie *http.Cookie
			if tc.gate {
				w := saveBasicAuthForTest(s, `{"enabled":true,"username":"entry","password":"test-pass"}`)
				if w.Code != http.StatusOK {
					t.Fatalf("enable gate: %d %s", w.Code, w.Body.String())
				}
				cookie = w.Result().Cookies()[0]
			}
			h := s.Handler()
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				t.Run(method, func(t *testing.T) {
					r := httptest.NewRequest(method, "/api/health", nil)
					switch tc.auth {
					case "wrong":
						r.SetBasicAuth("entry", "wrong-password")
					case "basic":
						r.SetBasicAuth("entry", "test-pass")
					case "cookie":
						r.AddCookie(cookie)
					case "jwt":
						token, err := signJWT(s.jwtKey)
						if err != nil {
							t.Fatal(err)
						}
						r.Header.Set("Authorization", "Bearer "+token)
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != tc.want {
						t.Fatalf("status=%d want=%d: %s", w.Code, tc.want, w.Body.String())
					}
					if w.Header().Get("Cache-Control") != "no-store" {
						t.Fatal("health response must not be cached")
					}
					var body map[string]any
					if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
						t.Fatal(err)
					}
					if tc.want == http.StatusUnauthorized {
						if w.Header().Get("WWW-Authenticate") != `Basic realm="Restricted", charset="UTF-8"` {
							t.Fatal("health must require Basic Auth")
						}
						for _, field := range []string{"ok", "service", "version"} {
							if _, exists := body[field]; exists {
								t.Fatalf("unauthenticated health exposed %s: %s", field, w.Body.String())
							}
						}
						return
					}
					if w.Header().Get("WWW-Authenticate") != "" || len(body) != 1 || body["ok"] != true {
						t.Fatalf("unexpected health response: %v %s", w.Header(), w.Body.String())
					}
				})
			}
		})
	}
}

func TestVersionRequiresAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gate   bool
		basic  bool
		token  string
		cookie bool
		want   int
	}{
		{name: "anonymous", want: http.StatusUnauthorized},
		{name: "invalid JWT", token: "invalid", want: http.StatusUnauthorized},
		{name: "valid JWT", token: "valid", want: http.StatusOK},
		{name: "valid JWT cookie", token: "valid", cookie: true, want: http.StatusOK},
		{name: "gate anonymous", gate: true, want: http.StatusUnauthorized},
		{name: "gate Basic Auth only", gate: true, basic: true, want: http.StatusUnauthorized},
		{name: "gate JWT only", gate: true, token: "valid", want: http.StatusUnauthorized},
		{name: "gate invalid JWT", gate: true, basic: true, token: "invalid", want: http.StatusUnauthorized},
		{name: "gate both credentials", gate: true, basic: true, token: "valid", cookie: true, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := basicAuthTestServer(t)
			if tc.gate {
				w := saveBasicAuthForTest(s, `{"enabled":true,"username":"entry","password":"test-pass"}`)
				if w.Code != http.StatusOK {
					t.Fatalf("enable gate: %d %s", w.Code, w.Body.String())
				}
			}
			r := httptest.NewRequest(http.MethodGet, "/api/version", nil)
			if tc.basic {
				r.SetBasicAuth("entry", "test-pass")
			}
			token := tc.token
			if token == "valid" {
				var err error
				token, err = signJWT(s.jwtKey)
				if err != nil {
					t.Fatal(err)
				}
			}
			if token != "" {
				if tc.cookie {
					r.AddCookie(&http.Cookie{Name: "artex_token", Value: token})
				} else {
					r.Header.Set("Authorization", "Bearer "+token)
				}
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status=%d want=%d: %s", w.Code, tc.want, w.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if tc.want != http.StatusOK {
				if _, ok := body["version"]; ok {
					t.Fatalf("unauthorized request exposed version: %s", w.Body.String())
				}
				return
			}
			if len(body) != 1 || body["version"] != BuildVersion {
				t.Fatalf("unexpected authenticated version: %s", w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("version response must not be cached")
			}
		})
	}
}

// TestHealthReallyChecksDB: health must fail (503, ok=false, no leaked detail)
// when the DB ping fails, when no DB is configured at all, and must respect
// request-context cancellation instead of hanging on a stuck ping.
func TestHealthReallyChecksDB(t *testing.T) {
	// Ping failure -> 503.
	s, _ := basicAuthTestServer(t)
	s.healthPing = func(context.Context) error { return errors.New("dial postgres: connection refused (secret-dsn)") }
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("ping failure status=%d, want 503: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1 || body["ok"] != false {
		t.Fatalf("unhealthy body=%s, want exactly {\"ok\":false}", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "secret-dsn") {
		t.Fatal("health leaked DB error detail")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unhealthy response must not be cached")
	}

	// No DB configured (no ping override, no manager) -> 503, not static ok.
	s2, _ := basicAuthTestServer(t)
	s2.healthPing = nil
	w = httptest.NewRecorder()
	s2.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no-DB status=%d, want 503: %s", w.Code, w.Body.String())
	}

	// Stuck ping + cancelled request context -> returns promptly with 503.
	s3, _ := basicAuthTestServer(t)
	s3.healthPing = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil).WithContext(ctx)
	w = httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s3.Handler().ServeHTTP(w, r); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("health hung on stuck ping despite cancelled context")
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cancelled status=%d, want 503", w.Code)
	}
}
