package next

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFormAuthBoundsVerificationBodies(t *testing.T) {
	const loginForm = `<form><input name="username"><input type="password" name="password"></form>`
	oversized := strings.Repeat("padding", int(maxAuthVerifyBodyBytes/7)+32)
	scope := Scope{Hosts: []string{"127.0.0.1"}}
	acct := &TestAccountAuth{Protocol: "http-form", Username: "tester"}
	cases := []struct {
		name, want, detail string
		get, post          string
	}{
		{
			name: "oversized successful response is inconclusive",
			get:  loginForm,
			post: "<html>" + oversized + "</html>",
			want: "auth_inconclusive", detail: "验证读取上限",
		},
		{
			name: "password form beyond baseline prefix is not accepted",
			get:  oversized + loginForm,
			post: "<html>welcome</html>",
			want: "auth_inconclusive", detail: "验证读取上限",
		},
		{
			name: "full post response validates when baseline marker was in prefix",
			get:  loginForm + oversized,
			post: "<html>welcome</html>",
			want: "auth_validated", detail: "不再含密码框",
		},
		{
			name: "password marker in truncated post response still rejects",
			get:  loginForm,
			post: loginForm + oversized,
			want: "auth_rejected", detail: "仍回登录表单",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					_, _ = w.Write([]byte(tc.get))
					return
				}
				_, _ = w.Write([]byte(tc.post))
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := httpFormVerify(ctx, scope, srv.URL, acct, "test-only-secret")
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Fatalf("status=%q detail=%q, want %q containing %q", got.Status, got.Detail, tc.want, tc.detail)
			}
		})
	}
}

func TestWinRMAuthAcceptsOversizedResponseWithoutDrainingAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != `CORP\tester` || pass != "test-only-secret" {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", int(maxAuthVerifyBodyBytes)+1)))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := winrmVerify(ctx, Scope{Hosts: []string{"127.0.0.1"}}, srv.URL,
		&TestAccountAuth{Protocol: "winrm", Username: "tester", Domain: "CORP"}, "test-only-secret")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "auth_validated" {
		t.Fatalf("status=%q detail=%q", got.Status, got.Detail)
	}
}

func TestHTTPBasicAndBearerAuthAcceptOversizedResponses(t *testing.T) {
	body := strings.Repeat("x", int(maxResponseDrainBytes)+1)
	for _, protocol := range []string{"http-basic", "http-bearer"} {
		t.Run(protocol, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, pass, basicOK := r.BasicAuth()
				valid := basicOK && user == "tester" && pass == "test-only-secret"
				if protocol == "http-bearer" {
					valid = r.Header.Get("Authorization") == "Bearer test-only-secret"
				}
				if !valid {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := httpAuthVerify(ctx, Scope{Hosts: []string{"127.0.0.1"}}, srv.URL,
				&TestAccountAuth{Protocol: protocol, Username: "tester"}, "test-only-secret")
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != "auth_validated" {
				t.Fatalf("status=%q detail=%q", got.Status, got.Detail)
			}
		})
	}
}
