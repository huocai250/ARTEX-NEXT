package next

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type redirectProbeTransport struct {
	location string
	seen     []*http.Request
}

func (rt *redirectProbeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.seen = append(rt.seen, req.Clone(req.Context()))
	if len(rt.seen) == 1 {
		return &http.Response{
			StatusCode: http.StatusFound,
			Status:     "302 Found",
			Header:     http.Header{"Location": []string{rt.location}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    req,
	}, nil
}

func TestProviderRedirectDropsCredentialsOnSchemeDowngrade(t *testing.T) {
	for _, tc := range []struct {
		name     string
		location string
		wantAuth bool
	}{
		{"same-origin https keeps auth", "https://api.example.com/v1/next", true},
		{"https to http on same host strips auth", "http://api.example.com/v1/next", false},
		{"https to http on another port strips auth", "http://api.example.com:8080/v1/next", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &redirectProbeTransport{location: tc.location}
			client := providerHTTPClient(0)
			client.Transport = rt
			req, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1/models", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer provider-secret")
			req.Header.Set("X-Api-Key", "second-secret")
			req.Header.Set("X-Custom-Token", "third-secret")
			req.Header.Set("Cookie", "session=secret")
			req.Header.Set("Accept", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if len(rt.seen) != 2 {
				t.Fatalf("expected redirect to be followed once, got %d requests", len(rt.seen))
			}
			followed := rt.seen[1]
			if tc.wantAuth {
				if followed.Header.Get("Authorization") == "" || followed.Header.Get("X-Api-Key") == "" ||
					followed.Header.Get("X-Custom-Token") == "" || followed.Header.Get("Cookie") == "" {
					t.Fatalf("same-origin https redirect unexpectedly lost credentials: %v", followed.Header)
				}
				return
			}
			for _, key := range []string{"Authorization", "X-Api-Key", "X-Custom-Token", "Cookie"} {
				if got := followed.Header.Get(key); got != "" {
					t.Errorf("credential header %s leaked across redirect to %s: %q", key, followed.URL, got)
				}
			}
			if followed.Header.Get("Accept") != "application/json" {
				t.Errorf("non-sensitive Accept header should be retained, got %q", followed.Header.Get("Accept"))
			}
		})
	}
}
