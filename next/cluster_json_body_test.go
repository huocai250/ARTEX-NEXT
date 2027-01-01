package next

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClusterJSONBodyIsBoundedAndSingleValued(t *testing.T) {
	type payload struct {
		X int `json:"x"`
	}
	run := func(body string) (payload, error) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/next/cluster/register", strings.NewReader(body))
		var got payload
		err := decodeJSONBody(httptest.NewRecorder(), req, &got)
		return got, err
	}
	if got, err := run(" \n{\"x\":7}\t"); err != nil || got.X != 7 {
		t.Fatalf("valid JSON with surrounding whitespace rejected: %+v %v", got, err)
	}
	if _, err := run(`{"x":7} {"x":8}`); err == nil || !strings.Contains(err.Error(), "只能包含一个 JSON 值") {
		t.Fatalf("multiple JSON values not rejected explicitly: %v", err)
	}
	if _, err := run(`{"x":7`); err == nil {
		t.Fatal("truncated JSON should fail")
	}
	oversized := `{"x":7,"padding":"` + strings.Repeat("a", int(maxJSONRequestBodyBytes)) + `"}`
	if _, err := run(oversized); err == nil {
		t.Fatal("oversized JSON should fail")
	} else {
		var tooLarge *http.MaxBytesError
		if !errors.As(err, &tooLarge) {
			t.Fatalf("oversized body should return MaxBytesError, got %T %v", err, err)
		}
	}
}
