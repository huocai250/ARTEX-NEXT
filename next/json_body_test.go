package next

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBoundedJSONHelpersEnforceDeclaredLimitAndOptionalBody(t *testing.T) {
	type payload struct {
		X int `json:"x"`
	}
	request := func(body string) *http.Request {
		return httptest.NewRequest(http.MethodPost, "/api/next/test", strings.NewReader(body))
	}
	var got payload
	if err := decodeBoundedJSON(httptest.NewRecorder(), request(`{"x":1234567890}`), &got, 8); err == nil {
		t.Fatal("caller-declared smaller limit was not enforced")
	} else {
		var tooLarge *http.MaxBytesError
		if !errors.As(err, &tooLarge) {
			t.Fatalf("smaller limit should return MaxBytesError, got %T %v", err, err)
		}
	}
	if err := decodeBoundedJSON(httptest.NewRecorder(), request(""), &got, 8); err == nil {
		t.Fatal("required body accepted empty input")
	}
	got = payload{X: 9}
	if err := decodeOptionalJSON(httptest.NewRecorder(), request(""), &got, 8); err != nil {
		t.Fatalf("empty optional body rejected: %v", err)
	}
	if err := decodeOptionalJSON(httptest.NewRecorder(), request(" \n\t"), &got, 8); err != nil {
		t.Fatalf("whitespace-only optional body rejected: %v", err)
	}
	if err := decodeOptionalJSON(httptest.NewRecorder(), request(`{"x":"far too long"}`), &got, 8); err == nil {
		t.Fatal("optional helper accepted oversized body")
	} else {
		var tooLarge *http.MaxBytesError
		if !errors.As(err, &tooLarge) {
			t.Fatalf("optional smaller limit should return MaxBytesError, got %T %v", err, err)
		}
	}
	if err := decodeOptionalJSON(httptest.NewRecorder(), request(`{"x":1}{"x":2}`), &got, 1024); err == nil {
		t.Fatal("optional helper accepted a second document")
	}
	if err := decodeOptionalJSON(httptest.NewRecorder(), request(`{"x":`), &got, 1024); err == nil {
		t.Fatal("optional helper accepted malformed JSON")
	}
}
