package next

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func withProviderResponseLimit(t *testing.T, limit int64) {
	t.Helper()
	original := maxProviderResponseBytes
	maxProviderResponseBytes = limit
	t.Cleanup(func() { maxProviderResponseBytes = original })
}

func TestHTTPAdapterRejectsOversizedSuccessfulResponse(t *testing.T) {
	withProviderResponseLimit(t, 64)
	valid := `{"choices":[{"message":{"content":"ok"}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(valid + strings.Repeat(" ", 64)))
	}))
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "bounded", Kind: "openai", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Complete(context.Background(), Request{Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err == nil || !strings.Contains(err.Error(), "响应超过 64 字节上限") {
		t.Fatalf("超限成功响应必须明确拒绝而不是解析截断 JSON: %v", err)
	}
}

func TestHTTPAdapterBoundsRedactedErrorBody(t *testing.T) {
	withProviderResponseLimit(t, 96)
	const secret = "sk-limit-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("echo " + secret + " " + strings.Repeat("e", 256)))
	}))
	defer srv.Close()
	t.Setenv("NEXT_RESPONSE_LIMIT_KEY", secret)
	a, err := NewHTTPAdapter(ProviderConfig{Name: "bounded", Kind: "openai", BaseURL: srv.URL, APIKeyEnv: "NEXT_RESPONSE_LIMIT_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Complete(context.Background(), Request{Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "truncated at configured limit") {
		t.Fatalf("超限错误体应保留状态并标注截断: %v", err)
	}
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "***") {
		t.Fatalf("有界错误体仍必须脱敏: %v", err)
	}
}

func TestMappedProviderRejectsOversizedResponse(t *testing.T) {
	withProviderResponseLimit(t, 64)
	valid := `{"output":{"text":"ok"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(valid + strings.Repeat(" ", 64)))
	}))
	defer srv.Close()
	a, err := newMappedAdapter(ProviderConfig{Name: "mapped", Kind: "custom", BaseURL: srv.URL},
		&ProviderMappingSpec{TextPath: "output.text"}, "/chat")
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.completeOnce(context.Background(), Request{Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err == nil || !strings.Contains(err.Error(), "响应超过 64 字节上限") {
		t.Fatalf("映射协议不得绕过响应上限: %v", err)
	}
}

func TestProviderErrorBoundariesCoverMappedAndStream(t *testing.T) {
	withProviderResponseLimit(t, 80)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(fmt.Sprintf("provider-down %s", strings.Repeat("z", 512))))
	}))
	defer srv.Close()

	native, err := NewHTTPAdapter(ProviderConfig{Name: "bounded-stream", Kind: "openai", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := native.StreamComplete(context.Background(), Request{Model: "u"}, func(StreamChunk) error { return nil }); err == nil ||
		!strings.Contains(err.Error(), "truncated at configured limit") {
		t.Fatalf("原生流式接口的 HTTP 错误体也必须标注截断: %v", err)
	}
	mapped, err := newMappedAdapter(ProviderConfig{Name: "bounded-mapped", Kind: "custom", BaseURL: srv.URL},
		&ProviderMappingSpec{TextPath: "output.text", StreamFormat: "ndjson"}, "/chat")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mapped.completeOnce(context.Background(), Request{Model: "u"}); err == nil ||
		!strings.Contains(err.Error(), "truncated at configured limit") {
		t.Fatalf("映射协议非 2xx 错误体也必须标注截断: %v", err)
	}
	if _, err := mapped.streamOnce(context.Background(), Request{Model: "u"}, func(StreamChunk) error { return nil }); err == nil ||
		!strings.Contains(err.Error(), "truncated at configured limit") {
		t.Fatalf("映射协议流式错误体也必须标注截断: %v", err)
	}
}

func TestProviderResponseExactlyAtLimitStillAccepted(t *testing.T) {
	valid := `{"output":{"text":"ok"}}` + strings.Repeat(" ", 32)
	withProviderResponseLimit(t, int64(len(valid)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(valid))
	}))
	defer srv.Close()
	a, err := newMappedAdapter(ProviderConfig{Name: "exact", Kind: "custom", BaseURL: srv.URL},
		&ProviderMappingSpec{TextPath: "output.text"}, "/chat")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.completeOnce(context.Background(), Request{Model: "u"})
	if err != nil || resp.Text != "ok" {
		t.Fatalf("恰好等于上限的完整响应不应被误判超限: %+v %v", resp, err)
	}
}

func withProviderStreamLimit(t *testing.T, limit int64) {
	t.Helper()
	original := maxProviderStreamResponseBytes
	maxProviderStreamResponseBytes = limit
	t.Cleanup(func() { maxProviderStreamResponseBytes = original })
}

func TestBoundedProviderStreamReaderBoundary(t *testing.T) {
	withProviderStreamLimit(t, 5)
	data, err := io.ReadAll(newBoundedProviderStream(strings.NewReader("hello")))
	if err != nil || string(data) != "hello" {
		t.Fatalf("恰好等于流上限应完整接受: %q %v", data, err)
	}
	_, err = io.ReadAll(newBoundedProviderStream(strings.NewReader("hello!")))
	if !errors.Is(err, errProviderStreamTooLarge) {
		t.Fatalf("多一个字节也必须报告流超限: %v", err)
	}
}

func TestNativeStreamStopsAtTotalByteLimit(t *testing.T) {
	withProviderStreamLimit(t, 128)
	event := `data: {"choices":[{"delta":{"content":"abcdefghij"}}]}` + "\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < 8; i++ {
			_, _ = w.Write([]byte(event))
		}
	}))
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "native-bounded", Kind: "openai", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	chunks := 0
	err = a.StreamComplete(context.Background(), Request{Model: "u"}, func(c StreamChunk) error {
		if c.Text != "" {
			chunks++
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "流式响应超过 128 字节上限") {
		t.Fatalf("原生合计流超过上限必须停止并报错: %v", err)
	}
	if chunks == 0 || chunks >= 8 {
		t.Fatalf("应在越界前交付有限的合法分片: %d", chunks)
	}
}

func TestMappedStreamStopsAtTotalByteLimit(t *testing.T) {
	withProviderStreamLimit(t, 128)
	line := `{"text":"abcdefghij"}` + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < 20; i++ {
			_, _ = w.Write([]byte(line))
		}
	}))
	defer srv.Close()
	a, err := newMappedAdapter(ProviderConfig{Name: "mapped-bounded", Kind: "custom", BaseURL: srv.URL},
		&ProviderMappingSpec{TextPath: "text", StreamFormat: "ndjson"}, "/chat")
	if err != nil {
		t.Fatal(err)
	}
	chunks := 0
	err = a.StreamComplete(context.Background(), Request{Model: "u"}, func(c StreamChunk) error {
		if c.Text != "" {
			chunks++
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "流式响应超过 128 字节上限") {
		t.Fatalf("映射合计流超过上限必须停止并报错: %v", err)
	}
	if chunks == 0 || chunks >= 20 {
		t.Fatalf("应在越界前交付有限的合法分片: %d", chunks)
	}
}
