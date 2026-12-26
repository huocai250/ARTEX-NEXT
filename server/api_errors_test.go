package server

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type errorEnvelope struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Error     string         `json:"error"`
	RequestID string         `json:"request_id"`
	Params    map[string]any `json:"params"`
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) errorEnvelope {
	t.Helper()
	var env errorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("body not JSON envelope: %v (%s)", err, rec.Body.String())
	}
	return env
}

// 信封形状 + 老前端兼容：error 与 message 同值，code/request_id 齐全，
// 响应头 X-Request-Id 与 body 一致。
func TestWriteErrEnvelopeCompat(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, http.StatusNotFound, "task not found")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
	env := decodeEnvelope(t, rec)
	if env.Code != "not_found" || env.Message != "task not found" || env.Error != "task not found" {
		t.Fatalf("envelope=%+v", env)
	}
	if env.RequestID == "" || rec.Header().Get(requestIDHeader) != env.RequestID {
		t.Fatalf("request_id body=%q header=%q", env.RequestID, rec.Header().Get(requestIDHeader))
	}
}

// 500 不直吐内部细节；策划文案/i18n key 保留；「前缀+细节」只留前缀。
func TestWriteErr500Masking(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, 500, "pq: relation \"findings\" does not exist at /srv/app/db.go:42")
	env := decodeEnvelope(t, rec)
	if env.Code != "internal" || env.Message != "服务器内部错误" || env.Error != env.Message {
		t.Fatalf("masked envelope=%+v", env)
	}
	if strings.Contains(rec.Body.String(), "pq:") || strings.Contains(rec.Body.String(), "db.go") {
		t.Fatalf("internal detail leaked: %s", rec.Body.String())
	}

	for msg, want := range map[string]string{
		"taskFiles.failed":             "taskFiles.failed",
		"streaming unsupported":        "streaming unsupported",
		"保存失败: pq: duplicate key":      "保存失败",
		"安装失败：exec: /bin/sh not found": "安装失败",
	} {
		rec := httptest.NewRecorder()
		writeErr(rec, 500, msg)
		if env := decodeEnvelope(t, rec); env.Message != want {
			t.Errorf("500 %q -> message %q, want %q", msg, env.Message, want)
		}
	}
}

// 非 500 文案不掩码（4xx 校验提示、503 不可用说明是给用户看的）。
func TestWriteErrNon500NotMasked(t *testing.T) {
	for status, wantCode := range map[int]string{
		400: "bad_request", 401: "unauthorized", 403: "forbidden",
		409: "conflict", 413: "payload_too_large", 429: "rate_limited",
		501: "not_implemented", 502: "bad_gateway", 503: "unavailable",
	} {
		rec := httptest.NewRecorder()
		writeErr(rec, status, "具体原因说明")
		env := decodeEnvelope(t, rec)
		if env.Code != wantCode || env.Message != "具体原因说明" || env.RequestID == "" {
			t.Errorf("status %d envelope=%+v, want code %s", status, env, wantCode)
		}
	}
}

// 中间件：合法入站 id 透传（头+ctx+信封一致），非法/缺失则新生成。
func TestRequestIDMiddlewarePassthroughAndGenerate(t *testing.T) {
	var ctxID string
	h := requestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxID = requestIDFromContext(r.Context())
		writeErr(w, http.StatusBadRequest, "bad")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set(requestIDHeader, "client-req_1.2:3")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get(requestIDHeader) != "client-req_1.2:3" || ctxID != "client-req_1.2:3" {
		t.Fatalf("passthrough header=%q ctx=%q", rec.Header().Get(requestIDHeader), ctxID)
	}
	if env := decodeEnvelope(t, rec); env.RequestID != "client-req_1.2:3" {
		t.Fatalf("envelope request_id=%q", env.RequestID)
	}

	for _, inbound := range []string{"", "bad id with spaces", strings.Repeat("a", 129), "注入\r\nX-Evil: 1"} {
		req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		if inbound != "" {
			req.Header.Set(requestIDHeader, inbound)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		got := rec.Header().Get(requestIDHeader)
		if got == "" || got == inbound || !validWorkerMessageRequestID(got) {
			t.Errorf("inbound %q -> generated %q", inbound, got)
		}
	}
}

// ServeMux 默认纯文本 404/405（/api/* 下）换成信封；业务 JSON 404 与
// text/plain 200（文件/报告下载）不受影响。
func TestMuxPlainErrorsBecomeEnvelope(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte("# report"))
	})
	mux.HandleFunc("GET /api/missing-thing", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "thing not found")
	})
	h := requestIDMiddleware(mux)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/nope", nil))
	if rec.Code != 404 {
		t.Fatalf("unmatched status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeEnvelope(t, rec); env.Code != "not_found" || env.RequestID == "" {
		t.Fatalf("unmatched envelope=%+v", env)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/tasks", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeEnvelope(t, rec); env.Code != "method_not_allowed" {
		t.Fatalf("method envelope=%+v", env)
	}
	if rec.Header().Get("Allow") == "" {
		t.Error("405 Allow header lost")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/missing-thing", nil))
	if env := decodeEnvelope(t, rec); env.Message != "thing not found" {
		t.Fatalf("business 404 changed: %+v", env)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/report", nil))
	if rec.Code != 200 || rec.Body.String() != "# report" {
		t.Fatalf("text 200 changed: %d %q", rec.Code, rec.Body.String())
	}
}

type hijackRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return nil, nil, nil
}

// wrapper 不能挡住 /api 下的 Hijacker 直接断言（代理/隧道劫持连接）。
func TestAPIPlainErrorWriterHijackPassthrough(t *testing.T) {
	under := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	h := requestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("Hijacker assertion failed through wrapper")
			return
		}
		_, _, _ = hj.Hijack()
	}))
	h.ServeHTTP(under, httptest.NewRequest(http.MethodConnect, "/api/proxy", nil))
	if !under.hijacked {
		t.Fatal("hijack did not reach underlying writer")
	}
}

// writeProductError 同信封且保留 params；策划好的 500 文案不掩码。
func TestWriteProductErrorEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	writeProductError(rec, 500, "auth_session_failed", "认证会话生成失败", nil)
	env := decodeEnvelope(t, rec)
	if env.Code != "auth_session_failed" || env.Message != "认证会话生成失败" ||
		env.Error != env.Message || env.RequestID == "" {
		t.Fatalf("envelope=%+v", env)
	}
}

// 裸数组列表截断标注走响应头；total 未知时不写 X-Total-Count。
func TestListTruncationHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	setListTruncationHeaders(rec, 1234, true)
	if rec.Header().Get("X-Total-Count") != "1234" || rec.Header().Get("X-Truncated") != "true" {
		t.Fatalf("headers=%v", rec.Header())
	}
	rec = httptest.NewRecorder()
	setListTruncationHeaders(rec, -1, false)
	if rec.Header().Get("X-Total-Count") != "" || rec.Header().Get("X-Truncated") != "false" {
		t.Fatalf("headers=%v", rec.Header())
	}
}

// logSink 截断元数据：total 为截断前总量，truncated 如实标注。
func TestLogSinkRecentWithMetaTruncation(t *testing.T) {
	s := &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}}
	for i := int64(1); i <= 10; i++ {
		s.ring = append(s.ring, LogLine{Seq: i, Text: "line"})
	}
	s.seq = 10
	lines, cursor, total, truncated := s.recentWithMeta(0, 3)
	if len(lines) != 3 || cursor != 10 || total != 10 || !truncated {
		t.Fatalf("lines=%d cursor=%d total=%d truncated=%v", len(lines), cursor, total, truncated)
	}
	if lines[0].Seq != 8 {
		t.Fatalf("kept oldest instead of newest: first seq=%d", lines[0].Seq)
	}
	lines, _, total, truncated = s.recentWithMeta(8, 500)
	if len(lines) != 2 || total != 2 || truncated {
		t.Fatalf("lines=%d total=%d truncated=%v", len(lines), total, truncated)
	}
}
