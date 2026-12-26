package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 主 API 统一错误信封 + request_id（与 next/api_common.go 的
// {error, code, request_id} 对齐，并多带 message 字段）：
//
//	{"code":"not_found","message":"task not found","error":"task not found","request_id":"..."}
//
// 兼容性：前端 web/src/lib/api.ts 读 payload.error（文案）+ payload.code
// （机器码）+ payload.params，next-api.ts 只读 error。所以 error 字段必须
// 保留且与 message 同值；code/message/request_id 为新增字段，老客户端忽略。
// 响应头同时带 X-Request-Id，方便不解析 body 时也能对日志。

const requestIDHeader = "X-Request-Id"

type requestIDCtxKey struct{}

// requestIDFromContext 取中间件注入的 request_id（未注入返回 ""）。
func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDCtxKey{}).(string)
	return id
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	// crypto/rand 失败极罕见；退化为时间戳，保证信封里总有可对日志的 id。
	return "req-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// ensureRequestID 返回当前响应已有的 request_id（中间件预置在响应头里，
// 与 next 侧 writeAPIError 读 w.Header() 的做法一致）；没有则现生成并回填
// 响应头——这样绕过中间件直调 handler 的路径（单测、内部调用）也有 id。
func ensureRequestID(w http.ResponseWriter) string {
	if id := w.Header().Get(requestIDHeader); id != "" {
		return id
	}
	id := newRequestID()
	w.Header().Set(requestIDHeader, id)
	return id
}

// requestIDMiddleware 生成/透传 request_id：入站 X-Request-Id 合法
// （1-128 位 [A-Za-z0-9-_.:]，与 worker message 的 id 规则一致）则透传，
// 否则新生成；写入响应头与 ctx。挂在 Handler 最外层，鉴权失败、
// Basic Auth、沙箱拦截、/mcp 的响应也带 id。
// 同时把 /api/* 下 ServeMux 默认的纯文本 404/405 换成统一错误信封。
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get(requestIDHeader))
		if !validWorkerMessageRequestID(id) {
			id = newRequestID()
		}
		w.Header().Set(requestIDHeader, id)
		r = r.WithContext(context.WithValue(r.Context(), requestIDCtxKey{}, id))
		if strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(&apiPlainErrorWriter{ResponseWriter: w}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// apiPlainErrorWriter 拦截 ServeMux 未匹配路由/方法不匹配时写的纯文本
// 404/405（http.Error 风格：text/plain + X-Content-Type-Options: nosniff），
// 换成 JSON 错误信封。业务 handler 自己写的 404/405 都是 JSON
// （writeErr），Content-Type 不是 text/plain，不受影响；文件下载等
// text/plain 的 200 也不拦截。只延迟 404/405 的 WriteHeader 到首个
// Write 时判定，其余状态码（含 SSE 的 200）直通。
type apiPlainErrorWriter struct {
	http.ResponseWriter
	delayedStatus int // 已拦截待判定的 404/405；0 = 未拦截
	headerSent    bool
	swallow       bool // 已替换为信封，后续 body 丢弃
}

func (w *apiPlainErrorWriter) WriteHeader(status int) {
	if w.headerSent || w.delayedStatus != 0 {
		return // 与 net/http 一致：重复 WriteHeader 忽略
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		w.delayedStatus = status
		return
	}
	w.headerSent = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *apiPlainErrorWriter) Write(p []byte) (int, error) {
	if w.swallow {
		return len(p), nil
	}
	if w.delayedStatus != 0 {
		status := w.delayedStatus
		w.delayedStatus = 0
		w.headerSent = true
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			// ServeMux 的纯文本错误：换信封。Allow 头（405 时 mux 已设）保留。
			w.Header().Del("Content-Type")
			w.Header().Del("X-Content-Type-Options")
			w.swallow = true
			writeErr(w.ResponseWriter, status, http.StatusText(status))
			return len(p), nil
		}
		w.ResponseWriter.WriteHeader(status)
	} else if !w.headerSent {
		w.headerSent = true
		w.ResponseWriter.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Flush 透传（SSE 等流式响应）；有延迟的 404/405 先把状态码发出去。
func (w *apiPlainErrorWriter) Flush() {
	if w.delayedStatus != 0 {
		status := w.delayedStatus
		w.delayedStatus = 0
		w.headerSent = true
		w.ResponseWriter.WriteHeader(status)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 透传：/api 下有直接断言 http.Hijacker 的连接劫持路径
// （forward_proxy、next egress/session tunnel），wrapper 必须自己实现
// 该接口，否则断言失败、隧道不可用。
func (w *apiPlainErrorWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	if w.delayedStatus != 0 {
		status := w.delayedStatus
		w.delayedStatus = 0
		w.headerSent = true
		w.ResponseWriter.WriteHeader(status)
	}
	return h.Hijack()
}

// Unwrap 让 http.ResponseController 能拿到底层 writer（Hijack/Flush 等）。
func (w *apiPlainErrorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// errorCodeForStatus 把 HTTP 状态码映射为机器可读错误码，命名与
// next/api_common.go 的 errorCode 对齐（bad_request/not_found/conflict/
// forbidden/unavailable/internal 等）。
func errorCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return "conflict"
	case http.StatusGone:
		return "gone"
	case http.StatusRequestEntityTooLarge:
		return "payload_too_large"
	case http.StatusUnprocessableEntity:
		return "unprocessable_entity"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusNotImplemented:
		return "not_implemented"
	case http.StatusBadGateway:
		return "bad_gateway"
	case http.StatusServiceUnavailable:
		return "unavailable"
	case http.StatusGatewayTimeout:
		return "gateway_timeout"
	default:
		if status >= 500 {
			return "internal"
		}
		return "http_" + strconv.Itoa(status)
	}
}

// curated500Messages 是历史上以 500 返回、但文案本身已是给用户看的
// 策划文案（或前端 i18n key，如 taskFiles.failed），掩码时原样保留。
// 新增 500 调用点默认被掩码；确需透传文案时往这里加，并确保文案不含
// 内部细节（路径/SQL/上游响应等）。
var curated500Messages = map[string]bool{
	"streaming unsupported":         true,
	"streaming unavailable":         true,
	"taskFiles.failed":              true,
	"目标更新后读取失败":                     true,
	"目标写入后读取失败":                     true,
	"无法启动计划任务":                      true,
	"创建拓扑梳理会话失败":                    true,
	"写入拓扑梳理会话失败":                    true,
	"保存更新网络设置失败":                    true,
	"saved provider is unavailable": true,
}

// curated500Prefixes 是「策划前缀 + 内部错误细节」形态的 500 文案：
// 只保留前缀，冒号后的细节进日志不回客户端。
var curated500Prefixes = []string{
	"保存失败", "建目录失败", "安装失败", "创建失败",
	"创建报告对话失败", "关联报告对话失败", "persist provider failed",
}

// publicErrorMessage 决定错误文案是否可原样回客户端。500 默认不直吐
// 内部错误细节（绝大多数调用点是 writeErr(w, 500, err.Error())，可能含
// SQL/文件路径/上游响应）：回通用文案，原文由 writeErr 记日志并带
// request_id 对照。非 500（4xx 校验提示、502/503 上游/不可用说明）
// 多为策划文案，保持原样以免破坏前端提示。
func publicErrorMessage(status int, msg string) string {
	if status != http.StatusInternalServerError {
		return msg
	}
	if curated500Messages[msg] {
		return msg
	}
	for _, prefix := range curated500Prefixes {
		if strings.HasPrefix(msg, prefix) {
			return prefix
		}
	}
	return "服务器内部错误"
}

// writeErrorEnvelope 写统一错误信封。error 与 message 同值（error 为
// 老前端兼容字段）；params 仅 writeProductError 传入时出现。
func writeErrorEnvelope(w http.ResponseWriter, status int, code, msg string, params map[string]any) {
	id := ensureRequestID(w)
	if status >= 500 {
		// 日志保留原文（含被掩码的内部细节），用 request_id 与客户端信封对照。
		log.Printf("[api] status=%d code=%s request_id=%s error=%s", status, code, id, msg)
	}
	public := publicErrorMessage(status, msg)
	payload := map[string]any{
		"code":       code,
		"message":    public,
		"error":      public,
		"request_id": id,
	}
	if len(params) > 0 {
		payload["params"] = params
	}
	writeJSON(w, status, payload)
}

// setListTruncationHeaders 给「裸数组」列表响应标注总量与是否截断。
// 这类端点（findings/frontier/report）的响应体形状被前端按数组/文本
// 解析，不能塞 total/truncated 字段，改走响应头：X-Total-Count 为
// 未截断时的真实总量，X-Truncated=true 表示返回的只是前 N 条。
// total<0 表示总量未知（计数失败），此时不写 X-Total-Count，
// X-Truncated 按 truncated 参数如实标注。
func setListTruncationHeaders(w http.ResponseWriter, total int, truncated bool) {
	if total >= 0 {
		w.Header().Set("X-Total-Count", strconv.Itoa(total))
	}
	w.Header().Set("X-Truncated", strconv.FormatBool(truncated))
}
