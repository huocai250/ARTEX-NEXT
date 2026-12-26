package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
)

// --- utils ---

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		// Next dev and the Go SSE endpoint use different ports on the same
		// loopback host. Allow the gate cookie only for that local pairing.
		origin := r.Header.Get("Origin")
		u, err := url.Parse(origin)
		host, _, hostErr := net.SplitHostPort(r.Host)
		if hostErr != nil {
			host = r.Host
		}
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() == host &&
			(host == "localhost" || host == "127.0.0.1" || host == "::1") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Request-Id")
		// 让跨源前端 JS 能读到 request_id 与列表截断标注（同源不受影响）。
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id, X-Total-Count, X-Truncated")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr 写统一错误信封 {code,message,error,request_id}（见
// api_errors.go）；error 保留给老前端，500 内部细节只进日志。
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeErrorEnvelope(w, code, errorCodeForStatus(code), msg, nil)
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
