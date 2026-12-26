package server

import "net/http"

// productMessage keeps the original detail alongside a stable translation key.
type productMessage struct {
	Code    string         `json:"code"`
	Params  map[string]any `json:"params,omitempty"`
	Message string         `json:"message"`
}

// Preserve error for existing clients and add stable fields for localized UIs.
// 走统一错误信封 {code,message,error,request_id,params?}（见 api_errors.go）；
// 这里的 code 与文案都是调用方显式策划的用户提示，500 也不掩码（掩码只
// 针对 writeErr 收到的未策划内部错误），故直接组信封不经 publicErrorMessage。
func writeProductError(w http.ResponseWriter, status int, code, message string, params map[string]any) {
	payload := map[string]any{
		"code":       code,
		"message":    message,
		"error":      message,
		"request_id": ensureRequestID(w),
	}
	if len(params) > 0 {
		payload["params"] = params
	}
	writeJSON(w, status, payload)
}
