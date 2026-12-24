// API 版本/统一错误码/角色权限/请求日志（V4.0 第十七/十八章）。
// 作者：火柴(huocai250)，AGPL-3.0。兼容旧前端：错误体保留 "error"
// 字符串字段，新增 "code" 机器可读错误码与 request_id。
package next

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// APIVersion 当前 NEXT API 版本；/api/next/v1/* 与 /api/next/* 等价。
const APIVersion = "v1"

//go:embed openapi.yaml
var openAPIYAML []byte

// OpenAPIYAML 返回 OpenAPI 文档（GET /api/next/openapi.yaml）。
func OpenAPIYAML() []byte { return openAPIYAML }

// APIRole API 角色：viewer 只读 < operator 可运行分析/工具 < admin 可改
// 配置/审批/回滚/开关。旧系统单管理员 JWT 在 server 接线层映射为 admin。
type APIRole string

const (
	RoleViewer   APIRole = "viewer"
	RoleOperator APIRole = "operator"
	RoleAdmin    APIRole = "admin"
)

func (r APIRole) rank() int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

type roleKey struct{}

// WithRole 把角色挂到 ctx（server 鉴权层注入）。
func WithRole(ctx context.Context, role APIRole) context.Context {
	return context.WithValue(ctx, roleKey{}, role)
}

// RoleFromContext 取角色；未注入返回 ""（未启用角色门控的独立部署）。
func RoleFromContext(ctx context.Context) APIRole {
	role, _ := ctx.Value(roleKey{}).(APIRole)
	return role
}

// errorCode 把内部错误映射为统一机器错误码。
func errorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrOutOfScope):
		return "out_of_scope"
	case errors.Is(err, ErrEmergencyStop):
		return "emergency_stop"
	case errors.Is(err, ErrNotApproved):
		return "not_approved"
	case errors.Is(err, ErrCriticalOff):
		return "critical_disabled"
	case errors.Is(err, ErrQuotaExceeded):
		return "quota_exceeded"
	case errors.Is(err, ErrFollowupDisabled):
		return "followup_disabled"
	case errors.Is(err, ErrSystemDisabled):
		return "system_disabled"
	case errors.Is(err, ErrSessionDisabled):
		return "session_disabled"
	case errors.Is(err, ErrToolNotFound), errors.Is(err, ErrSessionNotFound),
		errors.Is(err, ErrPlanNotFound), errors.Is(err, ErrApprovalNotFound):
		return "not_found"
	case errors.Is(err, ErrToolUnavailable), errors.Is(err, ErrTunnelUnavailable),
		errors.Is(err, ErrLateralUnavailable), errors.Is(err, ErrProbeUnavailable),
		errors.Is(err, ErrDiscoveryDisabled):
		return "unavailable"
	case errors.Is(err, ErrParamInvalid), errors.Is(err, ErrEvidenceMissing),
		errors.Is(err, ErrPlaintextCredential), errors.Is(err, ErrInvalidSessionReq):
		return "bad_request"
	case errors.Is(err, ErrApprovalDecided), errors.Is(err, ErrPlanNotPending):
		return "conflict"
	default:
		return "internal"
	}
}

// writeAPIError 统一错误响应：{error, code, request_id}。
func writeAPIError(w http.ResponseWriter, status int, code, msg string) {
	if code == "" {
		code = "internal"
	}
	writeJSON(w, status, map[string]any{
		"error": Redact(msg), "code": code,
		"request_id": w.Header().Get("X-Request-Id"),
	})
}

// requiredRole 按方法与路径判定最低角色（第四轮：operator 收窄）。
// operator 只做授权范围内的分析/工具执行/任务运行；配置、开关、审批、
// 工具注册（可指定任意二进制路径，S1）、session/tunnel/横向、集群
// 控制面提交/分发、项目授权创建、密钥库写入一律 admin。停止类动作
// （revoke/close/cancel）保留 operator，关停不放大风险。
func requiredRole(method, path string) APIRole {
	if method == http.MethodGet || method == http.MethodHead {
		if strings.HasPrefix(path, "/api/next/secrets") ||
			path == "/api/next/approvals/archive" {
			return RoleAdmin // 密钥存在性/批准档案导出只给 admin
		}
		if strings.HasSuffix(path, "/health") || path == "/api/next/health" {
			return RoleViewer
		}
		// 敏感读：LLM 配置/用量/日志、prompt 调试、审批队列、会话与
		// 项目授权、集群清单 viewer 不可读，operator/admin 可读。
		for _, p := range []string{
			"/api/next/llm/config", "/api/next/llm/usage", "/api/next/llm/logs",
			"/api/next/logs", "/api/next/prompt-debug", "/api/next/approvals",
			"/api/next/sessions", "/api/next/projects",
			"/api/next/cluster/nodes", "/api/next/cluster/tasks",
		} {
			if strings.HasPrefix(path, p) {
				return RoleOperator
			}
		}
		return RoleViewer
	}
	// 精确 admin 路径（子路径另有 operator 动作时用精确匹配区分，
	// 如 cluster/tasks 提交 admin、claim/complete 为 Worker/operator）。
	switch path {
	case "/api/next/tools/register", // S1：注册外部二进制=代码执行面，admin
		"/api/next/sessions",            // 创建会话 admin（revoke 除外，见下）
		"/api/next/sessions/revoke-all", // 全量撤销 admin
		"/api/next/cluster/tasks",       // 集群任务提交是控制面职责
		"/api/next/cluster/dispatch",
		"/api/next/projects": // 项目授权创建 admin
		return RoleAdmin
	}
	adminPrefixes := []string{
		// llm/test 可携带临时配置发真实请求，纳入 admin（第三轮 H1）。
		"/api/next/llm/config", "/api/next/llm/test", "/api/next/llm/models/",
		"/api/next/llm/gateways/", "/api/next/approvals", "/api/next/migrations",
		"/api/next/sessions/enabled", "/api/next/followup/enabled",
		"/api/next/tools/critical", "/api/next/emergency-stop", "/api/next/systems",
		"/api/next/systems/default-off/", // 六项开关切换 admin
		"/api/next/secrets",
	}
	for _, p := range adminPrefixes {
		if strings.HasPrefix(path, p) {
			return RoleAdmin
		}
	}
	// session 隧道打开/转发与横向计划/执行 admin；revoke/close 是关停动作，
	// operator 可做（不放大风险）。
	if strings.HasPrefix(path, "/api/next/sessions/") {
		if strings.HasSuffix(path, "/revoke") || strings.HasSuffix(path, "/close") {
			return RoleOperator
		}
		return RoleAdmin
	}
	return RoleOperator
}

// APIMiddleware 版本前缀剥离 + 请求 ID/Trace + 角色门控 + 请求日志。
// roleResolver 为空时不做角色门控（独立测试部署）；生产由 server 注入
// （JWT 管理员 -> admin）。请求日志脱敏，不记 Authorization/Body。
func APIMiddleware(next http.Handler, logger *Logger, roleResolver func(*http.Request) APIRole) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		// 版本化：/api/next/v1/* 等价于 /api/next/*（旧路径保留兼容）。
		if strings.HasPrefix(r.URL.Path, "/api/next/v1/") {
			r.URL.Path = "/api/next/" + strings.TrimPrefix(r.URL.Path, "/api/next/v1/")
		} else if r.URL.Path == "/api/next/v1" {
			r.URL.Path = "/api/next/health"
		}
		ctx, traceID := EnsureTrace(r.Context())
		w.Header().Set("X-Request-Id", traceID)
		w.Header().Set("X-API-Version", APIVersion)
		r = r.WithContext(ctx)
		if roleResolver != nil {
			role := roleResolver(r)
			r = r.WithContext(WithRole(r.Context(), role))
			if role.rank() < requiredRole(r.Method, r.URL.Path).rank() {
				writeAPIError(w, http.StatusForbidden, "forbidden",
					"角色 "+string(role)+" 无权执行此操作")
				if logger != nil {
					logger.WithCategory(LogAPI).Warn(r.Context(), "api forbidden",
						"method", r.Method, "path", r.URL.Path, "role", string(role))
				}
				return
			}
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if logger != nil {
			logger.WithCategory(LogAPI).Info(r.Context(), "api request",
				"method", r.Method, "path", r.URL.Path, "status", rec.status,
				"duration_ms", time.Since(start).Milliseconds())
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// decodeJSON 统一请求解码（限大小、拒绝未知字段可选）。
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求 JSON 无效")
		return false
	}
	return true
}
