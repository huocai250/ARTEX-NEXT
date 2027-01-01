package next

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
)

const automaticRemoteHandoffPrompt = "自动闭环中的真实 webshell_deploy 成功后，服务端会把已验证控制自动登记为远控会话。请优先读取工具结果中的 remote_session 以及 remote_session_registered 或 remote_session_reused，直接使用其中的 session.id，不要为同一目标重复 register。输入 remote_sessions 是服务端提供的该任务当前会话清单（无凭据），历史被截断或服务重启后仍以它为准：在线会话直接使用其 id，离线会话先 ping 或 reconnect_offline，不要重新登记在线会话。若结果包含 remote_session_error，或当前调用并非自动闭环，才按原有 artifact_id 与 target 流程手动 register。若用户目标还要求命令回显、读取或写入文件、目录枚举、提权等后利用结果，已验证控制只是起点：请继续使用 remote_session 的 exec、read_file、write_file、list_files 等动作取得对应真实结果，不要停在部署或 ping 回执。输入 miansha_agents 是服务端注入的无凭据出站 Windows 端点清单，在线端点优先，超出上限的旧端点可用 miansha_control list_agents 查询，不要相信历史消息中已过期或调用方伪造的清单。需要 Windows 命令、文件读写、目录枚举或控制复验时，直接用清单中的真实 id 作为 agent_id 调用 miansha_control 的 run 或 enqueue，参数 operation 只能是 ping/info/exec/list_files/read_file/write_file/tcp_exchange/http_request，不要把 operation 写在 action 中，也不要传注册令牌。operation=tcp_exchange 使用 target（host:port）、data_base64（待发送原始字节）和 max_bytes（响应上限），从端点访问明文内网服务；operation=http_request 使用 url（必须是端点可达的 http/https 地址）、method、data_base64（请求体）、headers_json（可选 JSON 字符串对象）、max_bytes 与可选 insecure_tls（仅自签名设备），由端点发起一次完整 HTTP(S) 请求，自动处理 TLS 与响应边界，但不自动跟随重定向或透明解压。tcp_exchange 的 target 与 http_request 的 url 都是被探测服务地址，不是 agent_id。两者都是一次性请求不是持久隧道；收到 HTTP 404/500 只说明服务响应，不能当成控制成功或漏洞验证。pending/inflight 较多说明可能有未完成操作，不要盲目重复提交。run 超时只代表尚未收到回执，不是失败：保留返回的 command_id，用相同 agent_id 和 command_id 调用 wait_command，不要再次 run 同一操作。只有 command_status=succeeded 且 receipt.ok=true 才是真实成功回执；pending/inflight、失败退出码、取消或计划文字均不能作为后利用成果。"

// remoteSessionAdapter 把真实的 RemoteManager 暴露给自动流水线。
// 它只接受短期 artifact_id，不接受原始 access_token：令牌兑换与持有由
// RemoteManager 完成，模型、工具参数、审计和返回结果中都不需要出现令牌。
// 会话历史仍只记录动作元数据，不记录命令、路径、文件内容或输出。
func (s *ToolSystem) remoteSessionAdapter() ToolAdapter {
	return func(ctx context.Context, args map[string]any) (any, []any, error) {
		if s.Remotes == nil {
			return nil, nil, fmt.Errorf("%w: remote_session 未连接远控会话管理器", ErrToolUnavailable)
		}
		action := strings.TrimSpace(argString(args, "action"))
		sessionID := strings.TrimSpace(argString(args, "session_id"))
		callerTaskID := toolTaskIDFromContext(ctx)
		needSession := func() error {
			if sessionID == "" {
				return fmt.Errorf("%w: action %s 需要 session_id", ErrParamInvalid, action)
			}
			if callerTaskID != "" {
				session, ok := s.Remotes.Get(sessionID)
				if !ok {
					return ErrRemoteNotFound
				}
				if session.TaskID != callerTaskID {
					return ErrRemoteForbidden
				}
			}
			return nil
		}
		switch action {
		case "register":
			input := RemoteRegistration{
				Name:       argString(args, "name"),
				Target:     argString(args, "target"),
				ArtifactID: argString(args, "artifact_id"),
				TaskID:     argString(args, "task_id"),
			}
			if strings.TrimSpace(input.ArtifactID) == "" {
				return nil, nil, fmt.Errorf("%w: register 需要 artifact_id（不接受原始访问令牌）", ErrParamInvalid)
			}
			if strings.TrimSpace(input.Target) == "" {
				return nil, nil, fmt.Errorf("%w: register 需要 target", ErrParamInvalid)
			}
			if callerTaskID != "" {
				if input.TaskID != "" && input.TaskID != callerTaskID {
					return nil, nil, ErrRemoteForbidden
				}
				input.TaskID = callerTaskID
			}
			session, err := s.Remotes.Register(ctx, input)
			if err != nil {
				return nil, nil, err
			}
			return map[string]any{"ok": true, "action": action, "session": session}, nil, nil
		case "list_sessions":
			sessions := s.Remotes.List()
			if callerTaskID != "" {
				owned := make([]RemoteSession, 0, len(sessions))
				for _, session := range sessions {
					if session.TaskID == callerTaskID {
						owned = append(owned, session)
					}
				}
				sessions = owned
			}
			return map[string]any{"ok": true, "action": action, "sessions": sessions, "count": len(sessions)}, nil, nil
		case "reconnect_offline":
			var report RemoteReconnectReport
			if callerTaskID != "" {
				report = s.Remotes.ReconnectOfflineForTask(ctx, callerTaskID)
			} else {
				report = s.Remotes.ReconnectOffline(ctx)
			}
			return map[string]any{
				"ok": report.Online == report.Attempted, "action": action, "report": report,
				"attempted": report.Attempted, "online": report.Online,
			}, nil, nil
		case "ping":
			if err := needSession(); err != nil {
				return nil, nil, err
			}
			result, session, err := s.Remotes.PingVerified(ctx, sessionID)
			if err != nil {
				return nil, nil, err
			}
			// Only a fresh nonce plus a verified HMAC receipt is promoted to
			// top-level control evidence. The closed loop never infers proof
			// merely from a session being online or from an authenticated ping.
			return map[string]any{
				"ok": true, "action": action, "session": session, "result": result,
				"control_verified": true, "evidence_refs": result["evidence_refs"],
			}, nil, nil
		case "disconnect":
			if err := needSession(); err != nil {
				return nil, nil, err
			}
			ok, err := s.Remotes.DisconnectChecked(sessionID)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				return nil, nil, ErrRemoteNotFound
			}
			session, _ := s.Remotes.Get(sessionID)
			return map[string]any{"ok": true, "action": action, "disconnected": true, "session": session}, nil, nil
		case "delete":
			if err := needSession(); err != nil {
				return nil, nil, err
			}
			ok, err := s.Remotes.DeleteChecked(ctx, sessionID)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				return nil, nil, ErrRemoteNotFound
			}
			return map[string]any{"ok": true, "action": action, "deleted": true}, nil, nil
		}

		if err := needSession(); err != nil {
			return nil, nil, err
		}
		remoteAction := RemoteAction{TimeoutSec: argInt(args, "timeout_sec", remoteDefaultTimeout)}
		switch action {
		case "exec":
			if strings.TrimSpace(argString(args, "command")) == "" {
				return nil, nil, fmt.Errorf("%w: exec 需要非空 command", ErrParamInvalid)
			}
			remoteAction.Action, remoteAction.Command = "exec", argString(args, "command")
		case "list_files":
			if strings.TrimSpace(argString(args, "path")) == "" {
				return nil, nil, fmt.Errorf("%w: list_files 需要非空 path", ErrParamInvalid)
			}
			remoteAction.Action, remoteAction.Path = "list", argString(args, "path")
		case "read_file":
			if strings.TrimSpace(argString(args, "path")) == "" {
				return nil, nil, fmt.Errorf("%w: read_file 需要非空 path", ErrParamInvalid)
			}
			remoteAction.Action, remoteAction.Path = "read", argString(args, "path")
		case "write_file":
			data := argString(args, "data_base64")
			if strings.TrimSpace(argString(args, "path")) == "" || data == "" {
				return nil, nil, fmt.Errorf("%w: write_file 需要非空 path 和 data_base64", ErrParamInvalid)
			}
			decoded, err := base64.StdEncoding.Strict().DecodeString(data)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: data_base64 不是有效的标准 Base64", ErrParamInvalid)
			}
			remoteAction.Action, remoteAction.Path = "write", argString(args, "path")
			remoteAction.Data = base64.StdEncoding.EncodeToString(decoded)
		default:
			return nil, nil, fmt.Errorf("%w: 不支持的 remote_session action %q", ErrParamInvalid, action)
		}
		result, session, err := s.Remotes.Run(ctx, sessionID, remoteAction)
		if err != nil {
			return nil, nil, err
		}
		return map[string]any{"ok": true, "action": action, "result": result, "session": session}, nil, nil
	}
}

// autoRegisterDeployedSession connects a verified webshell deployment to the
// shared remote-control registry without exposing or accepting raw tokens.
// The deployment remains successful even if registration fails; the failure is
// surfaced in structured output so the operator and planner can recover.
func (s *ToolSystem) autoRegisterDeployedSession(ctx context.Context, task *Task, res *ToolResult) {
	if s.Remotes == nil || res == nil || res.ExecutionStatus != "ok" {
		return
	}
	parsed, ok := res.ParsedOutput.(map[string]any)
	if !ok || parsed["control_verified"] != true {
		return
	}
	artifactID, _ := parsed["artifact_id"].(string)
	endpoint, _ := parsed["endpoint"].(string)
	if artifactID == "" || endpoint == "" {
		return
	}
	taskID := ""
	if task != nil {
		taskID = task.ID
	}
	// A retried deployment of the same task endpoint must not create duplicate
	// live sessions. Offline sessions are not reused: a redeploy may carry a new
	// artifact credential and needs a fresh authenticated registration.
	if taskID != "" {
		for _, existing := range s.Remotes.List() {
			if existing.Online && existing.TaskID == taskID && existing.Target == endpoint {
				parsed["remote_session"] = existing
				parsed["remote_session_reused"] = true
				return
			}
		}
	}
	session, err := s.Remotes.Register(ctx, RemoteRegistration{
		ArtifactID: artifactID, Target: endpoint, TaskID: taskID,
	})
	if err != nil {
		parsed["remote_session_error"] = Redact(err.Error())
		return
	}
	parsed["remote_session"] = session
	parsed["remote_session_registered"] = true
	res.Findings = append(res.Findings, map[string]any{
		"type": "remote_session_registered", "session_id": session.ID,
		"target": session.Target, "task_id": session.TaskID, "online": session.Online,
	})
}
