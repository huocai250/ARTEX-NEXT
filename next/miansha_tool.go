package next

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	mianshaToolOutputLimit = 32 << 10
	mianshaToolPollEvery   = 100 * time.Millisecond
)

var mianshaWroteBytes = regexp.MustCompile(`^wrote ([0-9]+) bytes$`)

// mianshaControlAdapter exposes the same control plane as the operator API to
// the model and the closed loop. Enrollment tokens never enter tool arguments
// or results. Commands are real hub records and receipts are read back from the
// hub rather than synthesized from planner claims.
func (s *ToolSystem) mianshaControlAdapter() ToolAdapter {
	return func(ctx context.Context, args map[string]any) (any, []any, error) {
		if s.Miansha == nil {
			return nil, nil, fmt.Errorf("%w: miansha_control 未连接 MianSha 控制面", ErrToolUnavailable)
		}
		action := strings.TrimSpace(argString(args, "action"))
		agentID := strings.TrimSpace(argString(args, "agent_id"))
		commandID := strings.TrimSpace(argString(args, "command_id"))
		requireAgent := func() error {
			if agentID == "" {
				return fmt.Errorf("%w: action %s 需要 agent_id", ErrParamInvalid, action)
			}
			return nil
		}
		requireCommand := func() error {
			if err := requireAgent(); err != nil {
				return err
			}
			if commandID == "" {
				return fmt.Errorf("%w: action %s 需要 command_id", ErrParamInvalid, action)
			}
			return nil
		}

		switch action {
		case "list_agents":
			agents := s.Miansha.ListAgents()
			return map[string]any{"ok": true, "action": action, "agents": agents, "count": len(agents)}, nil, nil
		case "enqueue", "run":
			if err := requireAgent(); err != nil {
				return nil, nil, err
			}
			operation := strings.TrimSpace(argString(args, "operation"))
			if operation == "" {
				return nil, nil, fmt.Errorf("%w: action %s 需要 operation", ErrParamInvalid, action)
			}
			headers := map[string]string{}
			if rawHeaders := strings.TrimSpace(argString(args, "headers_json")); rawHeaders != "" {
				if err := json.Unmarshal([]byte(rawHeaders), &headers); err != nil {
					return nil, nil, fmt.Errorf("%w: headers_json 必须是字符串到字符串的 JSON 对象: %v", ErrParamInvalid, err)
				}
			}
			insecureTLS, _ := args["insecure_tls"].(bool)
			cmd, err := s.Miansha.Enqueue(agentID, MianshaCommand{
				Action:      operation,
				TaskID:      toolTaskIDFromContext(ctx),
				Command:     argString(args, "command"),
				Path:        argString(args, "path"),
				DataBase64:  argString(args, "data_base64"),
				Target:      argString(args, "target"),
				Ports:       argString(args, "ports"),
				URL:         argString(args, "url"),
				Method:      argString(args, "method"),
				Headers:     headers,
				InsecureTLS: insecureTLS,
				MaxBytes:    argInt(args, "max_bytes", 0),
				TimeoutSec:  argInt(args, "timeout_sec", 60),
			})
			if err != nil {
				return nil, nil, err
			}
			if action == "enqueue" {
				return map[string]any{
					"action": action, "accepted": true, "command_status": "pending",
					"agent_id": agentID, "agent": mianshaToolAgent(s.Miansha, agentID),
					"command": mianshaToolCommandBrief(cmd),
				}, nil, nil
			}
			wait := time.Duration(argInt(args, "wait_sec", 30)) * time.Second
			return s.waitMianshaToolCommand(ctx, action, agentID, cmd.ID, wait)
		case "wait_command":
			if err := requireCommand(); err != nil {
				return nil, nil, err
			}
			wait := time.Duration(argInt(args, "wait_sec", 30)) * time.Second
			return s.waitMianshaToolCommand(ctx, action, agentID, commandID, wait)
		case "list_commands":
			if err := requireAgent(); err != nil {
				return nil, nil, err
			}
			views, err := s.Miansha.ListCommands(agentID)
			if err != nil {
				return nil, nil, err
			}
			commands := make([]map[string]any, 0, len(views))
			for _, view := range views {
				commands = append(commands, mianshaToolCommandViewBrief(view))
			}
			return map[string]any{
				"ok": true, "action": action, "agent_id": agentID,
				"agent": mianshaToolAgent(s.Miansha, agentID), "commands": commands, "count": len(commands),
			}, nil, nil
		case "cancel":
			if err := requireCommand(); err != nil {
				return nil, nil, err
			}
			result, err := s.Miansha.CancelCommand(agentID, commandID)
			if err != nil {
				return nil, nil, err
			}
			return map[string]any{
				"action": action, "agent_id": agentID, "command_id": commandID,
				"command_status": "cancelled", "cancelled": true, "receipt": mianshaToolReceipt(result),
			}, nil, nil
		case "retry":
			if err := requireCommand(); err != nil {
				return nil, nil, err
			}
			cmd, err := s.Miansha.RetryCommand(agentID, commandID)
			if err != nil {
				return nil, nil, err
			}
			return map[string]any{
				"action": action, "agent_id": agentID, "accepted": true, "command_status": "pending",
				"retried_from": commandID, "command": mianshaToolCommandBrief(cmd),
			}, nil, nil
		default:
			return nil, nil, fmt.Errorf("%w: 不支持的 miansha_control action %q", ErrParamInvalid, action)
		}
	}
}

func mianshaToolAgent(hub *MianshaHub, agentID string) map[string]any {
	if hub == nil {
		return nil
	}
	for _, agent := range hub.ListAgents() {
		if agent.ID != agentID {
			continue
		}
		return map[string]any{
			"id": agent.ID, "name": agent.Name, "hostname": agent.Hostname, "username": agent.Username,
			"os": agent.OS, "arch": agent.Arch, "version": agent.Version, "online": agent.Online,
			"last_seen": agent.LastSeen, "pending": agent.Pending, "inflight": agent.Inflight,
		}
	}
	return nil
}

func mianshaToolCommandBrief(cmd MianshaCommand) map[string]any {
	out := map[string]any{
		"id": cmd.ID, "action": cmd.Action, "command": cmd.Command, "path": cmd.Path,
		"target": cmd.Target, "ports": cmd.Ports, "max_bytes": cmd.MaxBytes, "timeout_sec": cmd.TimeoutSec,
		"retry_of": cmd.RetryOf, "created_at": cmd.CreatedAt,
		"attempts": cmd.Attempts, "lease_until": cmd.LeaseUntil, "status": "pending",
	}
	if cmd.TaskID != "" {
		out["task_id"] = cmd.TaskID
	}
	if cmd.URL != "" {
		out["url"] = mianshaToolRedactedURL(cmd.URL)
		out["method"] = cmd.Method
		out["insecure_tls"] = cmd.InsecureTLS
	}
	return out
}

func mianshaToolRedactedURL(raw string) string {
	return redactMianshaURL(raw)
}

func mianshaToolCommandViewBrief(view MianshaCommandView) map[string]any {
	out := map[string]any{
		"id": view.ID, "action": view.Action, "command": view.Command, "path": view.Path,
		"target": view.Target, "ports": view.Ports, "max_bytes": view.MaxBytes, "timeout_sec": view.TimeoutSec,
		"retry_of": view.RetryOf, "created_at": view.CreatedAt,
		"attempts": view.Attempts, "lease_until": view.LeaseUntil, "status": view.Status,
	}
	if view.TaskID != "" {
		out["task_id"] = view.TaskID
	}
	if view.URL != "" {
		out["url"] = mianshaToolRedactedURL(view.URL)
		out["method"] = view.Method
		out["insecure_tls"] = view.InsecureTLS
	}
	if view.Result != nil {
		out["receipt"] = mianshaToolReceipt(*view.Result)
	}
	return out
}

// mianshaToolClip bounds model-visible text. Large outputs and file contents
// stay available to the operator console but cannot crowd out the tool context.
func mianshaToolClip(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	if max < 0 {
		max = 0
	}
	return strings.ToValidUTF8(s[:max], "") + "\n[truncated]", true
}

// mianshaToolReceipt returns a model-safe summary of the authenticated
// endpoint receipt. Binary data is never dumped as base64; a SHA-256 and byte
// count preserve integrity while text files remain readable up to the limit.
func mianshaToolReceipt(result MianshaResult) map[string]any {
	output, outputTruncated := mianshaToolClip(result.Output, mianshaToolOutputLimit)
	receipt := map[string]any{
		"command_id": result.CommandID, "ok": result.OK, "exit_code": result.ExitCode,
		"output": output, "output_truncated": outputTruncated, "output_bytes": len(result.Output),
		"cancelled": result.Cancelled, "received_at": result.ReceivedAt,
	}
	if result.Error != "" {
		receipt["error"], _ = mianshaToolClip(result.Error, 4096)
	}
	if result.DataBase64 != "" {
		raw, err := base64.StdEncoding.DecodeString(result.DataBase64)
		if err != nil {
			receipt["data_base64_invalid"] = true
		} else {
			sum := sha256.Sum256(raw)
			receipt["data_base64_omitted"] = true
			receipt["bytes"] = len(raw)
			receipt["sha256"] = hex.EncodeToString(sum[:])
			if utf8.Valid(raw) {
				content, truncated := mianshaToolClip(string(raw), mianshaToolOutputLimit)
				receipt["content"] = content
				receipt["content_truncated"] = truncated
			}
		}
	}
	return receipt
}

func mianshaTerminalToolResponse(action, agentID string, view MianshaCommandView, agent map[string]any, timedOut bool, interrupted error) map[string]any {
	response := map[string]any{
		"action": action, "agent_id": agentID, "agent": agent,
		"command_id": view.ID, "command_action": view.Action, "command_status": view.Status,
		"ok": view.Status == "succeeded",
	}
	if view.TaskID != "" {
		response["task_id"] = view.TaskID
	}
	if view.Result != nil {
		receipt := mianshaToolReceipt(*view.Result)
		switch view.Action {
		case "list_files":
			var entries []any
			if json.Unmarshal([]byte(view.Result.Output), &entries) == nil {
				receipt["entry_count"] = len(entries)
			}
		case "write_file":
			if match := mianshaWroteBytes.FindStringSubmatch(strings.TrimSpace(view.Result.Output)); len(match) == 2 {
				if written, err := strconv.Atoi(match[1]); err == nil {
					receipt["bytes_written"] = written
				}
			}
		}
		response["receipt"] = receipt
	}
	if timedOut {
		response["timed_out"] = true
		response["next"] = "命令仍在队列中；请使用 wait_command 和相同 command_id 继续等待，不要再次 enqueue 或 run 同一操作。"
	}
	if interrupted != nil {
		response["interrupted"] = interrupted.Error()
	}
	// A completed, hub-authenticated ping is the MianSha transport's control
	// proof. Other successful commands are post-exploitation evidence only;
	// a deployment or an unrelated command is never promoted to a control ping.
	if view.Status == "succeeded" && view.Result != nil && view.Result.OK && view.Result.ExitCode == 0 && view.Action == "ping" {
		response["control_verified"] = true
		response["evidence_refs"] = []string{"miansha-ping:" + view.ID}
	}
	return response
}

func mianshaWaitToolCommand(ctx context.Context, hub *MianshaHub, agentID, commandID string, wait, poll time.Duration) (MianshaCommandView, bool, error) {
	if wait <= 0 {
		return MianshaCommandView{}, false, fmt.Errorf("%w: wait_sec must be positive", ErrParamInvalid)
	}
	if poll <= 0 {
		poll = mianshaToolPollEvery
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		views, err := hub.ListCommands(agentID)
		if err != nil {
			return MianshaCommandView{}, false, err
		}
		var current MianshaCommandView
		found := false
		for _, view := range views {
			if view.ID == commandID {
				current, found = view, true
				break
			}
		}
		if !found {
			return MianshaCommandView{}, false, ErrMianshaNotFound
		}
		switch current.Status {
		case "succeeded", "failed", "cancelled":
			return current, false, nil
		}
		select {
		case <-ctx.Done():
			return current, true, ctx.Err()
		case <-timer.C:
			return current, true, nil
		case <-ticker.C:
		}
	}
}

func (s *ToolSystem) waitMianshaToolCommand(ctx context.Context, action, agentID, commandID string, wait time.Duration) (any, []any, error) {
	view, timedOut, err := mianshaWaitToolCommand(ctx, s.Miansha, agentID, commandID, wait, mianshaToolPollEvery)
	if err != nil && !timedOut {
		return nil, nil, err
	}
	// Once a command has been accepted, preserve its ID even if the caller's
	// context expires. Losing the ID would tempt the planner to enqueue the
	// operation a second time while the first one is still queued.
	return mianshaTerminalToolResponse(action, agentID, view, mianshaToolAgent(s.Miansha, agentID), timedOut, err), nil, nil
}
