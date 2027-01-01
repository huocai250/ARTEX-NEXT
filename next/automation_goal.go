package next

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// automationGoalKind is a concrete post-exploitation outcome that can be
// recognized from a successful remote_session tool result. It is intentionally
// narrower than an LLM's prose claim: only structured results from the real
// adapter become evidence.
type automationGoalKind string

const (
	goalRemoteExec  automationGoalKind = "exec"
	goalRemoteRead  automationGoalKind = "read_file"
	goalRemoteList  automationGoalKind = "list_files"
	goalRemoteWrite automationGoalKind = "write_file"
)

var automationGoalKindOrder = []automationGoalKind{
	goalRemoteExec, goalRemoteRead, goalRemoteList, goalRemoteWrite,
}

type automationGoalProfile struct {
	// requiresFollowup means a control proof alone is not the requested result.
	requiresFollowup bool
	// controlOnly means the objective explicitly asks for verified control (or
	// proof of access), so a verified control receipt is enough to complete it.
	// An unrecognized objective leaves this false: real control evidence is
	// useful progress, but cannot prove an unrelated task was accomplished.
	controlOnly bool
	// needsManualVerdict marks broad outcomes that the current receipt schema
	// cannot prove, such as privilege escalation, database dumping, deletion,
	// persistence, or flag capture. Even if the same objective also names a
	// concrete command or file action, that action is progress, not proof of the
	// broader outcome (whoami does not prove root).
	needsManualVerdict bool
	// kinds lists the concrete remote results that satisfy the objective. It is
	// empty for broad goals such as privilege escalation: the loop keeps going
	// after control proof, but never claims that an unrelated command proved them.
	kinds []automationGoalKind
}

func containsAnyText(text string, patterns ...string) bool {
	for _, pattern := range patterns {
		if strings.Contains(text, pattern) {
			return true
		}
	}
	return false
}

// classifyAutomationGoal keeps the existing "obtain control" stop point for
// control-only objectives while allowing explicitly requested post-exploitation
// work to proceed after a deploy or ping proof. Ambiguous prose never invents a
// success proof; unknown or broad goals continue only until the real execution
// frontier or budget is exhausted.
func classifyAutomationGoal(objective string) automationGoalProfile {
	text := strings.ToLower(strings.TrimSpace(objective))
	profile := automationGoalProfile{}
	addKind := func(kind automationGoalKind) {
		for _, existing := range profile.kinds {
			if existing == kind {
				return
			}
		}
		profile.kinds = append(profile.kinds, kind)
	}

	// Do not match a bare pair such as "命令"+"执行": "验证远程命令执行漏洞"
	// asks for vulnerability verification, not necessarily a post-exploitation
	// command. Require an outcome verb or an explicit command invocation.
	if containsAnyText(text, "执行命令", "执行系统命令", "执行远程命令", "执行任意命令", "执行操作系统命令",
		"执行shell命令", "执行 shell 命令", "运行命令", "运行系统命令", "远程执行命令", "运行whoami", "运行 whoami",
		"执行whoami", "执行 whoami", "执行id", "执行 id", "命令回显", "获取命令回显", "返回命令回显",
		"命令输出", "命令执行结果", "whoami", "uname -a",
		"主机信息", "系统信息", "主机名", "系统版本", "内核版本", "当前用户", "当前权限", "进程列表", "查看进程",
		"网络连接", "端口监听", "环境变量", "hostname", "ipconfig", "ifconfig", "systeminfo", "uname", "ps aux", "netstat",
		"host information", "host info", "system information", "system version", "kernel version", "current user",
		"current privileges", "process list", "list processes", "running processes", "network connections",
		"listening ports", "environment variables",
		"execute command", "run command", "execute a command", "run a command",
		"command output", "command execution result", "shell command") {
		addKind(goalRemoteExec)
	}
	// Do not match a bare "读取": reading a web response is a reconnaissance
	// objective, not proof that a remote file operation would satisfy it.
	if containsAnyText(text, "读取文件", "读取敏感文件", "读取目标文件", "读取配置文件", "读取目标配置", "读取目标敏感", "读取指定文件", "读取本地文件", "读取远程文件",
		"读取flag", "读取 flag",
		"读取 /", "读取/", "读取~/", "读取 ./", "读取../", "读取c:\\", "读取 c:\\",
		"读文件", "查看文件", "下载文件", "文件下载", "导出数据", "导出文件", "窃取",
		"read file", "read the file", "read flag", "read /", "download file", "download the file",
		"exfiltrat", "fetch file", "cat /") {
		addKind(goalRemoteRead)
	}
	if containsAnyText(text, "列出目录", "列目录", "目录列表", "目录内容", "遍历目录", "枚举目录",
		"list directory", "list the directory", "list files", "directory listing", "enumerate directory", "enumerate files") {
		addKind(goalRemoteList)
	}
	if containsAnyText(text, "上传文件", "写入文件", "写文件", "修改文件", "覆盖文件",
		"upload file", "upload a file", "write file", "write a file", "modify file") {
		addKind(goalRemoteWrite)
	}
	generic := containsAnyText(text, "提权", "横向移动", "内网横向", "持久化", "权限维持", "维持权限", "后利用",
		"获取root", "获取 root", "root权限", "root 权限", "管理员权限", "数据库数据", "导出数据库",
		"删除文件", "删除目标文件", "delete file", "delete a file", "remove file",
		"获取flag", "获取 flag", "拿flag", "拿 flag", "找flag", "找 flag", "读取flag", "读取 flag", "read flag",
		"post-exploitation", "post exploitation", "privilege escalation",
		"lateral movement", "persistence", "get root", "obtain root", "get flag", "find flag", "capture the flag", "dump database")
	// Only an explicit control objective is allowed to finish on a control
	// proof alone. Previously every objective not recognized as follow-up used
	// this stop condition, so an unknown request such as "scan open ports" or
	// "verify command injection" was marked achieved as soon as any unrelated
	// control receipt existed.
	profile.controlOnly = len(profile.kinds) == 0 && !generic && containsAnyText(text,
		"obtain verified control", "verified control", "verify control", "control verified", "confirm control",
		"take control of", "gain control of", "gain control over", "get control of", "obtain control of", "establish control over",
		"proof of control", "control proof", "obtain proof",
		"已验证控制", "验证控制", "确认控制", "控制已验证", "确认已取得目标", "已取得目标控制", "取得目标控制",
		"获取目标控制", "获得目标控制", "目标控制权限", "取得控制权", "获取控制权", "获得控制权",
		"取得主机控制", "获取主机控制", "获得主机控制", "接管目标主机", "控制目标主机",
		"拿到 shell", "拿到shell", "获取 shell", "获取shell", "获得 shell", "获得shell", "获取目标 shell", "获得目标 shell",
		"get shell", "obtain shell", "shell access", "shell 访问")
	profile.requiresFollowup = len(profile.kinds) > 0 || generic
	profile.needsManualVerdict = generic
	return profile
}

// verifiedFollowupObservation recognizes the real transports that can produce
// post-exploitation receipts: a registered remote session, an authenticated
// single-shot webshell call, and a receipt read back from the MianSha hub. The
// planner may choose any of them, so completion must not depend on transport.
func verifiedFollowupObservation(r ToolResult) (transport string, kind automationGoalKind, action, target string, result map[string]any, ok bool) {
	if r.ExecutionStatus != "ok" || r.ExitCode != 0 {
		return "", "", "", "", nil, false
	}
	payload, ok := r.ParsedOutput.(map[string]any)
	if !ok || payload["ok"] != true {
		return "", "", "", "", nil, false
	}
	if r.ToolName == "remote_session" {
		// Real adapter results contain typed RemoteSession values. Normalize
		// the complete payload before reading nested fields so evidence always
		// comes from the manager-owned session rather than a planner target.
		encoded, err := json.Marshal(payload)
		if err != nil {
			return "", "", "", "", nil, false
		}
		var normalized map[string]any
		if err := json.Unmarshal(encoded, &normalized); err != nil {
			return "", "", "", "", nil, false
		}
		payload = normalized
	}
	switch r.ToolName {
	case "remote_session":
		action, _ = payload["action"].(string)
		result, ok = payload["result"].(map[string]any)
		if !ok {
			return "", "", "", "", nil, false
		}
		// The tool's target argument is planner-controlled and may be stale or
		// unrelated to the session actually addressed by session_id. Attribute
		// post-exploitation evidence only to the manager-owned session target.
		session, ok := payload["session"].(map[string]any)
		if !ok {
			return "", "", "", "", nil, false
		}
		target, _ = session["target"].(string)
	case "webshell_session":
		// Only the adapter's authenticated response counts. An error map or a
		// hand-built model claim has neither this flag nor a successful result.
		if payload["authenticated"] != true {
			return "", "", "", "", nil, false
		}
		action, _ = payload["action"].(string)
		result = payload
		target, _ = payload["endpoint"].(string)
	case "miansha_control":
		// Only a terminal hub receipt whose command id matches the envelope is
		// post-exploitation evidence. A queued command, timeout, failed exit or
		// planner-authored prose is not proof that the operation happened.
		if payload["command_status"] != "succeeded" {
			return "", "", "", "", nil, false
		}
		action, _ = payload["command_action"].(string)
		receipt, ok := payload["receipt"].(map[string]any)
		if !ok || receipt["ok"] != true {
			return "", "", "", "", nil, false
		}
		commandID, _ := payload["command_id"].(string)
		receiptCommandID, _ := receipt["command_id"].(string)
		if commandID == "" || commandID != receiptCommandID {
			return "", "", "", "", nil, false
		}
		agent, ok := payload["agent"].(map[string]any)
		if !ok {
			return "", "", "", "", nil, false
		}
		agentID, _ := agent["id"].(string)
		if agentID == "" {
			return "", "", "", "", nil, false
		}
		result = receipt
		// The planner never supplies this target. It is bound to the hub-owned
		// agent identity, analogous to a server-owned remote session target.
		target = "miansha:" + agentID
	default:
		return "", "", "", "", nil, false
	}
	if strings.TrimSpace(target) == "" {
		return "", "", "", "", nil, false
	}
	switch action {
	case "exec":
		exit, ok := webShellInteger(result["exit_code"])
		if !ok || exit != 0 {
			return "", "", "", "", nil, false
		}
		if bytes, ok := webShellInteger(result["output_bytes"]); !ok || bytes < 0 {
			return "", "", "", "", nil, false
		}
		kind = goalRemoteExec
	case "read_file", "read":
		bytes, ok := webShellInteger(result["bytes"])
		if !ok || bytes < 0 {
			return "", "", "", "", nil, false
		}
		hash, _ := result["sha256"].(string)
		if len(hash) != 64 {
			return "", "", "", "", nil, false
		}
		kind = goalRemoteRead
	case "list_files", "list":
		count, ok := webShellInteger(result["entry_count"])
		if !ok || count < 0 {
			return "", "", "", "", nil, false
		}
		if _, ok := result["entries"].([]any); !ok && r.ToolName != "miansha_control" {
			return "", "", "", "", nil, false
		}
		kind = goalRemoteList
	case "write_file", "write":
		written, ok := webShellInteger(result["bytes_written"])
		if !ok || written <= 0 {
			return "", "", "", "", nil, false
		}
		kind = goalRemoteWrite
	default:
		return "", "", "", "", nil, false
	}
	return r.ToolName, kind, string(kind), target, result, true
}

// verifiedFollowupEvidence extracts only successful, structurally complete
// receipts from an authenticated remote_session, webshell_session or
// miansha_control result.
// Output and file contents stay out of evidence refs; a canonical SHA-256
// digest preserves verifiability without duplicating data.
func verifiedFollowupEvidence(res *PipelineResult) map[automationGoalKind][]string {
	out := make(map[automationGoalKind][]string)
	if res == nil {
		return out
	}
	seen := make(map[string]bool)
	for _, r := range res.Executions {
		transport, kind, action, target, result, ok := verifiedFollowupObservation(r)
		if !ok {
			continue
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			continue
		}
		digest := sha256.Sum256(encoded)
		ref := fmt.Sprintf("followup:%s@%s#action=%s;sha256=%x", transport, normalizeTarget(target), action, digest)
		if seen[ref] {
			continue
		}
		seen[ref] = true
		out[kind] = append(out[kind], ref)
	}
	return out
}

func mergeEvidenceRefs(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, group := range groups {
		for _, ref := range group {
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

func collectFollowupEvidence(byKind map[automationGoalKind][]string) []string {
	var groups [][]string
	for _, kind := range automationGoalKindOrder {
		groups = append(groups, byKind[kind])
	}
	return mergeEvidenceRefs(groups...)
}

// automationGoalVerified updates res with evidence observed so far and reports
// whether the objective's stop condition is actually met. Control-only goals
// retain the existing verified-control behavior. Follow-up goals require every
// recognized concrete result kind; broad goals never auto-claim achievement.
func automationGoalVerified(res *PipelineResult, profile automationGoalProfile) bool {
	if res == nil {
		return false
	}
	control := verifiedControlEvidence(res)
	byKind := verifiedFollowupEvidence(res)
	followup := collectFollowupEvidence(byKind)
	if progress := mergeEvidenceRefs(control, followup); len(progress) > 0 {
		res.VerifiedEvidence = progress
	}
	if profile.needsManualVerdict {
		// Keep every real receipt as visible progress, but never let a narrower
		// action in a mixed objective stand in for an unverified broader result.
		return false
	}
	if !profile.requiresFollowup {
		// Unknown/vulnerability-verification objectives have no recognized
		// completion predicate yet. Keep verified control as visible progress
		// but let the loop stop on its real frontier or budget instead of
		// reporting a false achieved result.
		if !profile.controlOnly || len(control) == 0 {
			return false
		}
		res.Achieved = true
		return true
	}
	if len(profile.kinds) == 0 {
		return false
	}
	for _, kind := range profile.kinds {
		if len(byKind[kind]) == 0 {
			return false
		}
	}
	res.Achieved = true
	return true
}
