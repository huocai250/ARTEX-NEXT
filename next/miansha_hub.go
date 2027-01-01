package next

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mianshaMaxAgents         = 1024
	mianshaMaxPending        = 256
	mianshaMaxResults        = 256
	mianshaMaxCancelledTasks = 1024
	mianshaMaxOutputBytes    = 4 << 20
	mianshaMaxFileBytes      = 16 << 20
	mianshaMaxCommandBytes   = 8192
	mianshaMaxTCPRequest     = 32 << 10
	mianshaMaxTCPResponse    = 1 << 20
	mianshaDefaultTCPBytes   = 64 << 10
	mianshaOnlineWindow      = 15 * time.Second
	mianshaLeaseGrace        = 30 * time.Second
	mianshaMaxAttempts       = 3
)

var (
	ErrMianshaUnauthorized  = errors.New("miansha: invalid agent credentials")
	ErrMianshaNotFound      = errors.New("miansha: agent or command not found")
	ErrMianshaInvalid       = errors.New("miansha: invalid request")
	ErrMianshaBusy          = errors.New("miansha: queue or agent limit reached")
	ErrMianshaConflict      = errors.New("miansha: command state does not allow this operation")
	ErrMianshaTaskCancelled = errors.New("miansha: owning task was cancelled")
)

// MianshaRegistration is the inventory an enrolled Windows endpoint reports.
// The enrollment token itself is never retained in the inventory.
type MianshaRegistration struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Username string `json:"username"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
}

// MianshaCommand is one server-owned task delivered by agent poll.
type MianshaCommand struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	// TaskID optionally records the ARTEX task that issued this command.
	// Commands queued through miansha_control are stamped from the execution
	// context; cancelling that task withdraws its still-active commands.
	TaskID     string `json:"task_id,omitempty"`
	Command    string `json:"command,omitempty"`
	Path       string `json:"path,omitempty"`
	DataBase64 string `json:"data_base64,omitempty"`
	// Target and MaxBytes apply to tcp_exchange. The endpoint opens one TCP
	// connection to Target, sends DataBase64 as raw bytes, then returns at most
	// MaxBytes of response bytes. It does not listen or keep the socket open.
	Target   string `json:"target,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
	// Ports is the canonical sorted port list for tcp_scan. Target is then one
	// hostname or IP literal. Each port is a single bounded connect attempt and
	// an open port is only reachability, not proof of a vulnerable service.
	Ports string `json:"ports,omitempty"`
	// URL, Method, Headers and InsecureTLS apply to http_request. Body bytes
	// travel in DataBase64. Redirects are never followed automatically.
	URL         string            `json:"url,omitempty"`
	Method      string            `json:"method,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	InsecureTLS bool              `json:"insecure_tls,omitempty"`
	TimeoutSec  int               `json:"timeout_sec,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	// Attempts and LeaseUntil are server-assigned delivery metadata. They let
	// the endpoint identify redeliveries of the same command ID.
	Attempts   int       `json:"attempts,omitempty"`
	LeaseUntil time.Time `json:"lease_until,omitempty"`
	// RetryOf links an operator-created rerun to its terminal predecessor.
	// A fresh ID is required so endpoints cannot replay a cached old result.
	RetryOf string `json:"retry_of,omitempty"`
}

// MianshaResult is the endpoint-reported outcome of one command.
type MianshaResult struct {
	CommandID  string    `json:"command_id"`
	OK         bool      `json:"ok"`
	ExitCode   int       `json:"exit_code,omitempty"`
	Output     string    `json:"output,omitempty"`
	DataBase64 string    `json:"data_base64,omitempty"`
	Error      string    `json:"error,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
	Cancelled  bool      `json:"cancelled,omitempty"`
}

// MianshaCommandView joins an active command or terminal receipt with its
// original request metadata. Large file payloads are intentionally omitted.
type MianshaCommandView struct {
	ID          string         `json:"id"`
	Action      string         `json:"action,omitempty"`
	TaskID      string         `json:"task_id,omitempty"`
	Command     string         `json:"command,omitempty"`
	Path        string         `json:"path,omitempty"`
	Target      string         `json:"target,omitempty"`
	MaxBytes    int            `json:"max_bytes,omitempty"`
	Ports       string         `json:"ports,omitempty"`
	URL         string         `json:"url,omitempty"`
	Method      string         `json:"method,omitempty"`
	InsecureTLS bool           `json:"insecure_tls,omitempty"`
	TimeoutSec  int            `json:"timeout_sec,omitempty"`
	RetryOf     string         `json:"retry_of,omitempty"`
	CreatedAt   time.Time      `json:"created_at,omitempty"`
	Attempts    int            `json:"attempts,omitempty"`
	LeaseUntil  time.Time      `json:"lease_until,omitempty"`
	Status      string         `json:"status"`
	Result      *MianshaResult `json:"result,omitempty"`
}

// MianshaAgentView is safe operator-visible agent state; no token material.
type MianshaAgentView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Hostname    string    `json:"hostname"`
	Username    string    `json:"username"`
	OS          string    `json:"os"`
	Arch        string    `json:"arch"`
	Version     string    `json:"version"`
	LastSeen    time.Time `json:"last_seen"`
	Online      bool      `json:"online"`
	Pending     int       `json:"pending"`
	Inflight    int       `json:"inflight"`
	ResultCount int       `json:"result_count"`
}

// MianshaRevocation reports what was removed when an operator revoked an
// endpoint. Delivered commands cannot be recalled; their future results are
// rejected because the credential is invalidated before the record is removed.
type MianshaRevocation struct {
	AgentID           string `json:"agent_id"`
	DiscardedPending  int    `json:"discarded_pending"`
	DiscardedInflight int    `json:"discarded_inflight"`
	DiscardedResults  int    `json:"discarded_results"`
}

type mianshaAgentRecord struct {
	info        MianshaAgentView
	tokenHash   [sha256.Size]byte
	pending     []MianshaCommand
	inflight    map[string]MianshaCommand
	results     map[string]MianshaResult
	resultOrder []string
	finished    map[string]MianshaCommand
}

// MianshaHub owns enrolled endpoints, queued commands and completed results.
// NewMianshaHub is memory-only; OpenPersistentMianshaHub adds atomic snapshots
// of token hashes, queues and receipts so enrolled agents survive a restart.
type MianshaHub struct {
	mu             sync.Mutex
	agents         map[string]*mianshaAgentRecord
	cancelledTasks map[string]time.Time
	now            func() time.Time
	storePath      string
}

func NewMianshaHub() *MianshaHub {
	return &MianshaHub{agents: make(map[string]*mianshaAgentRecord), cancelledTasks: make(map[string]time.Time), now: time.Now}
}

func mianshaRandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func mianshaRandomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func mianshaCleanField(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// Register creates a fresh agent identity and returns its one-time-visible
// bearer token. Only SHA-256(token) is kept in memory.
func (h *MianshaHub) Register(in MianshaRegistration) (agentID, token string, err error) {
	if h == nil {
		return "", "", ErrMianshaInvalid
	}
	in.Name = mianshaCleanField(in.Name, 100)
	in.Hostname = mianshaCleanField(in.Hostname, 255)
	in.Username = mianshaCleanField(in.Username, 255)
	in.OS = mianshaCleanField(in.OS, 100)
	in.Arch = mianshaCleanField(in.Arch, 64)
	in.Version = mianshaCleanField(in.Version, 64)
	if in.Name == "" {
		in.Name = in.Hostname
	}
	if in.Name == "" {
		return "", "", fmt.Errorf("%w: name or hostname required", ErrMianshaInvalid)
	}
	id, err := mianshaRandomHex(12)
	if err != nil {
		return "", "", err
	}
	token, err = mianshaRandomToken()
	if err != nil {
		return "", "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.agents) >= mianshaMaxAgents {
		return "", "", ErrMianshaBusy
	}
	before := h.cloneStateLocked()
	rec := &mianshaAgentRecord{
		info: MianshaAgentView{
			ID: id, Name: in.Name, Hostname: in.Hostname, Username: in.Username,
			OS: in.OS, Arch: in.Arch, Version: in.Version,
		},
		tokenHash: sha256.Sum256([]byte(token)),
		inflight:  make(map[string]MianshaCommand),
		results:   make(map[string]MianshaResult),
		finished:  make(map[string]MianshaCommand),
	}
	h.agents[id] = rec
	if err := h.commitLocked(before); err != nil {
		return "", "", err
	}
	return id, token, nil
}

func (h *MianshaHub) authenticateLocked(agentID, token string) (*mianshaAgentRecord, error) {
	rec, ok := h.agents[agentID]
	if !ok || token == "" {
		return nil, ErrMianshaUnauthorized
	}
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], rec.tokenHash[:]) != 1 {
		return nil, ErrMianshaUnauthorized
	}
	return rec, nil
}

func (h *MianshaHub) currentTime() time.Time {
	if h != nil && h.now != nil {
		return h.now()
	}
	return time.Now()
}

func mianshaLeaseDuration(cmd MianshaCommand) time.Duration {
	timeout := cmd.TimeoutSec
	if timeout <= 0 {
		timeout = 60
	}
	return time.Duration(timeout)*time.Second + mianshaLeaseGrace
}

func mianshaAppendResultLocked(rec *mianshaAgentRecord, result MianshaResult) {
	rec.results[result.CommandID] = result
	rec.resultOrder = append(rec.resultOrder, result.CommandID)
	for len(rec.resultOrder) > mianshaMaxResults {
		old := rec.resultOrder[0]
		rec.resultOrder = rec.resultOrder[1:]
		delete(rec.results, old)
		delete(rec.finished, old)
	}
}

// expireLeasesLocked returns abandoned work to the head of the pending queue.
// A command that exhausts its bounded delivery attempts becomes a failure
// receipt instead of being retried forever. Caller holds h.mu.
func (h *MianshaHub) expireLeasesLocked(rec *mianshaAgentRecord, now time.Time) bool {
	if len(rec.inflight) == 0 {
		return false
	}
	ids := make([]string, 0, len(rec.inflight))
	for id := range rec.inflight {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	changed := false
	var requeued []MianshaCommand
	for _, id := range ids {
		cmd := rec.inflight[id]
		if !cmd.LeaseUntil.IsZero() && now.Before(cmd.LeaseUntil) {
			continue
		}
		delete(rec.inflight, id)
		changed = true
		if cmd.Attempts >= mianshaMaxAttempts {
			rec.finished[id] = cmd
			mianshaAppendResultLocked(rec, MianshaResult{
				CommandID: id, OK: false, Error: fmt.Sprintf("delivery lease expired after %d attempts", cmd.Attempts), ReceivedAt: now,
			})
			continue
		}
		cmd.LeaseUntil = time.Time{}
		requeued = append(requeued, cmd)
	}
	if len(requeued) > 0 {
		rec.pending = append(requeued, rec.pending...)
	}
	return changed
}

// Poll authenticates the endpoint, refreshes liveness and leases all queued
// commands to it. Abandoned leases are redelivered with the same command ID and
// an incremented attempt count, so endpoints can reuse cached results.
func (h *MianshaHub) Poll(agentID, token string) ([]MianshaCommand, error) {
	if h == nil {
		return nil, ErrMianshaInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, err := h.authenticateLocked(agentID, token)
	if err != nil {
		return nil, err
	}
	before := h.cloneStateLocked()
	now := h.currentTime()
	h.expireLeasesLocked(rec, now)
	rec.info.LastSeen = now
	out := make([]MianshaCommand, len(rec.pending))
	copy(out, rec.pending)
	for i := range out {
		out[i].Attempts++
		out[i].LeaseUntil = now.Add(mianshaLeaseDuration(out[i]))
		rec.inflight[out[i].ID] = out[i]
	}
	rec.pending = nil
	if err := h.commitLocked(before); err != nil {
		return nil, err
	}
	return out, nil
}

// SubmitResult authenticates the endpoint and records exactly one result for
// a command that was leased to that same endpoint. Repeated identical delivery
// is idempotent at the status level (the first stored result is preserved).
func (h *MianshaHub) SubmitResult(agentID, token string, result MianshaResult) error {
	if h == nil {
		return ErrMianshaInvalid
	}
	if len(result.Output) > mianshaMaxOutputBytes || len(result.DataBase64) > (mianshaMaxFileBytes*4/3+16) || len(result.Error) > 4096 {
		return fmt.Errorf("%w: result too large", ErrMianshaInvalid)
	}
	// Cancellation is an operator-only state. Ignore any endpoint-supplied flag
	// so an agent cannot forge a withdrawal or produce an inconsistent receipt.
	result.Cancelled = false
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, err := h.authenticateLocked(agentID, token)
	if err != nil {
		return err
	}
	now := h.currentTime()
	if _, done := rec.results[result.CommandID]; done {
		rec.info.LastSeen = now
		return nil
	}
	cmd, leased := rec.inflight[result.CommandID]
	if !leased {
		rec.info.LastSeen = now
		return ErrMianshaNotFound
	}
	before := h.cloneStateLocked()
	rec.info.LastSeen = now
	result.ReceivedAt = now
	delete(rec.inflight, result.CommandID)
	rec.finished[result.CommandID] = cmd
	mianshaAppendResultLocked(rec, result)
	if err := h.commitLocked(before); err != nil {
		return err
	}
	return nil
}

// ListAgents returns a stable-ID-sorted safe view of enrolled endpoints.
func (h *MianshaHub) ListAgents() []MianshaAgentView {
	if h == nil {
		return []MianshaAgentView{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.currentTime()
	out := make([]MianshaAgentView, 0, len(h.agents))
	for _, rec := range h.agents {
		v := rec.info
		v.Pending = len(rec.pending)
		v.Inflight = len(rec.inflight)
		v.ResultCount = len(rec.results)
		v.Online = !v.LastSeen.IsZero() && now.Sub(v.LastSeen) <= mianshaOnlineWindow
		out = append(out, v)
	}
	// Small N and avoid exposing map iteration order in API responses.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func validateMianshaCommand(cmd *MianshaCommand) error {
	cmd.Action = strings.TrimSpace(cmd.Action)
	switch cmd.Action {
	case "ping", "info":
	case "exec":
		if strings.TrimSpace(cmd.Command) == "" || len(cmd.Command) > mianshaMaxCommandBytes {
			return fmt.Errorf("%w: exec requires command of 1..%d bytes", ErrMianshaInvalid, mianshaMaxCommandBytes)
		}
	case "list_files", "read_file":
		if strings.TrimSpace(cmd.Path) == "" || len(cmd.Path) > 4096 {
			return fmt.Errorf("%w: %s requires a path", ErrMianshaInvalid, cmd.Action)
		}
	case "write_file":
		if strings.TrimSpace(cmd.Path) == "" || len(cmd.Path) > 4096 || cmd.DataBase64 == "" {
			return fmt.Errorf("%w: write_file requires path and data_base64", ErrMianshaInvalid)
		}
		raw, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
		if err != nil || len(raw) > mianshaMaxFileBytes {
			return fmt.Errorf("%w: invalid or oversized write_file data", ErrMianshaInvalid)
		}
	case "tcp_exchange":
		target := strings.TrimSpace(cmd.Target)
		host, portStr, err := net.SplitHostPort(target)
		port, portErr := strconv.Atoi(portStr)
		if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: tcp_exchange requires target host:port with port 1..65535", ErrMianshaInvalid)
		}
		raw, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
		if err != nil || len(raw) > mianshaMaxTCPRequest {
			return fmt.Errorf("%w: tcp_exchange request must be valid base64 of at most %d bytes", ErrMianshaInvalid, mianshaMaxTCPRequest)
		}
		if cmd.MaxBytes == 0 {
			cmd.MaxBytes = mianshaDefaultTCPBytes
		}
		if cmd.MaxBytes < 1 || cmd.MaxBytes > mianshaMaxTCPResponse {
			return fmt.Errorf("%w: tcp_exchange max_bytes must be 1..%d", ErrMianshaInvalid, mianshaMaxTCPResponse)
		}
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
		cmd.Target = net.JoinHostPort(host, strconv.Itoa(port))
		cmd.DataBase64 = base64.StdEncoding.EncodeToString(raw)
	case "tcp_scan":
		host, err := NormalizeMianshaScanHost(cmd.Target)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrMianshaInvalid, err)
		}
		ports, err := ParseMianshaPortSpec(cmd.Ports)
		if err != nil {
			return fmt.Errorf("%w: tcp_scan %v", ErrMianshaInvalid, err)
		}
		cmd.Target, cmd.Ports = host, FormatMianshaPortSpec(ports)
	case "http_request":
		rawURL := strings.TrimSpace(cmd.URL)
		if len(rawURL) == 0 || len(rawURL) > 8192 {
			return fmt.Errorf("%w: http_request requires url of 1..8192 bytes", ErrMianshaInvalid)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("%w: http_request url must use http:// or https:// with a host", ErrMianshaInvalid)
		}
		cmd.URL = rawURL
		cmd.Method = strings.ToUpper(strings.TrimSpace(cmd.Method))
		if cmd.Method == "" {
			cmd.Method = http.MethodGet
		}
		switch cmd.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			return fmt.Errorf("%w: unsupported http_request method %q", ErrMianshaInvalid, cmd.Method)
		}
		raw, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
		if err != nil || len(raw) > mianshaMaxTCPRequest {
			return fmt.Errorf("%w: http_request body must be valid base64 of at most %d bytes", ErrMianshaInvalid, mianshaMaxTCPRequest)
		}
		cmd.DataBase64 = base64.StdEncoding.EncodeToString(raw)
		if cmd.MaxBytes == 0 {
			cmd.MaxBytes = mianshaDefaultTCPBytes
		}
		if cmd.MaxBytes < 1 || cmd.MaxBytes > mianshaMaxTCPResponse {
			return fmt.Errorf("%w: http_request max_bytes must be 1..%d", ErrMianshaInvalid, mianshaMaxTCPResponse)
		}
		if len(cmd.Headers) > 32 {
			return fmt.Errorf("%w: http_request supports at most 32 headers", ErrMianshaInvalid)
		}
		headers := make(map[string]string, len(cmd.Headers))
		totalHeaderBytes := 0
		for name, value := range cmd.Headers {
			if !mianshaValidHeaderName(name) || strings.ContainsAny(value, "\r\n\x00") {
				return fmt.Errorf("%w: invalid http_request header %q", ErrMianshaInvalid, name)
			}
			canonical := http.CanonicalHeaderKey(name)
			switch canonical {
			case "Content-Length", "Transfer-Encoding", "Connection", "Proxy-Connection", "Upgrade", "Keep-Alive", "Te", "Trailer":
				return fmt.Errorf("%w: http_request header %q is managed by the transport", ErrMianshaInvalid, canonical)
			}
			if _, duplicate := headers[canonical]; duplicate {
				return fmt.Errorf("%w: duplicate http_request header %q", ErrMianshaInvalid, canonical)
			}
			totalHeaderBytes += len(canonical) + len(value)
			if totalHeaderBytes > mianshaMaxTCPRequest {
				return fmt.Errorf("%w: http_request headers exceed %d bytes", ErrMianshaInvalid, mianshaMaxTCPRequest)
			}
			headers[canonical] = value
		}
		cmd.Headers = headers
	default:
		return fmt.Errorf("%w: unsupported action %q", ErrMianshaInvalid, cmd.Action)
	}
	if cmd.TimeoutSec == 0 {
		cmd.TimeoutSec = 60
	}
	if cmd.TimeoutSec < 1 || cmd.TimeoutSec > 300 {
		return fmt.Errorf("%w: timeout_sec must be 1..300", ErrMianshaInvalid)
	}
	return nil
}

func mianshaValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range []byte(name) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// redactMianshaURL keeps the request target useful for operator views while
// replacing any URL-embedded password. Stored commands retain the original URL
// so an authenticated operator can intentionally retry the same request.
func redactMianshaURL(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		// Never use the original string as a fallback: even a malformed URL may
		// contain a password before the syntax error.
		return "<invalid-url>"
	}
	return parsed.Redacted()
}

// Enqueue appends a validated command to one agent's queue.
func (h *MianshaHub) Enqueue(agentID string, cmd MianshaCommand) (MianshaCommand, error) {
	if h == nil {
		return MianshaCommand{}, ErrMianshaInvalid
	}
	if err := validateMianshaCommand(&cmd); err != nil {
		return MianshaCommand{}, err
	}
	cmd.TaskID = mianshaCleanField(cmd.TaskID, 128)
	id, err := mianshaRandomHex(12)
	if err != nil {
		return MianshaCommand{}, err
	}
	cmd.ID = id
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return MianshaCommand{}, ErrMianshaNotFound
	}
	if _, cancelled := h.cancelledTasks[cmd.TaskID]; cmd.TaskID != "" && cancelled {
		return MianshaCommand{}, ErrMianshaTaskCancelled
	}
	// The cap covers queued plus leased work so retries cannot grow memory or
	// snapshots without bound while an endpoint is offline.
	if len(rec.pending)+len(rec.inflight) >= mianshaMaxPending {
		return MianshaCommand{}, ErrMianshaBusy
	}
	before := h.cloneStateLocked()
	cmd.CreatedAt = h.currentTime()
	cmd.Attempts = 0
	cmd.LeaseUntil = time.Time{}
	rec.pending = append(rec.pending, cmd)
	if err := h.commitLocked(before); err != nil {
		return MianshaCommand{}, err
	}
	return cmd, nil
}

// ListCommands returns active work and terminal receipts in newest-first order.
// Terminal commands keep their original action metadata so operators can audit
// attempts and safely retry a completed command under a new ID.
func (h *MianshaHub) ListCommands(agentID string) ([]MianshaCommandView, error) {
	if h == nil {
		return nil, ErrMianshaInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return nil, ErrMianshaNotFound
	}
	out := make([]MianshaCommandView, 0, len(rec.pending)+len(rec.inflight)+len(rec.results))
	for _, cmd := range rec.pending {
		out = append(out, MianshaCommandView{
			ID: cmd.ID, Action: cmd.Action, TaskID: cmd.TaskID, Command: cmd.Command, Path: cmd.Path, Target: cmd.Target, Ports: cmd.Ports, MaxBytes: cmd.MaxBytes, URL: cmd.URL, Method: cmd.Method, InsecureTLS: cmd.InsecureTLS, TimeoutSec: cmd.TimeoutSec,
			RetryOf: cmd.RetryOf, CreatedAt: cmd.CreatedAt, Attempts: cmd.Attempts, LeaseUntil: cmd.LeaseUntil, Status: "pending",
		})
	}
	for _, cmd := range rec.inflight {
		out = append(out, MianshaCommandView{
			ID: cmd.ID, Action: cmd.Action, TaskID: cmd.TaskID, Command: cmd.Command, Path: cmd.Path, Target: cmd.Target, Ports: cmd.Ports, MaxBytes: cmd.MaxBytes, URL: cmd.URL, Method: cmd.Method, InsecureTLS: cmd.InsecureTLS, TimeoutSec: cmd.TimeoutSec,
			RetryOf: cmd.RetryOf, CreatedAt: cmd.CreatedAt, Attempts: cmd.Attempts, LeaseUntil: cmd.LeaseUntil, Status: "inflight",
		})
	}
	for _, id := range rec.resultOrder {
		result, ok := rec.results[id]
		if !ok {
			continue
		}
		view := MianshaCommandView{ID: id, Status: "failed"}
		if result.OK {
			view.Status = "succeeded"
		} else if result.Cancelled {
			view.Status = "cancelled"
		}
		if cmd, ok := rec.finished[id]; ok {
			view.Action, view.Command, view.Path, view.TimeoutSec = cmd.Action, cmd.Command, cmd.Path, cmd.TimeoutSec
			view.Target, view.Ports, view.MaxBytes = cmd.Target, cmd.Ports, cmd.MaxBytes
			view.URL, view.Method, view.InsecureTLS = redactMianshaURL(cmd.URL), cmd.Method, cmd.InsecureTLS
			view.TaskID = cmd.TaskID
			view.RetryOf, view.CreatedAt, view.Attempts, view.LeaseUntil = cmd.RetryOf, cmd.CreatedAt, cmd.Attempts, cmd.LeaseUntil
		}
		receipt := result
		view.Result = &receipt
		out = append(out, view)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := out[i].CreatedAt, out[j].CreatedAt
		if ti.IsZero() && out[i].Result != nil {
			ti = out[i].Result.ReceivedAt
		}
		if tj.IsZero() && out[j].Result != nil {
			tj = out[j].Result.ReceivedAt
		}
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// CancelCommand withdraws pending or leased work. Cancelling an in-flight
// command cannot stop code already executing on the endpoint; it records a
// terminal receipt so any later report is acknowledged but ignored.
func (h *MianshaHub) CancelCommand(agentID, commandID string) (MianshaResult, error) {
	if h == nil {
		return MianshaResult{}, ErrMianshaInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return MianshaResult{}, ErrMianshaNotFound
	}
	if existing, done := rec.results[commandID]; done {
		if existing.Cancelled {
			return existing, nil
		}
		return MianshaResult{}, fmt.Errorf("%w: command already completed", ErrMianshaConflict)
	}
	pendingIndex := -1
	for i := range rec.pending {
		if rec.pending[i].ID == commandID {
			pendingIndex = i
			break
		}
	}
	cmd, leased := rec.inflight[commandID]
	if pendingIndex < 0 && !leased {
		return MianshaResult{}, ErrMianshaNotFound
	}
	before := h.cloneStateLocked()
	now := h.currentTime()
	if pendingIndex >= 0 {
		cmd = rec.pending[pendingIndex]
		rec.pending = append(rec.pending[:pendingIndex], rec.pending[pendingIndex+1:]...)
	} else {
		delete(rec.inflight, commandID)
	}
	result := MianshaResult{CommandID: commandID, OK: false, Error: "cancelled by operator", ReceivedAt: now, Cancelled: true}
	rec.finished[commandID] = cmd
	mianshaAppendResultLocked(rec, result)
	if err := h.commitLocked(before); err != nil {
		return MianshaResult{}, err
	}
	return result, nil
}

// CancelTaskCommands withdraws every pending or leased command issued by one
// task across all enrolled endpoints. It is called when the task is cancelled:
// a tool timeout intentionally leaves a command queryable, but cancelling the
// owning task must not allow that command to execute later. Leased commands
// receive a terminal cancelled receipt, so late endpoint reports are ignored.
// Commands from other tasks and already completed commands are never changed.
func (h *MianshaHub) CancelTaskCommands(taskID string) (int, error) {
	if h == nil {
		return 0, ErrMianshaInvalid
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return 0, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	before := h.cloneStateLocked()
	now := h.currentTime()
	previousCancelled := make(map[string]time.Time, len(h.cancelledTasks))
	for id, at := range h.cancelledTasks {
		previousCancelled[id] = at
	}
	_, alreadyCancelled := h.cancelledTasks[taskID]
	if !alreadyCancelled {
		h.rememberCancelledTaskLocked(taskID, now)
	}
	cancelled := 0
	for _, rec := range h.agents {
		pending := make([]MianshaCommand, 0, len(rec.pending))
		var matched []MianshaCommand
		for _, cmd := range rec.pending {
			if cmd.TaskID == taskID {
				matched = append(matched, cmd)
			} else {
				pending = append(pending, cmd)
			}
		}
		inflightIDs := make([]string, 0)
		for id, cmd := range rec.inflight {
			if cmd.TaskID == taskID {
				inflightIDs = append(inflightIDs, id)
			}
		}
		sort.Strings(inflightIDs)
		for _, id := range inflightIDs {
			matched = append(matched, rec.inflight[id])
			delete(rec.inflight, id)
		}
		if len(matched) == 0 {
			continue
		}
		rec.pending = pending
		for _, cmd := range matched {
			rec.finished[cmd.ID] = cmd
			mianshaAppendResultLocked(rec, MianshaResult{
				CommandID: cmd.ID, OK: false, Error: "cancelled because owning task was cancelled",
				ReceivedAt: now, Cancelled: true,
			})
			cancelled++
		}
	}
	if cancelled == 0 && alreadyCancelled {
		return 0, nil
	}
	if err := h.commitLocked(before); err != nil {
		h.cancelledTasks = previousCancelled
		return 0, err
	}
	return cancelled, nil
}

// rememberCancelledTaskLocked closes the enqueue/cancel race: enqueue and
// cancellation serialize on h.mu, so a command either exists before cleanup
// (and is withdrawn) or is rejected afterwards. Tombstones are bounded and
// snapshotted so a restarted process cannot enqueue work for a cancelled task.
// Caller holds h.mu.
func (h *MianshaHub) rememberCancelledTaskLocked(taskID string, at time.Time) {
	if len(h.cancelledTasks) >= mianshaMaxCancelledTasks {
		oldestID := ""
		var oldest time.Time
		for id, when := range h.cancelledTasks {
			if oldestID == "" || when.Before(oldest) || (when.Equal(oldest) && id < oldestID) {
				oldestID, oldest = id, when
			}
		}
		delete(h.cancelledTasks, oldestID)
	}
	h.cancelledTasks[taskID] = at
}

// RetryCommand creates a fresh pending command from a terminal command. The
// new ID prevents endpoints from answering with a cached old result. Only one
// active rerun of a given command is allowed at a time.
func (h *MianshaHub) RetryCommand(agentID, commandID string) (MianshaCommand, error) {
	if h == nil {
		return MianshaCommand{}, ErrMianshaInvalid
	}
	id, err := mianshaRandomHex(12)
	if err != nil {
		return MianshaCommand{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return MianshaCommand{}, ErrMianshaNotFound
	}
	original, ok := rec.finished[commandID]
	if !ok {
		if _, legacy := rec.results[commandID]; legacy {
			return MianshaCommand{}, fmt.Errorf("%w: legacy receipt has no stored command payload", ErrMianshaConflict)
		}
		for _, cmd := range rec.pending {
			if cmd.ID == commandID {
				return MianshaCommand{}, fmt.Errorf("%w: only completed commands can be retried", ErrMianshaConflict)
			}
		}
		if _, leased := rec.inflight[commandID]; leased {
			return MianshaCommand{}, fmt.Errorf("%w: only completed commands can be retried", ErrMianshaConflict)
		}
		return MianshaCommand{}, ErrMianshaNotFound
	}
	if _, done := rec.results[commandID]; !done {
		return MianshaCommand{}, ErrMianshaNotFound
	}
	if original.TaskID != "" {
		if _, cancelled := h.cancelledTasks[original.TaskID]; cancelled {
			return MianshaCommand{}, ErrMianshaTaskCancelled
		}
	}
	for _, cmd := range rec.pending {
		if cmd.RetryOf == commandID {
			return MianshaCommand{}, fmt.Errorf("%w: a rerun of this command is already pending", ErrMianshaConflict)
		}
	}
	for _, cmd := range rec.inflight {
		if cmd.RetryOf == commandID {
			return MianshaCommand{}, fmt.Errorf("%w: a rerun of this command is already in flight", ErrMianshaConflict)
		}
	}
	if len(rec.pending)+len(rec.inflight) >= mianshaMaxPending {
		return MianshaCommand{}, ErrMianshaBusy
	}
	before := h.cloneStateLocked()
	cmd := original
	cmd.ID = id
	cmd.CreatedAt = h.currentTime()
	cmd.Attempts = 0
	cmd.LeaseUntil = time.Time{}
	cmd.RetryOf = commandID
	rec.pending = append(rec.pending, cmd)
	if err := h.commitLocked(before); err != nil {
		return MianshaCommand{}, err
	}
	return cmd, nil
}

// RevokeAgent permanently invalidates an endpoint's bearer token and removes
// its queued work and saved receipts. The deletion is persisted before success
// is reported; if persistence fails, the pre-revocation state is restored.
// Already-delivered commands may still run on the host, but can no longer
// authenticate to upload a result. Reconnecting requires a fresh enrollment.
func (h *MianshaHub) RevokeAgent(agentID string) (MianshaRevocation, error) {
	if h == nil {
		return MianshaRevocation{}, ErrMianshaInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return MianshaRevocation{}, ErrMianshaNotFound
	}
	before := h.cloneStateLocked()
	summary := MianshaRevocation{
		AgentID:           agentID,
		DiscardedPending:  len(rec.pending),
		DiscardedInflight: len(rec.inflight),
		DiscardedResults:  len(rec.results),
	}
	delete(h.agents, agentID)
	if err := h.commitLocked(before); err != nil {
		return MianshaRevocation{}, err
	}
	return summary, nil
}

// Results returns completed results for one agent in arrival order.
func (h *MianshaHub) Results(agentID string) ([]MianshaResult, error) {
	if h == nil {
		return nil, ErrMianshaInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.agents[agentID]
	if !ok {
		return nil, ErrMianshaNotFound
	}
	out := make([]MianshaResult, 0, len(rec.resultOrder))
	for _, id := range rec.resultOrder {
		if r, ok := rec.results[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}
