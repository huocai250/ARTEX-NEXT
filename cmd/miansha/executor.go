package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/next"
)

const agentVersion = "0.1.0"

const mianshaMaxCapturedOutput = 4 << 20
const mianshaMaxTransferBytes = 16 << 20

type localHostInfo struct {
	Hostname   string `json:"hostname"`
	Username   string `json:"username"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	PID        int    `json:"pid"`
	WorkingDir string `json:"working_dir"`
	Agent      string `json:"agent_version"`
}

func currentHostInfo() localHostInfo {
	hostname, _ := os.Hostname()
	wd, _ := os.Getwd()
	return localHostInfo{
		Hostname: hostname, Username: currentUsername(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		PID: os.Getpid(), WorkingDir: wd, Agent: agentVersion,
	}
}

func currentUsername() string {
	if v := os.Getenv("USERNAME"); v != "" {
		return v
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return ""
}

type cappedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := c.max - c.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			c.truncated = true
			_, _ = c.buf.Write(p[:remaining])
		} else {
			_, _ = c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return original, nil
}

func executeMianshaCommand(parent context.Context, cmd next.MianshaCommand) next.MianshaResult {
	res := next.MianshaResult{CommandID: cmd.ID}
	timeout := time.Duration(cmd.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	switch cmd.Action {
	case "ping":
		res.OK, res.Output = true, "pong"
	case "info":
		raw, err := json.Marshal(currentHostInfo())
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Output = true, string(raw)
	case "exec":
		output, exitCode, err := runShellCommand(ctx, cmd.Command)
		res.Output, res.ExitCode = output, exitCode
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = exitCode == 0
		if !res.OK {
			res.Error = fmt.Sprintf("command exited with code %d", exitCode)
		}
	case "list_files":
		entries, err := os.ReadDir(cmd.Path)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		type fileEntry struct {
			Name    string      `json:"name"`
			IsDir   bool        `json:"is_dir"`
			Size    int64       `json:"size"`
			Mode    os.FileMode `json:"mode"`
			ModTime time.Time   `json:"mod_time"`
		}
		out := make([]fileEntry, 0, len(entries))
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			out = append(out, fileEntry{Name: entry.Name(), IsDir: entry.IsDir(), Size: info.Size(), Mode: info.Mode(), ModTime: info.ModTime()})
		}
		raw, err := json.Marshal(out)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Output = true, string(raw)
	case "read_file":
		info, err := os.Stat(cmd.Path)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		if info.IsDir() {
			res.Error = "read_file path is a directory"
			return res
		}
		if info.Size() > mianshaMaxTransferBytes {
			res.Error = fmt.Sprintf("file exceeds %d byte transfer limit", mianshaMaxTransferBytes)
			return res
		}
		raw, err := os.ReadFile(cmd.Path)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.DataBase64 = true, base64.StdEncoding.EncodeToString(raw)
	case "write_file":
		raw, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
		if err != nil {
			res.Error = "invalid base64 data: " + err.Error()
			return res
		}
		if len(raw) > mianshaMaxTransferBytes {
			res.Error = fmt.Sprintf("decoded data exceeds %d byte transfer limit", mianshaMaxTransferBytes)
			return res
		}
		if err := os.MkdirAll(filepath.Dir(cmd.Path), 0755); err != nil {
			res.Error = err.Error()
			return res
		}
		if err := writeFileAtomically(cmd.Path, raw); err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Output = true, fmt.Sprintf("wrote %d bytes", len(raw))
	case "tcp_exchange":
		raw, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
		if err != nil {
			res.Error = "invalid base64 request: " + err.Error()
			return res
		}
		response, summary, err := exchangeMianshaTCP(ctx, cmd.Target, raw, cmd.MaxBytes)
		res.Output = summary
		if len(response) > 0 {
			res.DataBase64 = base64.StdEncoding.EncodeToString(response)
		}
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = true
	case "tcp_scan":
		report, err := scanMianshaTCP(ctx, cmd.Target, cmd.Ports, mianshaScanDialTimeout)
		res.Output = report
		if err != nil {
			res.Error = err.Error()
			return res
		}
		// A complete scan can contain per-port errors. OK describes completion
		// of the endpoint operation, not whether any service was found.
		res.OK = true
	case "http_request":
		response, summary, err := exchangeMianshaHTTP(ctx, cmd)
		res.Output = summary
		if len(response) > 0 {
			res.DataBase64 = base64.StdEncoding.EncodeToString(response)
		}
		if err != nil {
			res.Error = err.Error()
			return res
		}
		// Any valid HTTP response is a completed exchange, including 4xx/5xx.
		res.OK = true
	default:
		res.Error = fmt.Sprintf("unsupported action %q", cmd.Action)
	}
	return res
}

// exchangeMianshaHTTP performs one explicit HTTP(S) request from the endpoint.
// It does not follow redirects or transparently decode compressed bodies.
// TLS verification is disabled only when the task explicitly sets insecure_tls
// (for example a lab appliance with a self-signed certificate).
// newMianshaHTTPTransport builds a per-command transport owned by the endpoint.
// Proxy is deliberately nil: HTTP(S)_PROXY in the service environment must not
// reroute operator-mediated internal requests, nor receive their credentials.
func newMianshaHTTPTransport(insecureTLS bool) *http.Transport {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.MaxResponseHeaderBytes = 64 << 10
	// #nosec G402 -- opt-in for operator-authorized internal appliances.
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecureTLS}
	return transport
}

func exchangeMianshaHTTP(ctx context.Context, cmd next.MianshaCommand) (response []byte, summary string, err error) {
	if len(cmd.URL) == 0 || len(cmd.URL) > 8192 {
		return nil, "", fmt.Errorf("http_request requires url of 1..8192 bytes")
	}
	requestBytes, err := base64.StdEncoding.DecodeString(cmd.DataBase64)
	if err != nil {
		return nil, "", fmt.Errorf("invalid base64 request: %w", err)
	}
	if len(requestBytes) > 32<<10 {
		return nil, "", fmt.Errorf("http request body exceeds %d bytes", 32<<10)
	}
	maxBytes := cmd.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 64 << 10
	}
	if maxBytes > 1<<20 {
		return nil, "", fmt.Errorf("http max_bytes exceeds %d", 1<<20)
	}
	method := strings.ToUpper(strings.TrimSpace(cmd.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, cmd.URL, bytes.NewReader(requestBytes))
	if err != nil {
		// net/http parse errors can quote the original URL, including userinfo.
		// The queue already validated syntax; never echo it back in a receipt.
		return nil, "", fmt.Errorf("invalid http request method or URL")
	}
	for name, value := range cmd.Headers {
		if strings.EqualFold(name, "Host") {
			req.Host = value
			continue
		}
		req.Header.Set(name, value)
	}
	transport := newMianshaHTTPTransport(cmd.InsecureTLS)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		// url.Error repeats the full request URL. Keep the useful underlying
		// transport failure, but never copy URL userinfo into command receipts.
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			err = urlErr.Err
		}
		return nil, "http exchange failed before response headers", fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	truncated := false
	if len(body) > maxBytes {
		body = body[:maxBytes]
		truncated = true
	}
	var b strings.Builder
	displayURL := cmd.URL
	if resp.Request != nil && resp.Request.URL != nil {
		displayURL = resp.Request.URL.Redacted()
	}
	fmt.Fprintf(&b, "status=%s method=%s url=%s body_bytes=%d truncated=%t\n", resp.Status, method, displayURL, len(body), truncated)
	names := make([]string, 0, len(resp.Header))
	for name := range resp.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range resp.Header.Values(name) {
			fmt.Fprintf(&b, "%s: %s\n", name, value)
		}
	}
	summary = b.String()
	if readErr != nil {
		return body, summary, fmt.Errorf("http read: %w", readErr)
	}
	return body, summary, nil
}

// exchangeMianshaTCP performs one endpoint-mediated, bounded TCP exchange.
// The socket is always closed before returning. Receiving bytes until the
// read deadline is a successful exchange: request/response protocols such as
// HTTP/1.1 keep-alive do not necessarily close the connection after replying.
func exchangeMianshaTCP(ctx context.Context, target string, request []byte, maxBytes int) (response []byte, summary string, err error) {
	if len(request) > 32<<10 {
		return nil, "", fmt.Errorf("tcp request exceeds %d bytes", 32<<10)
	}
	if maxBytes <= 0 {
		maxBytes = 64 << 10
	}
	if maxBytes > 1<<20 {
		return nil, "", fmt.Errorf("tcp max_bytes exceeds %d", 1<<20)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, "sent=0 received=0", fmt.Errorf("tcp dial %s: %w", target, err)
	}
	defer conn.Close()
	// Context cancellation interrupts both writes and reads. The command
	// timeout is already the context deadline set by executeMianshaCommand.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	written := 0
	for written < len(request) {
		n, werr := conn.Write(request[written:])
		written += n
		if werr != nil {
			return nil, fmt.Sprintf("sent=%d received=0", written), fmt.Errorf("tcp write: %w", werr)
		}
	}
	if len(request) > 0 {
		if half, ok := conn.(*net.TCPConn); ok {
			_ = half.CloseWrite()
		}
	}
	mode := "eof"
	var readErr error
	buf := make([]byte, 32<<10)
	for len(response) < maxBytes {
		size := len(buf)
		if remaining := maxBytes - len(response); remaining < size {
			size = remaining
		}
		n, rerr := conn.Read(buf[:size])
		if n > 0 {
			response = append(response, buf[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			if ctx.Err() != nil {
				if len(response) > 0 {
					mode = "deadline"
					break
				}
				readErr = ctx.Err()
				break
			}
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				if len(response) > 0 {
					mode = "deadline"
					break
				}
			}
			mode, readErr = "error", fmt.Errorf("tcp read: %w", rerr)
			break
		}
	}
	if len(response) >= maxBytes && readErr == nil {
		mode = "max_bytes"
	}
	summary = fmt.Sprintf("target=%s sent=%d received=%d end=%s", target, written, len(response), mode)
	return response, summary, readErr
}

// writeFileAtomically replaces a remote file only after the complete payload
// has been written and flushed to a temporary file in the same directory.
// Existing files keep their permission bits; new files use 0644. A failed
// write leaves the previous file untouched and removes the temporary file.
func writeFileAtomically(path string, data []byte) error {
	mode := os.FileMode(0644)
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("write_file path is a directory")
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".miansha-write-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	closed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	closed = true
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return nil
}

func runShellCommand(ctx context.Context, command string) (string, int, error) {
	var exe string
	var args []string
	if runtime.GOOS == "windows" {
		exe = "powershell.exe"
		args = []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; " + command}
	} else {
		exe = "/bin/sh"
		args = []string{"-c", command}
	}
	c := exec.CommandContext(ctx, exe, args...)
	c.Env = os.Environ()
	capture := &cappedBuffer{max: mianshaMaxCapturedOutput}
	c.Stdout = capture
	c.Stderr = capture
	err := c.Run()
	output := capture.buf.String()
	if capture.truncated {
		output += "\n[output truncated by MianSha agent]"
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if ctx.Err() != nil {
			return output, exitCode, fmt.Errorf("command timed out or cancelled: %w", ctx.Err())
		} else {
			return output, exitCode, err
		}
	}
	return output, exitCode, nil
}
