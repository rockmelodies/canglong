package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canglong/canglong/internal/policy"
)

const (
	maxFrameBytes = 4 << 20
	maxHTTPBody   = 8 << 20
)

// Transport carries one JSON-RPC message and returns one response message.
type Transport interface {
	RoundTrip(ctx context.Context, payload []byte) ([]byte, error)
	Send(ctx context.Context, payload []byte) error
	Close() error
}

// processTransport runs a persistent stdio MCP process (local or over SSH).
type processTransport struct {
	label   string
	command string
	args    []string
	cleanup func()

	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
}

func newProcessTransport(label, command string, args []string, cleanup func()) *processTransport {
	return &processTransport{label: label, command: command, args: args, cleanup: cleanup}
}

func (t *processTransport) startLocked() error {
	if t.cmd != nil {
		return nil
	}
	cmd := exec.Command(t.command, t.args...)
	cmd.Env = policy.SafeEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s 启动失败: %w", t.label, err)
	}
	t.cmd = cmd
	t.stdin = stdin
	t.reader = bufio.NewReaderSize(stdout, 64*1024)
	return nil
}

func (t *processTransport) RoundTrip(ctx context.Context, payload []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.startLocked(); err != nil {
		return nil, err
	}
	if err := t.writeLocked(payload); err != nil {
		t.closeLocked()
		return nil, err
	}
	type result struct {
		line []byte
		err  error
	}
	reader := t.reader
	ch := make(chan result, 1)
	go func() {
		line, err := readResponse(reader)
		ch <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		t.closeLocked()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return r.line, nil
	}
}

func readResponse(reader *bufio.Reader) ([]byte, error) {
	for {
		line, err := readLine(reader)
		if err != nil {
			return nil, err
		}
		if isResponse(line) {
			return line, nil
		}
	}
}

func (t *processTransport) Send(ctx context.Context, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := t.startLocked(); err != nil {
		return err
	}
	return t.writeLocked(payload)
}

func (t *processTransport) writeLocked(payload []byte) error {
	if len(payload) > maxFrameBytes || bytes.ContainsAny(payload, "\r\n") {
		return errors.New("JSON-RPC 消息格式不合法")
	}
	if _, err := t.stdin.Write(append(append([]byte{}, payload...), '\n')); err != nil {
		return err
	}
	return nil
}

func (t *processTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked()
	return nil
}

func (t *processTransport) closeLocked() {
	if t.stdin != nil {
		_ = t.stdin.Close()
	}
	if t.cmd != nil {
		_ = t.cmd.Process.Kill()
		_ = t.cmd.Wait()
	}
	t.cmd = nil
	t.stdin = nil
	t.reader = nil
	if t.cleanup != nil {
		t.cleanup()
		t.cleanup = nil
	}
}

func readLine(reader *bufio.Reader) ([]byte, error) {
	var out []byte
	for {
		chunk, prefix, err := reader.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(chunk) > maxFrameBytes {
			return nil, errors.New("JSON-RPC 帧过大")
		}
		out = append(out, chunk...)
		if !prefix {
			return out, nil
		}
	}
}

func isResponse(line []byte) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(line, &obj) != nil {
		return false
	}
	_, ok := obj["id"]
	return ok
}

// NewStdioTransport validates the local command and starts it lazily.
func NewStdioTransport(command string, args []string) (Transport, error) {
	if err := policy.ValidateMCPCommand(command, args); err != nil {
		return nil, err
	}
	return newProcessTransport("stdio", command, args, nil), nil
}

// NewSSHTransport starts a remote stdio command through the OpenSSH CLI. The
// private key is written to a 0600 temp file and removed on close.
func NewSSHTransport(host, user string, port int, privateKey, command string, args []string, timeout time.Duration) (Transport, error) {
	if err := policy.ValidateSSHHost(host, port); err != nil {
		return nil, err
	}
	if err := policy.ValidateSSHRemote(command, args); err != nil {
		return nil, err
	}
	sshArgs := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=" + strconv.Itoa(maxInt(5, int(timeout.Seconds()))),
	}
	cleanup := func() {}
	if port > 0 {
		sshArgs = append(sshArgs, "-p", strconv.Itoa(port))
	}
	if strings.TrimSpace(privateKey) != "" {
		dir, err := os.MkdirTemp("", "canglong-ssh-")
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, "id")
		if err := os.WriteFile(path, []byte(privateKey), 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
		sshArgs = append(sshArgs, "-i", path)
		cleanup = func() { _ = os.RemoveAll(dir) }
	}
	target := host
	if strings.TrimSpace(user) != "" {
		target = user + "@" + host
	}
	sshArgs = append(sshArgs, target, command)
	sshArgs = append(sshArgs, args...)
	return newProcessTransport("ssh", "ssh", sshArgs, cleanup), nil
}

// httpTransport speaks JSON-RPC over Streamable HTTP or SSE.
type httpTransport struct {
	endpoint     string
	token        string
	sse          bool
	client       *http.Client
	mu           sync.Mutex
	sessionID    string
}

func NewHTTPTransport(endpoint, token string, allowPrivate bool, timeout time.Duration, sse bool) (Transport, error) {
	if err := policy.CheckBaseURL(endpoint, allowPrivate); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	transport := &http.Transport{
		DialContext:           policy.GuardedDialContext(allowPrivate, timeout),
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	return &httpTransport{
		endpoint: endpoint, token: token, sse: sse,
		client: &http.Client{Timeout: timeout, Transport: transport},
	}, nil
}

func (t *httpTransport) RoundTrip(ctx context.Context, payload []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	resp, err := t.post(ctx, payload)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") || t.sse {
		return t.readSSE(resp.Body)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody))
	if err != nil {
		return nil, err
	}
	if !isResponse(raw) {
		return nil, errors.New("HTTP MCP 返回的不是 JSON-RPC 响应")
	}
	return raw, nil
}

func (t *httpTransport) Send(ctx context.Context, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	resp, err := t.post(ctx, payload)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (t *httpTransport) post(ctx context.Context, payload []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	if t.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", t.sessionID)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("MCP HTTP 请求失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("MCP HTTP 返回 %d", resp.StatusCode)
	}
	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		t.sessionID = sid
	}
	return resp, nil
}

func (t *httpTransport) readSSE(body io.Reader) ([]byte, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), maxHTTPBody)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		if isResponse([]byte(data)) {
			return []byte(data), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("SSE 没有返回 JSON-RPC 响应")
}

func (t *httpTransport) Close() error { return nil }

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
