package mcp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/policy"
	"github.com/canglong/canglong/internal/secret"
)

const (
	authAAD   = "mcp_servers.auth"
	sshKeyAAD = "mcp_servers.ssh_key"
)

type cachedClient struct {
	client    *Client
	updatedAt string
}

// Manager owns MCP server configuration, sessions, discovery, allowlists and
// health. Plaintext tokens and SSH keys never leave the manager.
type Manager struct {
	store   control.Store
	vault   *secret.Vault
	mu      sync.Mutex
	clients map[string]*cachedClient
}

func NewManager(store control.Store, vault *secret.Vault) *Manager {
	return &Manager{store: store, vault: vault, clients: map[string]*cachedClient{}}
}

func (m *Manager) ListServers(ctx context.Context) ([]ServerView, error) {
	rows, err := m.store.ListMCPServers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ServerView, 0, len(rows))
	for _, row := range rows {
		out = append(out, m.view(ctx, row))
	}
	return out, nil
}

func (m *Manager) GetServer(ctx context.Context, id string) (ServerView, error) {
	row, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return ServerView{}, err
	}
	if !ok {
		return ServerView{}, errors.New("执行节点不存在")
	}
	return m.view(ctx, row), nil
}

func (m *Manager) SaveServer(ctx context.Context, id string, in ServerInput) (ServerView, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > 80 {
		return ServerView{}, errors.New("节点名称不能为空且不超过 80 字")
	}
	transport := strings.ToLower(strings.TrimSpace(in.Transport))
	if transport == "streamable-http" || transport == "streamable_http" {
		transport = "http"
	}
	switch transport {
	case "stdio", "ssh", "sse", "http":
	default:
		return ServerView{}, errors.New("传输方式只能是 stdio、ssh、sse 或 http")
	}
	timeout := in.TimeoutSec
	if timeout <= 0 {
		timeout = 60
	}
	if timeout > 300 {
		timeout = 300
	}

	rec := control.MCPServer{
		Name: name, Transport: transport, Endpoint: strings.TrimSpace(in.Endpoint),
		Command: strings.TrimSpace(in.Command), Args: append([]string(nil), in.Args...),
		SSHHost: strings.TrimSpace(in.SSHHost), SSHUser: strings.TrimSpace(in.SSHUser),
		SSHPort: in.SSHPort, AllowPrivate: in.AllowPrivate, Enabled: in.Enabled, TimeoutSec: timeout,
	}
	switch transport {
	case "stdio":
		if err := policy.ValidateMCPCommand(rec.Command, rec.Args); err != nil {
			return ServerView{}, err
		}
		rec.Endpoint, rec.SSHHost, rec.SSHUser, rec.SSHPort = "", "", "", 0
	case "ssh":
		if rec.SSHPort == 0 {
			rec.SSHPort = 22
		}
		if err := policy.ValidateSSHHost(rec.SSHHost, rec.SSHPort); err != nil {
			return ServerView{}, err
		}
		if err := policy.ValidateSSHRemote(rec.Command, rec.Args); err != nil {
			return ServerView{}, err
		}
		rec.Endpoint = ""
	case "sse", "http":
		if err := policy.CheckBaseURL(rec.Endpoint, rec.AllowPrivate); err != nil {
			return ServerView{}, err
		}
		rec.Command, rec.Args, rec.SSHHost, rec.SSHUser, rec.SSHPort = "", nil, "", "", 0
	}

	rows, err := m.store.ListMCPServers(ctx)
	if err != nil {
		return ServerView{}, err
	}
	for _, row := range rows {
		if row.ID != id && strings.EqualFold(row.Name, name) {
			return ServerView{}, errors.New("节点名称已存在")
		}
	}

	if id == "" {
		auth, err := m.sealForTransport(in.AuthToken, authAAD, transport == "sse" || transport == "http")
		if err != nil {
			return ServerView{}, err
		}
		sshKey, err := m.sealForTransport(in.SSHKey, sshKeyAAD, transport == "ssh")
		if err != nil {
			return ServerView{}, err
		}
		rec.AuthCipher, rec.SSHKeyCipher = auth, sshKey
		rec.HealthStatus = "unknown"
		created, err := m.store.CreateMCPServer(ctx, rec)
		if err != nil {
			return ServerView{}, err
		}
		return m.view(ctx, created), nil
	}

	existing, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return ServerView{}, err
	}
	if !ok {
		return ServerView{}, errors.New("执行节点不存在")
	}
	existing.Name = rec.Name
	existing.Transport = rec.Transport
	existing.Endpoint = rec.Endpoint
	existing.Command = rec.Command
	existing.Args = rec.Args
	existing.SSHHost = rec.SSHHost
	existing.SSHUser = rec.SSHUser
	existing.SSHPort = rec.SSHPort
	existing.AllowPrivate = rec.AllowPrivate
	existing.Enabled = rec.Enabled
	existing.TimeoutSec = rec.TimeoutSec
	existing.HealthStatus = "unknown"
	existing.HealthError = ""
	existing.HealthLatencyMS = 0
	existing.HealthCheckedAt = ""
	if transport != "ssh" {
		existing.SSHKeyCipher = ""
	}
	if transport != "sse" && transport != "http" {
		existing.AuthCipher = ""
	}
	if in.ClearAuth {
		existing.AuthCipher = ""
	} else if strings.TrimSpace(in.AuthToken) != "" {
		if existing.AuthCipher, err = m.sealForTransport(in.AuthToken, authAAD, transport == "sse" || transport == "http"); err != nil {
			return ServerView{}, err
		}
	}
	if in.ClearSSHKey {
		existing.SSHKeyCipher = ""
	} else if strings.TrimSpace(in.SSHKey) != "" {
		if existing.SSHKeyCipher, err = m.sealForTransport(in.SSHKey, sshKeyAAD, transport == "ssh"); err != nil {
			return ServerView{}, err
		}
	}
	updated, err := m.store.UpdateMCPServer(ctx, existing)
	if err != nil {
		return ServerView{}, err
	}
	m.closeClient(id)
	return m.view(ctx, updated), nil
}

func (m *Manager) DeleteServer(ctx context.Context, id string) error {
	m.closeClient(id)
	return m.store.DeleteMCPServer(ctx, id)
}

// TestServer probes the node and persists health. Servers that do not implement
// ping fall back to tools/list.
func (m *Manager) TestServer(ctx context.Context, id string) (Health, error) {
	rec, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return Health{}, err
	}
	if !ok {
		return Health{}, errors.New("执行节点不存在")
	}
	started := time.Now()
	client, err := m.clientFor(ctx, rec)
	if err == nil {
		if err = client.Ping(ctx); err != nil {
			if _, listErr := client.ListTools(ctx); listErr == nil {
				err = nil
			}
		}
	}
	health := Health{LatencyMS: time.Since(started).Milliseconds(), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	if err != nil {
		health.Status = "error"
		health.Error = truncate(err.Error(), 200)
		m.closeClient(id)
	} else {
		health.Status = "ok"
	}
	_ = m.store.SetMCPHealth(ctx, id, health.Status, health.LatencyMS, health.CheckedAt, health.Error)
	return health, err
}

func (m *Manager) Discover(ctx context.Context, id string) ([]ToolView, error) {
	rec, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("执行节点不存在")
	}
	client, err := m.clientFor(ctx, rec)
	if err != nil {
		_ = m.store.SetMCPHealth(ctx, id, "error", 0, time.Now().UTC().Format(time.RFC3339), truncate(err.Error(), 200))
		return nil, err
	}
	started := time.Now()
	tools, err := client.ListTools(ctx)
	if err != nil {
		_ = m.store.SetMCPHealth(ctx, id, "error", time.Since(started).Milliseconds(), time.Now().UTC().Format(time.RFC3339), truncate(err.Error(), 200))
		m.closeClient(id)
		return nil, err
	}
	existing, _ := m.store.ListMCPTools(ctx, id)
	allowed := map[string]bool{}
	for _, tool := range existing {
		allowed[tool.Name] = tool.Allowed
	}
	rows := make([]control.MCPTool, 0, len(tools))
	for _, tool := range tools {
		rows = append(rows, control.MCPTool{
			ServerID: id, Name: tool.Name, Description: tool.Description,
			Allowed: allowed[tool.Name], DiscoveredAt: time.Now().UTC().Format(time.RFC3339),
		})
	}
	if err := m.store.ReplaceMCPTools(ctx, id, rows); err != nil {
		return nil, err
	}
	_ = m.store.SetMCPHealth(ctx, id, "ok", time.Since(started).Milliseconds(), time.Now().UTC().Format(time.RFC3339), "")
	return m.ListTools(ctx, id)
}

func (m *Manager) ListTools(ctx context.Context, id string) ([]ToolView, error) {
	rows, err := m.store.ListMCPTools(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make([]ToolView, 0, len(rows))
	for _, row := range rows {
		out = append(out, ToolView{Name: row.Name, Description: row.Description, Allowed: row.Allowed, DiscoveredAt: row.DiscoveredAt})
	}
	return out, nil
}

func (m *Manager) SetTools(ctx context.Context, id string, tools []ToolInput) ([]ToolView, error) {
	if _, ok, err := m.store.GetMCPServer(ctx, id); err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("执行节点不存在")
	}
	for _, tool := range tools {
		name := strings.TrimSpace(tool.Name)
		if name == "" || len(name) > 200 {
			return nil, errors.New("工具名称不合法")
		}
		if err := m.store.SetMCPToolAllowed(ctx, id, name, tool.Allowed); err != nil {
			return nil, err
		}
	}
	return m.ListTools(ctx, id)
}

func (m *Manager) Health(ctx context.Context, id string) (Health, error) {
	rec, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return Health{}, err
	}
	if !ok {
		return Health{}, errors.New("执行节点不存在")
	}
	return Health{Status: rec.HealthStatus, LatencyMS: rec.HealthLatencyMS, CheckedAt: rec.HealthCheckedAt, Error: rec.HealthError}, nil
}

// CallTool enforces the allowlist before forwarding to the node.
func (m *Manager) CallTool(ctx context.Context, id, tool string, args []byte) ([]byte, error) {
	rows, err := m.store.ListMCPTools(ctx, id)
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, row := range rows {
		if row.Name == tool && row.Allowed {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, errors.New("工具未启用")
	}
	rec, ok, err := m.store.GetMCPServer(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("执行节点不存在")
	}
	client, err := m.clientFor(ctx, rec)
	if err != nil {
		return nil, err
	}
	return client.CallTool(ctx, tool, args)
}

func (m *Manager) Workers(ctx context.Context) ([]bus.Worker, error) {
	rows, err := m.store.ListMCPServers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]bus.Worker, 0, len(rows))
	for _, row := range rows {
		if row.Enabled {
			out = append(out, &ServerWorker{manager: m, rec: row})
		}
	}
	return out, nil
}

// StartHealthLoop probes enabled nodes until ctx is cancelled.
func (m *Manager) StartHealthLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rows, err := m.store.ListMCPServers(ctx)
				if err != nil {
					continue
				}
				for _, row := range rows {
					if !row.Enabled {
						continue
					}
					probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
					_, _ = m.TestServer(probeCtx, row.ID)
					cancel()
				}
			}
		}
	}()
}

func (m *Manager) Close() {
	m.mu.Lock()
	clients := make([]*Client, 0, len(m.clients))
	for _, cached := range m.clients {
		clients = append(clients, cached.client)
	}
	m.clients = map[string]*cachedClient{}
	m.mu.Unlock()
	for _, client := range clients {
		_ = client.Close()
	}
}

func (m *Manager) clientFor(ctx context.Context, rec control.MCPServer) (*Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached := m.clients[rec.ID]; cached != nil && cached.updatedAt == rec.UpdatedAt {
		return cached.client, nil
	}
	if cached := m.clients[rec.ID]; cached != nil {
		_ = cached.client.Close()
	}
	timeout := time.Duration(rec.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	var transport Transport
	var err error
	switch rec.Transport {
	case "stdio":
		transport, err = NewStdioTransport(rec.Command, rec.Args)
	case "ssh":
		key, keyErr := m.vault.Open(rec.SSHKeyCipher, sshKeyAAD)
		if keyErr != nil {
			return nil, keyErr
		}
		transport, err = NewSSHTransport(rec.SSHHost, rec.SSHUser, rec.SSHPort, key, rec.Command, rec.Args, timeout)
	case "sse", "http":
		token, tokenErr := m.vault.Open(rec.AuthCipher, authAAD)
		if tokenErr != nil {
			return nil, tokenErr
		}
		transport, err = NewHTTPTransport(rec.Endpoint, token, rec.AllowPrivate, timeout, rec.Transport == "sse")
	default:
		return nil, errors.New("未知 MCP 传输方式")
	}
	if err != nil {
		return nil, err
	}
	client := NewClient(transport)
	m.clients[rec.ID] = &cachedClient{client: client, updatedAt: rec.UpdatedAt}
	return client, nil
}

func (m *Manager) closeClient(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached := m.clients[id]; cached != nil {
		_ = cached.client.Close()
		delete(m.clients, id)
	}
}

func (m *Manager) sealForTransport(plain, aad string, allowed bool) (string, error) {
	if !allowed || strings.TrimSpace(plain) == "" {
		return "", nil
	}
	return m.vault.Seal(plain, aad)
}

func (m *Manager) view(ctx context.Context, rec control.MCPServer) ServerView {
	authMasked, hasAuth := m.masked(rec.AuthCipher, authAAD)
	keyMasked, hasKey := m.masked(rec.SSHKeyCipher, sshKeyAAD)
	count := 0
	if tools, err := m.store.ListMCPTools(ctx, rec.ID); err == nil {
		count = len(tools)
	}
	return ServerView{
		ID: rec.ID, Name: rec.Name, Transport: rec.Transport, Endpoint: rec.Endpoint,
		Command: rec.Command, Args: append([]string(nil), rec.Args...),
		AuthMasked: authMasked, HasAuth: hasAuth,
		SSHHost: rec.SSHHost, SSHUser: rec.SSHUser, SSHPort: rec.SSHPort,
		SSHKeyMasked: keyMasked, HasSSHKey: hasKey,
		AllowPrivate: rec.AllowPrivate, Enabled: rec.Enabled, TimeoutSec: rec.TimeoutSec,
		HealthStatus: rec.HealthStatus, HealthLatencyMS: rec.HealthLatencyMS,
		HealthCheckedAt: rec.HealthCheckedAt, HealthError: rec.HealthError,
		ToolCount: count, CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt,
	}
}

func (m *Manager) masked(sealed, aad string) (string, bool) {
	if sealed == "" {
		return "", false
	}
	plain, err := m.vault.Open(sealed, aad)
	if err != nil {
		return "****", true
	}
	return secret.Mask(plain), true
}
