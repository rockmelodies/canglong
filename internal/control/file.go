package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxUsageRows = 10000

type fileState struct {
	Providers  []Provider  `json:"providers"`
	Routes     []Route     `json:"routes"`
	Usage      []Usage     `json:"usage"`
	MCPServers []MCPServer `json:"mcp_servers,omitempty"`
	MCPTools   []MCPTool   `json:"mcp_tools,omitempty"`
}

// FileStore is an atomic JSON control store. It is intentionally dependency
// free; the Store interface keeps a SQLite adapter a drop-in replacement.
type FileStore struct {
	path string
	mu   sync.Mutex
	st   fileState
}

// Open loads or creates a control store. The file is created with mode 0600.
func Open(path string) (*FileStore, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "control", "control.json")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s := &FileStore{path: path}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *FileStore) ListProviders(_ context.Context) ([]Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Provider, len(s.st.Providers))
	copy(out, s.st.Providers)
	return out, nil
}

func (s *FileStore) GetProvider(_ context.Context, id string) (Provider, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.st.Providers {
		if p.ID == id {
			return p, true, nil
		}
	}
	return Provider{}, false, nil
}

func (s *FileStore) CreateProvider(_ context.Context, p Provider) (Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = newID("prov_")
	}
	now := nowString()
	if p.CreatedAt == "" {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.HealthStatus == "" {
		p.HealthStatus = "unknown"
	}
	s.st.Providers = append(s.st.Providers, p)
	return p, s.saveLocked()
}

func (s *FileStore) UpdateProvider(_ context.Context, p Provider) (Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Providers {
		if s.st.Providers[i].ID != p.ID {
			continue
		}
		if p.CreatedAt == "" {
			p.CreatedAt = s.st.Providers[i].CreatedAt
		}
		p.UpdatedAt = nowString()
		s.st.Providers[i] = p
		return p, s.saveLocked()
	}
	return Provider{}, errors.New("模型供应商不存在")
}

func (s *FileStore) DeleteProvider(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]Provider, 0, len(s.st.Providers))
	found := false
	for _, p := range s.st.Providers {
		if p.ID == id {
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return errors.New("模型供应商不存在")
	}
	s.st.Providers = kept
	routes := make([]Route, 0, len(s.st.Routes))
	for _, r := range s.st.Routes {
		if r.ProviderID != id {
			routes = append(routes, r)
		}
	}
	s.st.Routes = routes
	return s.saveLocked()
}

func (s *FileStore) SetProviderHealth(_ context.Context, id, status string, latencyMS int64, checkedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Providers {
		if s.st.Providers[i].ID != id {
			continue
		}
		s.st.Providers[i].HealthStatus = status
		s.st.Providers[i].HealthLatencyMS = latencyMS
		s.st.Providers[i].HealthCheckedAt = checkedAt
		s.st.Providers[i].UpdatedAt = nowString()
		return s.saveLocked()
	}
	return errors.New("模型供应商不存在")
}

func (s *FileStore) ListRoutes(_ context.Context) ([]Route, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Route, len(s.st.Routes))
	copy(out, s.st.Routes)
	return out, nil
}

func (s *FileStore) GetRoute(_ context.Context, role string) (Route, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.st.Routes {
		if r.Role == role {
			return r, true, nil
		}
	}
	return Route{}, false, nil
}

func (s *FileStore) SetRoute(_ context.Context, r Route) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Routes {
		if s.st.Routes[i].Role == r.Role {
			s.st.Routes[i] = r
			return s.saveLocked()
		}
	}
	s.st.Routes = append(s.st.Routes, r)
	return s.saveLocked()
}

func (s *FileStore) RecordUsage(_ context.Context, u Usage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.CreatedAt == "" {
		u.CreatedAt = nowString()
	}
	s.st.Usage = append(s.st.Usage, u)
	if len(s.st.Usage) > maxUsageRows {
		s.st.Usage = s.st.Usage[len(s.st.Usage)-maxUsageRows:]
	}
	return s.saveLocked()
}

func (s *FileStore) UsageSummary(_ context.Context, engagementID string, limit int) (UsageTotals, []UsageAgg, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	names := map[string]string{}
	for _, p := range s.st.Providers {
		names[p.ID] = p.Name
	}
	type key struct{ role, provider, model string }
	agg := map[key]*UsageAgg{}
	var totals UsageTotals
	for _, u := range s.st.Usage {
		if engagementID != "" && u.EngagementID != engagementID {
			continue
		}
		k := key{u.Role, u.ProviderID, u.Model}
		a := agg[k]
		if a == nil {
			a = &UsageAgg{Role: u.Role, ProviderID: u.ProviderID, ProviderName: names[u.ProviderID], Model: u.Model}
			agg[k] = a
		}
		a.Calls++
		a.PromptTokens += u.PromptTokens
		a.CompletionTokens += u.CompletionTokens
		a.CostMicros += u.CostMicros
		a.AverageLatencyMS += u.LatencyMS
		totals.Calls++
		totals.PromptTokens += u.PromptTokens
		totals.CompletionTokens += u.CompletionTokens
		totals.CostMicros += u.CostMicros
	}
	out := make([]UsageAgg, 0, len(agg))
	for _, a := range agg {
		if a.Calls > 0 {
			a.AverageLatencyMS /= int64(a.Calls)
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CostMicros != out[j].CostMicros {
			return out[i].CostMicros > out[j].CostMicros
		}
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].ProviderID < out[j].ProviderID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return totals, out, nil
}

func (s *FileStore) ListMCPServers(_ context.Context) ([]MCPServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]MCPServer, len(s.st.MCPServers))
	copy(out, s.st.MCPServers)
	return out, nil
}

func (s *FileStore) GetMCPServer(_ context.Context, id string) (MCPServer, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, server := range s.st.MCPServers {
		if server.ID == id {
			return server, true, nil
		}
	}
	return MCPServer{}, false, nil
}

func (s *FileStore) CreateMCPServer(_ context.Context, server MCPServer) (MCPServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if server.ID == "" {
		server.ID = newID("mcp_")
	}
	now := nowString()
	if server.CreatedAt == "" {
		server.CreatedAt = now
	}
	server.UpdatedAt = now
	if server.HealthStatus == "" {
		server.HealthStatus = "unknown"
	}
	s.st.MCPServers = append(s.st.MCPServers, server)
	return server, s.saveLocked()
}

func (s *FileStore) UpdateMCPServer(_ context.Context, server MCPServer) (MCPServer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.MCPServers {
		if s.st.MCPServers[i].ID != server.ID {
			continue
		}
		if server.CreatedAt == "" {
			server.CreatedAt = s.st.MCPServers[i].CreatedAt
		}
		server.UpdatedAt = nowString()
		s.st.MCPServers[i] = server
		return server, s.saveLocked()
	}
	return MCPServer{}, errors.New("执行节点不存在")
}

func (s *FileStore) DeleteMCPServer(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]MCPServer, 0, len(s.st.MCPServers))
	found := false
	for _, server := range s.st.MCPServers {
		if server.ID == id {
			found = true
			continue
		}
		kept = append(kept, server)
	}
	if !found {
		return errors.New("执行节点不存在")
	}
	s.st.MCPServers = kept
	tools := make([]MCPTool, 0, len(s.st.MCPTools))
	for _, tool := range s.st.MCPTools {
		if tool.ServerID != id {
			tools = append(tools, tool)
		}
	}
	s.st.MCPTools = tools
	return s.saveLocked()
}

func (s *FileStore) SetMCPHealth(_ context.Context, id, status string, latencyMS int64, checkedAt, errText string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.MCPServers {
		if s.st.MCPServers[i].ID != id {
			continue
		}
		s.st.MCPServers[i].HealthStatus = status
		s.st.MCPServers[i].HealthLatencyMS = latencyMS
		s.st.MCPServers[i].HealthCheckedAt = checkedAt
		s.st.MCPServers[i].HealthError = errText
		return s.saveLocked()
	}
	return errors.New("执行节点不存在")
}

func (s *FileStore) ListMCPTools(_ context.Context, serverID string) ([]MCPTool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []MCPTool
	for _, tool := range s.st.MCPTools {
		if tool.ServerID == serverID {
			out = append(out, tool)
		}
	}
	return out, nil
}

func (s *FileStore) ReplaceMCPTools(_ context.Context, serverID string, tools []MCPTool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]MCPTool, 0, len(s.st.MCPTools)+len(tools))
	for _, tool := range s.st.MCPTools {
		if tool.ServerID != serverID {
			kept = append(kept, tool)
		}
	}
	for _, tool := range tools {
		tool.ServerID = serverID
		if tool.DiscoveredAt == "" {
			tool.DiscoveredAt = nowString()
		}
		kept = append(kept, tool)
	}
	s.st.MCPTools = kept
	return s.saveLocked()
}

func (s *FileStore) SetMCPToolAllowed(_ context.Context, serverID, name string, allowed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.MCPTools {
		if s.st.MCPTools[i].ServerID == serverID && s.st.MCPTools[i].Name == name {
			s.st.MCPTools[i].Allowed = allowed
			return s.saveLocked()
		}
	}
	s.st.MCPTools = append(s.st.MCPTools, MCPTool{ServerID: serverID, Name: name, Allowed: allowed, DiscoveredAt: nowString()})
	return s.saveLocked()
}

func (s *FileStore) saveLocked() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		// Windows cannot always replace an existing file atomically.
		_ = os.Remove(s.path)
		if err := os.Rename(tmp, s.path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}

func nowString() string { return time.Now().UTC().Format(time.RFC3339) }

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
