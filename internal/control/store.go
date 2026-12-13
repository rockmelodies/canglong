// Package control persists the control plane: model providers, role routes,
// MCP servers and model usage. Secrets are stored as AES-GCM ciphertext; this
// package never sees plaintext credentials.
package control

import "context"

// Provider is a model provider record. APIKeyCipher is sealed by secret.Vault.
type Provider struct {
	ID                       string `json:"id"`
	Name                     string `json:"name"`
	Format                   string `json:"format"`
	BaseURL                  string `json:"base_url"`
	Model                    string `json:"model"`
	APIKeyCipher             string `json:"api_key_cipher,omitempty"`
	Proxy                    string `json:"proxy,omitempty"`
	Enabled                  bool   `json:"enabled"`
	AllowPrivate             bool   `json:"allow_private"`
	TimeoutSec               int    `json:"timeout_sec"`
	InputCostMicrosPer1K     int64  `json:"input_cost_micros_per_1k"`
	OutputCostMicrosPer1K    int64  `json:"output_cost_micros_per_1k"`
	HealthStatus             string `json:"health_status,omitempty"`
	HealthLatencyMS          int64  `json:"health_latency_ms,omitempty"`
	HealthCheckedAt          string `json:"health_checked_at,omitempty"`
	CreatedAt                string `json:"created_at"`
	UpdatedAt                string `json:"updated_at"`
}

// Route assigns a model role (fast/reasoning/embedding) to a provider.
type Route struct {
	Role          string `json:"role"`
	ProviderID    string `json:"provider_id"`
	ModelOverride string `json:"model,omitempty"`
	Priority      int    `json:"priority"`
}

// Usage is one metered model call.
type Usage struct {
	ID               int64  `json:"id"`
	EngagementID     string `json:"engagement_id,omitempty"`
	Role             string `json:"role"`
	ProviderID       string `json:"provider_id"`
	Model            string `json:"model"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	CostMicros       int64  `json:"cost_micros"`
	LatencyMS        int64  `json:"latency_ms"`
	Error            string `json:"error,omitempty"`
	CreatedAt        string `json:"created_at"`
}

// UsageAgg is the aggregated view used by the model center.
type UsageAgg struct {
	Role             string `json:"role"`
	ProviderID       string `json:"provider_id"`
	ProviderName     string `json:"provider_name,omitempty"`
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	CostMicros       int64  `json:"cost_micros"`
	AverageLatencyMS int64  `json:"average_latency_ms"`
}

// UsageTotals is the sum over the filtered usage rows.
type UsageTotals struct {
	Calls            int   `json:"calls"`
	PromptTokens     int   `json:"prompt_tokens"`
	CompletionTokens int   `json:"completion_tokens"`
	CostMicros       int64 `json:"cost_micros"`
}

// MCPServer is one execution node. AuthCipher and SSHKeyCipher are sealed by
// secret.Vault; API responses only expose masked values.
type MCPServer struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Transport       string   `json:"transport"` // stdio, ssh, sse, http
	Endpoint        string   `json:"endpoint,omitempty"`
	Command         string   `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	AuthCipher      string   `json:"auth_cipher,omitempty"`
	SSHHost         string   `json:"ssh_host,omitempty"`
	SSHUser         string   `json:"ssh_user,omitempty"`
	SSHPort         int      `json:"ssh_port,omitempty"`
	SSHKeyCipher    string   `json:"ssh_key_cipher,omitempty"`
	AllowPrivate    bool     `json:"allow_private"`
	Enabled         bool     `json:"enabled"`
	TimeoutSec      int      `json:"timeout_sec"`
	HealthStatus    string   `json:"health_status,omitempty"`
	HealthLatencyMS int64    `json:"health_latency_ms,omitempty"`
	HealthCheckedAt string   `json:"health_checked_at,omitempty"`
	HealthError     string   `json:"health_error,omitempty"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// MCPTool is one discovered tool and its allow/deny decision.
type MCPTool struct {
	ServerID     string `json:"server_id"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Allowed      bool   `json:"allowed"`
	DiscoveredAt string `json:"discovered_at"`
}

// Store is the control-plane persistence contract. The file implementation is
// the default; a SQLite/PostgreSQL adapter can replace it without changing the
// registry or API.
type Store interface {
	ListProviders(ctx context.Context) ([]Provider, error)
	GetProvider(ctx context.Context, id string) (Provider, bool, error)
	CreateProvider(ctx context.Context, p Provider) (Provider, error)
	UpdateProvider(ctx context.Context, p Provider) (Provider, error)
	DeleteProvider(ctx context.Context, id string) error
	SetProviderHealth(ctx context.Context, id, status string, latencyMS int64, checkedAt string) error

	ListRoutes(ctx context.Context) ([]Route, error)
	GetRoute(ctx context.Context, role string) (Route, bool, error)
	SetRoute(ctx context.Context, r Route) error

	RecordUsage(ctx context.Context, u Usage) error
	UsageSummary(ctx context.Context, engagementID string, limit int) (UsageTotals, []UsageAgg, error)

	ListMCPServers(ctx context.Context) ([]MCPServer, error)
	GetMCPServer(ctx context.Context, id string) (MCPServer, bool, error)
	CreateMCPServer(ctx context.Context, s MCPServer) (MCPServer, error)
	UpdateMCPServer(ctx context.Context, s MCPServer) (MCPServer, error)
	DeleteMCPServer(ctx context.Context, id string) error
	SetMCPHealth(ctx context.Context, id, status string, latencyMS int64, checkedAt, errText string) error
	ListMCPTools(ctx context.Context, serverID string) ([]MCPTool, error)
	ReplaceMCPTools(ctx context.Context, serverID string, tools []MCPTool) error
	SetMCPToolAllowed(ctx context.Context, serverID, name string, allowed bool) error
}
