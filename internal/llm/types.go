// Package llm owns model providers, role routing, wire clients, connectivity
// probes and usage metering. Credentials are stored sealed and are never
// returned by the API.
package llm

import "context"

// Format is a provider wire protocol.
type Format string

const (
	FormatOpenAI    Format = "openai"
	FormatAnthropic Format = "anthropic"
	FormatOllama    Format = "ollama"
)

// Role is a model routing slot.
type Role string

const (
	RoleFast      Role = "fast"
	RoleReasoning Role = "reasoning"
	RoleEmbedding Role = "embedding"
)

// Provider is the API-safe view of a configured provider. APIKey is only
// populated inside the registry when constructing a client.
type Provider struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	Format                Format `json:"format"`
	BaseURL               string `json:"base_url"`
	Model                 string `json:"model"`
	APIKey                string `json:"-"`
	MaskedKey             string `json:"masked_key"`
	HasKey                bool   `json:"has_key"`
	Proxy                 string `json:"proxy,omitempty"`
	Enabled               bool   `json:"enabled"`
	AllowPrivate          bool   `json:"allow_private"`
	TimeoutSec            int    `json:"timeout_sec"`
	InputCostMicrosPer1K  int64  `json:"input_cost_micros_per_1k"`
	OutputCostMicrosPer1K int64  `json:"output_cost_micros_per_1k"`
	HealthStatus          string `json:"health_status"`
	HealthLatencyMS       int64  `json:"health_latency_ms"`
	HealthCheckedAt       string `json:"health_checked_at,omitempty"`
	CreatedAt             string `json:"created_at"`
	UpdatedAt             string `json:"updated_at"`
}

// ProviderInput is a create/update request. Empty APIKey keeps the existing
// key on update; ClearKey explicitly removes it.
type ProviderInput struct {
	Name                  string
	Format                Format
	BaseURL               string
	Model                 string
	APIKey                string
	Proxy                 string
	Enabled               bool
	AllowPrivate          bool
	TimeoutSec            int
	InputCostMicrosPer1K  int64
	OutputCostMicrosPer1K int64
	ClearKey              bool
}

// Route binds a role to a provider and optional model override.
type Route struct {
	Role          Role   `json:"role"`
	ProviderID    string `json:"provider_id"`
	ModelOverride string `json:"model,omitempty"`
	Priority      int    `json:"priority"`
}

// RouteInput is one routing update.
type RouteInput struct {
	ProviderID    string
	ModelOverride string
}

// ChatMessage is one OpenAI/Anthropic-style message.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest is the normalized request sent to a provider.
type ChatRequest struct {
	Model       string
	Messages    []ChatMessage
	Temperature float64
	MaxTokens   int
}

// ChatResponse is the normalized response.
type ChatResponse struct {
	Content          string
	Model            string
	PromptTokens     int
	CompletionTokens int
}

// Health is the result of a connectivity probe.
type Health struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	CheckedAt string `json:"checked_at"`
	Error     string `json:"error,omitempty"`
}

// Client is one provider connection with a decrypted key.
type Client interface {
	Chat(ctx context.Context, req ChatRequest) (ChatResponse, error)
	Probe(ctx context.Context) (Health, error)
}
