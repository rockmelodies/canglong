// Package mcp manages MCP / Hermes execution nodes: transports, JSON-RPC
// sessions, tool discovery, allowlists and health checks.
package mcp

import "encoding/json"

// ServerView is the API-safe view of an execution node. Secrets are masked.
type ServerView struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Transport       string   `json:"transport"`
	Endpoint        string   `json:"endpoint,omitempty"`
	Command         string   `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	AuthMasked      string   `json:"auth_masked,omitempty"`
	HasAuth         bool     `json:"has_auth"`
	SSHHost         string   `json:"ssh_host,omitempty"`
	SSHUser         string   `json:"ssh_user,omitempty"`
	SSHPort         int      `json:"ssh_port,omitempty"`
	SSHKeyMasked    string   `json:"ssh_key_masked,omitempty"`
	HasSSHKey       bool     `json:"has_ssh_key"`
	AllowPrivate    bool     `json:"allow_private"`
	Enabled         bool     `json:"enabled"`
	TimeoutSec      int      `json:"timeout_sec"`
	HealthStatus    string   `json:"health_status"`
	HealthLatencyMS int64    `json:"health_latency_ms"`
	HealthCheckedAt string   `json:"health_checked_at,omitempty"`
	HealthError     string   `json:"health_error,omitempty"`
	ToolCount       int      `json:"tool_count"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// ServerInput is a create/update request. Empty secret fields keep the stored
// value; ClearAuth / ClearSSHKey explicitly remove them.
type ServerInput struct {
	Name         string
	Transport    string
	Endpoint     string
	Command      string
	Args         []string
	AuthToken    string
	SSHHost      string
	SSHUser      string
	SSHPort      int
	SSHKey       string
	AllowPrivate bool
	Enabled      bool
	TimeoutSec   int
	ClearAuth    bool
	ClearSSHKey  bool
}

// Tool is one discovered MCP tool.
type Tool struct {
	Name        string
	Description string
}

// ToolView is the allowlist view returned to the console.
type ToolView struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Allowed      bool   `json:"allowed"`
	DiscoveredAt string `json:"discovered_at,omitempty"`
}

// ToolInput is one allowlist update.
type ToolInput struct {
	Name    string `json:"name"`
	Allowed bool   `json:"allowed"`
}

// Health is a connectivity snapshot.
type Health struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	CheckedAt string `json:"checked_at"`
	Error     string `json:"error,omitempty"`
}

// RawArgs is the JSON arguments object for tools/call.
type RawArgs json.RawMessage
