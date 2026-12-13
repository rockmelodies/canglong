package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/canglong/canglong/internal/version"
)

const (
	protocolVersion = "2024-11-05"
	maxToolPages    = 50
	maxTools        = 1000
)

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

// Client is one initialized MCP session over a Transport.
type Client struct {
	transport   Transport
	mu          sync.Mutex
	nextID      int64
	initialized bool
}

func NewClient(transport Transport) *Client {
	return &Client{transport: transport}
}

// Initialize performs the MCP handshake once.
func (c *Client) Initialize(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.initializeLocked(ctx)
}

func (c *Client) initializeLocked(ctx context.Context) error {
	if c.initialized {
		return nil
	}
	params := map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]string{"name": "canglong", "version": version.Version},
	}
	if _, err := c.roundTripLocked(ctx, "initialize", params); err != nil {
		return err
	}
	if err := c.notifyLocked(ctx, "notifications/initialized", map[string]any{}); err != nil {
		return err
	}
	c.initialized = true
	return nil
}

// ListTools discovers tools, following cursor pagination.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.initializeLocked(ctx); err != nil {
		return nil, err
	}
	var out []Tool
	cursor := ""
	for page := 0; page < maxToolPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.roundTripLocked(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, errors.New("tools/list 响应格式无效")
		}
		for _, tool := range doc.Tools {
			name := strings.TrimSpace(tool.Name)
			if name == "" {
				continue
			}
			out = append(out, Tool{Name: name, Description: truncate(tool.Description, 512)})
			if len(out) >= maxTools {
				return out, nil
			}
		}
		cursor = strings.TrimSpace(doc.NextCursor)
		if cursor == "" {
			break
		}
	}
	return out, nil
}

// CallTool invokes one tool with a JSON arguments object.
func (c *Client) CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.initializeLocked(ctx); err != nil {
		return nil, err
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	if !json.Valid(args) {
		return nil, errors.New("工具参数不是有效 JSON")
	}
	return c.roundTripLocked(ctx, "tools/call", map[string]any{
		"name": name, "arguments": json.RawMessage(args),
	})
}

// Ping performs the MCP liveness request.
func (c *Client) Ping(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.initializeLocked(ctx); err != nil {
		return err
	}
	_, err := c.roundTripLocked(ctx, "ping", map[string]any{})
	return err
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.transport.Close()
}

func (c *Client) roundTripLocked(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.nextID++
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": c.nextID, "method": method, "params": params,
	})
	if err != nil {
		return nil, err
	}
	raw, err := c.transport.RoundTrip(ctx, payload)
	if err != nil {
		return nil, err
	}
	var resp rpcResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, errors.New("JSON-RPC 响应格式无效")
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("MCP 错误 %d: %s", resp.Error.Code, truncate(resp.Error.Message, 200))
	}
	if len(resp.Result) == 0 {
		return json.RawMessage("null"), nil
	}
	return resp.Result, nil
}

func (c *Client) notifyLocked(ctx context.Context, method string, params any) error {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	if err != nil {
		return err
	}
	return c.transport.Send(ctx, payload)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
