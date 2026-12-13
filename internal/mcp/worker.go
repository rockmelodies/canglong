package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/control"
)

// ServerWorker adapts one MCP server to the unified bus.Worker interface.
type ServerWorker struct {
	manager *Manager
	rec     control.MCPServer
}

func (w *ServerWorker) ID() string   { return "mcp:" + w.rec.ID }
func (w *ServerWorker) Name() string { return w.rec.Name }
func (w *ServerWorker) Kind() string { return "mcp" }

func (w *ServerWorker) Capabilities() []string {
	out := []string{"mcp", "transport:" + w.rec.Transport}
	if strings.Contains(strings.ToLower(w.rec.Name), "hermes") {
		out = append(out, "hermes:autonomous")
	}
	return out
}

func (w *ServerWorker) Health(ctx context.Context) bus.Health {
	health, err := w.manager.Health(ctx, w.rec.ID)
	if err != nil {
		return bus.Health{Status: "error", Error: err.Error(), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	}
	return bus.Health{Status: health.Status, LatencyMS: health.LatencyMS, CheckedAt: health.CheckedAt, Error: health.Error}
}

func (w *ServerWorker) ListTools(ctx context.Context) ([]bus.Tool, error) {
	views, err := w.manager.ListTools(ctx, w.rec.ID)
	if err != nil {
		return nil, err
	}
	out := make([]bus.Tool, 0, len(views))
	for _, view := range views {
		if view.Allowed {
			out = append(out, bus.Tool{Name: view.Name, Description: view.Description})
		}
	}
	return out, nil
}

func (w *ServerWorker) Call(ctx context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	return w.manager.CallTool(ctx, w.rec.ID, tool, input)
}
