// Package bus exposes a unified Worker abstraction over deterministic local
// engines, controlled sandboxes and MCP execution nodes.
package bus

import (
	"context"
	"encoding/json"
	"sync"
)

type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type Health struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	CheckedAt string `json:"checked_at,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Worker is one execution node. Tier 0 is local deterministic analysis, Tier 1
// is a controlled sandbox, Tier 2 is an MCP/Hermes server.
type Worker interface {
	ID() string
	Name() string
	Kind() string
	Capabilities() []string
	Health(ctx context.Context) Health
	ListTools(ctx context.Context) ([]Tool, error)
	Call(ctx context.Context, tool string, input json.RawMessage) (json.RawMessage, error)
}

type Info struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Capabilities []string `json:"capabilities,omitempty"`
	Health       Health   `json:"health"`
	Tools        []Tool   `json:"tools,omitempty"`
}

func InfoOf(ctx context.Context, w Worker) Info {
	tools, err := w.ListTools(ctx)
	health := w.Health(ctx)
	if err != nil && health.Status == "" {
		health.Status = "error"
		health.Error = err.Error()
	}
	return Info{ID: w.ID(), Name: w.Name(), Kind: w.Kind(), Capabilities: w.Capabilities(), Health: health, Tools: tools}
}

type Registry struct {
	mu      sync.Mutex
	workers map[string]Worker
	order   []string
}

func NewRegistry() *Registry { return &Registry{workers: map[string]Worker{}} }

func (r *Registry) Register(w Worker) {
	if w == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.workers[w.ID()]; !ok {
		r.order = append(r.order, w.ID())
	}
	r.workers[w.ID()] = w
}

func (r *Registry) List(ctx context.Context) []Info {
	r.mu.Lock()
	ids := append([]string(nil), r.order...)
	workers := make([]Worker, 0, len(ids))
	for _, id := range ids {
		if w, ok := r.workers[id]; ok {
			workers = append(workers, w)
		}
	}
	r.mu.Unlock()
	out := make([]Info, 0, len(workers))
	for _, w := range workers {
		out = append(out, InfoOf(ctx, w))
	}
	return out
}

func (r *Registry) Get(id string) (Worker, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.workers[id]
	return w, ok
}
