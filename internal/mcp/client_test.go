package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fakeRPCServer(t *testing.T, sse bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("authorization=%q", got)
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": protocolVersion}
		case "tools/list":
			result = map[string]any{
				"tools":      []any{map[string]string{"name": "echo", "description": "echo input"}},
				"nextCursor": "",
			}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]string{"type": "text", "text": "ok"}}}
		case "ping":
			result = map[string]any{}
		default:
			t.Errorf("unexpected method %q", req.Method)
			result = map[string]any{}
		}
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		if sse {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", raw)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
}

func TestHTTPTransportSession(t *testing.T) {
	for _, sse := range []bool{false, true} {
		t.Run(fmt.Sprintf("sse=%v", sse), func(t *testing.T) {
			server := fakeRPCServer(t, sse)
			defer server.Close()
			transport, err := NewHTTPTransport(server.URL, "tok", true, 5*time.Second, sse)
			if err != nil {
				t.Fatal(err)
			}
			client := NewClient(transport)
			defer client.Close()
			if err := client.Initialize(context.Background()); err != nil {
				t.Fatal(err)
			}
			tools, err := client.ListTools(context.Background())
			if err != nil || len(tools) != 1 || tools[0].Name != "echo" {
				t.Fatalf("tools=%+v err=%v", tools, err)
			}
			if _, err := client.CallTool(context.Background(), "echo", json.RawMessage(`{"x":1}`)); err != nil {
				t.Fatal(err)
			}
			if err := client.Ping(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}
