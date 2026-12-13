package control

import (
	"context"
	"path/filepath"
	"testing"
)

func TestMCPStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	server, err := store.CreateMCPServer(ctx, MCPServer{
		Name: "node", Transport: "http", Endpoint: "https://example.com/mcp",
		AuthCipher: "cipher", Enabled: true, TimeoutSec: 30,
	})
	if err != nil || server.ID == "" {
		t.Fatalf("create=%+v err=%v", server, err)
	}
	if err := store.ReplaceMCPTools(ctx, server.ID, []MCPTool{
		{ServerID: server.ID, Name: "echo", Description: "echo", Allowed: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMCPHealth(ctx, server.ID, "ok", 12, "now", ""); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := reopened.GetMCPServer(ctx, server.ID)
	if err != nil || !ok || got.HealthStatus != "ok" || got.AuthCipher != "cipher" {
		t.Fatalf("server=%+v ok=%v err=%v", got, ok, err)
	}
	tools, err := reopened.ListMCPTools(ctx, server.ID)
	if err != nil || len(tools) != 1 || !tools[0].Allowed {
		t.Fatalf("tools=%+v err=%v", tools, err)
	}
	if err := reopened.DeleteMCPServer(ctx, server.ID); err != nil {
		t.Fatal(err)
	}
	if tools, _ := reopened.ListMCPTools(ctx, server.ID); len(tools) != 0 {
		t.Fatalf("tools after delete=%+v", tools)
	}
}
