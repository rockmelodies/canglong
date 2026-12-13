package mcp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/secret"
)

func newTestManager(t *testing.T) (*Manager, *control.FileStore) {
	t.Helper()
	store, err := control.Open(filepath.Join(t.TempDir(), "control.json"))
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	vault, err := secret.NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(store, vault), store
}

func TestManagerDiscoverAllowlistAndCall(t *testing.T) {
	server := fakeRPCServer(t, false)
	defer server.Close()
	manager, store := newTestManager(t)
	ctx := context.Background()

	view, err := manager.SaveServer(ctx, "", ServerInput{
		Name: "node", Transport: "http", Endpoint: server.URL, AuthToken: "tok",
		AllowPrivate: true, Enabled: true, TimeoutSec: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !view.HasAuth || view.AuthMasked == "" || view.AuthMasked == "tok" {
		t.Fatalf("auth mask=%q has=%v", view.AuthMasked, view.HasAuth)
	}
	raw, ok, err := store.GetMCPServer(ctx, view.ID)
	if err != nil || !ok || raw.AuthCipher == "tok" || raw.AuthCipher == "" {
		t.Fatalf("cipher=%q ok=%v err=%v", raw.AuthCipher, ok, err)
	}

	tools, err := manager.Discover(ctx, view.ID)
	if err != nil || len(tools) != 1 || tools[0].Allowed {
		t.Fatalf("discovered=%+v err=%v", tools, err)
	}
	if _, err := manager.CallTool(ctx, view.ID, "echo", json.RawMessage(`{}`)); err == nil {
		t.Fatal("unlisted tool should be rejected")
	}
	tools, err = manager.SetTools(ctx, view.ID, []ToolInput{{Name: "echo", Allowed: true}})
	if err != nil || !tools[0].Allowed {
		t.Fatalf("tools=%+v err=%v", tools, err)
	}
	out, err := manager.CallTool(ctx, view.ID, "echo", json.RawMessage(`{"x":1}`))
	if err != nil || len(out) == 0 {
		t.Fatalf("call out=%s err=%v", out, err)
	}
	health, err := manager.TestServer(ctx, view.ID)
	if err != nil || health.Status != "ok" {
		t.Fatalf("health=%+v err=%v", health, err)
	}
	workers, err := manager.Workers(ctx)
	if err != nil || len(workers) != 1 {
		t.Fatalf("workers=%d err=%v", len(workers), err)
	}
	if err := manager.DeleteServer(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	if rows, _ := manager.ListServers(ctx); len(rows) != 0 {
		t.Fatalf("servers after delete=%+v", rows)
	}
}

func TestManagerRejectsUnsafeStdio(t *testing.T) {
	manager, _ := newTestManager(t)
	if _, err := manager.SaveServer(context.Background(), "", ServerInput{
		Name: "bad", Transport: "stdio", Command: "bash", Enabled: true,
	}); err == nil {
		t.Fatal("non-allowlisted command should be rejected")
	}
}
