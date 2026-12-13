package control

import (
	"context"
	"path/filepath"
	"testing"
)

func TestFileStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control", "control.json")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	created, err := store.CreateProvider(ctx, Provider{
		Name: "primary", Format: "openai", BaseURL: "https://example.com/v1",
		Model: "test-model", APIKeyCipher: "cipher", Enabled: true, TimeoutSec: 30,
	})
	if err != nil || created.ID == "" {
		t.Fatalf("create err=%v id=%q", err, created.ID)
	}
	if err := store.SetRoute(ctx, Route{Role: "fast", ProviderID: created.ID}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetProviderHealth(ctx, created.ID, "ok", 12, "now"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := store.RecordUsage(ctx, Usage{
			EngagementID: "eng_1", Role: "fast", ProviderID: created.ID, Model: "test-model",
			PromptTokens: 10, CompletionTokens: 5, CostMicros: 7,
		}); err != nil {
			t.Fatal(err)
		}
	}
	totals, rows, err := store.UsageSummary(ctx, "eng_1", 10)
	if err != nil || totals.Calls != 3 || totals.PromptTokens != 30 || len(rows) != 1 {
		t.Fatalf("totals=%+v rows=%+v err=%v", totals, rows, err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := reopened.GetProvider(ctx, created.ID)
	if err != nil || !ok || got.Name != "primary" || got.HealthStatus != "ok" {
		t.Fatalf("reopen provider=%+v ok=%v err=%v", got, ok, err)
	}
	route, ok, err := reopened.GetRoute(ctx, "fast")
	if err != nil || !ok || route.ProviderID != created.ID {
		t.Fatalf("reopen route=%+v ok=%v err=%v", route, ok, err)
	}

	if err := reopened.DeleteProvider(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := reopened.GetRoute(ctx, "fast"); ok {
		t.Fatal("删除供应商后路由应被移除")
	}
}
