package llm

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/secret"
)

func newTestRegistry(t *testing.T) (*Registry, *control.FileStore, context.Context) {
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
	return NewRegistry(store, vault), store, context.Background()
}

func TestProviderSecretsAndRouting(t *testing.T) {
	reg, store, ctx := newTestRegistry(t)
	p, err := reg.Save(ctx, "", ProviderInput{
		Name: "primary", Format: FormatOpenAI, BaseURL: "https://api.example.com/v1",
		Model: "m1", APIKey: "sk-test-1234", Enabled: true, TimeoutSec: 10,
		InputCostMicrosPer1K: 1000, OutputCostMicrosPer1K: 2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.MaskedKey != "sk-****1234" || !p.HasKey {
		t.Fatalf("masked=%q has=%v", p.MaskedKey, p.HasKey)
	}
	raw, ok, err := store.GetProvider(ctx, p.ID)
	if err != nil || !ok {
		t.Fatalf("raw lookup ok=%v err=%v", ok, err)
	}
	if raw.APIKeyCipher == "" || strings.Contains(raw.APIKeyCipher, "sk-test-1234") {
		t.Fatal("key was not sealed")
	}
	encoded, _ := json.Marshal(p)
	if strings.Contains(string(encoded), "sk-test-1234") {
		t.Fatal("API view leaked plaintext key")
	}

	if err := reg.SetRoutes(ctx, map[Role]RouteInput{
		RoleFast:      {ProviderID: p.ID},
		RoleReasoning: {ProviderID: p.ID, ModelOverride: "m2"},
	}); err != nil {
		t.Fatal(err)
	}
	routes, err := reg.Routes(ctx)
	if err != nil || routes[RoleReasoning].ModelOverride != "m2" {
		t.Fatalf("routes=%+v err=%v", routes, err)
	}
	routed, _, err := reg.Route(ctx, RoleReasoning)
	if err != nil || routed.ID != p.ID || routed.Model != "m2" {
		t.Fatalf("routed=%+v err=%v", routed, err)
	}

	meter := NewMeter(store)
	if err := meter.Record(ctx, "eng_1", RoleReasoning, routed, ChatResponse{PromptTokens: 3, CompletionTokens: 2}, 0, nil); err != nil {
		t.Fatal(err)
	}
	totals, rows, err := meter.Summary(ctx, "eng_1", 10)
	if err != nil || totals.Calls != 1 || totals.CostMicros != 7 || len(rows) != 1 {
		t.Fatalf("totals=%+v rows=%+v err=%v", totals, rows, err)
	}

	before := raw.APIKeyCipher
	if _, err := reg.Save(ctx, p.ID, ProviderInput{
		Name: "primary", Format: FormatOpenAI, BaseURL: "https://api.example.com/v1",
		Model: "m1", Enabled: true, TimeoutSec: 10,
	}); err != nil {
		t.Fatal(err)
	}
	after, _, _ := store.GetProvider(ctx, p.ID)
	if after.APIKeyCipher != before {
		t.Fatal("empty API key on update should preserve the sealed key")
	}
	if _, err := reg.Save(ctx, p.ID, ProviderInput{
		Name: "primary", Format: FormatOpenAI, BaseURL: "https://api.example.com/v1",
		Model: "m1", Enabled: true, TimeoutSec: 10, ClearKey: true,
	}); err != nil {
		t.Fatal(err)
	}
	cleared, _, _ := store.GetProvider(ctx, p.ID)
	if cleared.APIKeyCipher != "" {
		t.Fatal("clear_key should remove the sealed key")
	}
}

func TestProviderRejectsUnsafeURL(t *testing.T) {
	reg, _, ctx := newTestRegistry(t)
	if _, err := reg.Save(ctx, "", ProviderInput{
		Name: "bad", Format: FormatOpenAI, BaseURL: "http://api.example.com/v1", Model: "m",
	}); err == nil {
		t.Fatal("remote plaintext HTTP should be rejected")
	}
	if _, err := reg.Save(ctx, "", ProviderInput{
		Name: "loopback", Format: FormatOpenAI, BaseURL: "https://127.0.0.1/v1", Model: "m",
	}); err == nil {
		t.Fatal("loopback without allow_private should be rejected")
	}
}
