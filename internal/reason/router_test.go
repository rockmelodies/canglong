package reason

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/control"
	"github.com/canglong/canglong/internal/llm"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/secret"
)

func TestRouterRoutesRecordsUsageAndParses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		system := ""
		if len(body.Messages) > 0 {
			system = body.Messages[0].Content
		}
		content := "修复建议"
		switch {
		case strings.Contains(system, "复核员"):
			content = `{"verdict":"supports","priority":"high","rationale":"污点链完整"}`
		case strings.Contains(system, "反证员"):
			content = `{"refuted":true,"reason":"参数经过数值转换"}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "m",
			"choices": []any{map[string]any{"message": map[string]string{"content": content}}},
			"usage":   map[string]int{"prompt_tokens": 5, "completion_tokens": 2},
		})
	}))
	defer srv.Close()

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
	reg := llm.NewRegistry(store, vault)
	ctx := context.Background()
	p, err := reg.Save(ctx, "", llm.ProviderInput{
		Name: "local", Format: llm.FormatOpenAI, BaseURL: srv.URL, Model: "m",
		APIKey: "sk-test", Enabled: true, AllowPrivate: true, TimeoutSec: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.SetRoutes(ctx, map[llm.Role]llm.RouteInput{
		llm.RoleFast: {ProviderID: p.ID}, llm.RoleReasoning: {ProviderID: p.ID},
	}); err != nil {
		t.Fatal(err)
	}
	meter := llm.NewMeter(store)
	router := NewRouter(reg, meter, nil)
	ctx = WithEngagement(ctx, "eng_test")

	text, err := router.Remediate(ctx, model.Finding{RuleID: "CL005", File: "a.go", Line: 1})
	if err != nil || text != "修复建议" {
		t.Fatalf("remediate=%q err=%v", text, err)
	}
	adv, err := router.Review(ctx, model.Finding{RuleID: "CL005", Status: "confirmed"})
	if err != nil || adv.Verdict != "supports" || adv.Priority != "high" {
		t.Fatalf("advisory=%+v err=%v", adv, err)
	}
	refuted, why, err := router.Refute(ctx, model.Hypothesis{RuleID: "CL005"}, nil)
	if err != nil || !refuted || why == "" {
		t.Fatalf("refuted=%v why=%q err=%v", refuted, why, err)
	}
	totals, _, err := meter.Summary(ctx, "eng_test", 10)
	if err != nil || totals.Calls != 3 || totals.PromptTokens != 15 {
		t.Fatalf("usage=%+v err=%v", totals, err)
	}
}
