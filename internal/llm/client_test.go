package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpenAIChatAndProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path=%s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sk-test" {
			t.Errorf("auth=%q", got)
		}
		var body struct {
			Model    string        `json:"model"`
			Messages []ChatMessage `json:"messages"`
			Max      int           `json:"max_tokens"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		if body.Model != "m1" || len(body.Messages) == 0 || body.Max <= 0 {
			t.Errorf("body=%+v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "m1",
			"choices": []any{map[string]any{"message": map[string]string{"content": "hello"}}},
			"usage":   map[string]int{"prompt_tokens": 3, "completion_tokens": 2},
		})
	}))
	defer srv.Close()

	c, err := NewClient(Provider{Format: FormatOpenAI, BaseURL: srv.URL, Model: "m1", AllowPrivate: true, TimeoutSec: 5}, "sk-test")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Chat(context.Background(), ChatRequest{Model: "m1", Messages: []ChatMessage{{Role: "user", Content: "hi"}}, MaxTokens: 8})
	if err != nil || resp.Content != "hello" || resp.PromptTokens != 3 || resp.CompletionTokens != 2 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	health, err := c.Probe(context.Background())
	if err != nil || health.Status != "ok" || health.LatencyMS < 0 {
		t.Fatalf("health=%+v err=%v", health, err)
	}
}

func TestAnthropicChat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("path=%s", r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "ant-test" {
			t.Errorf("api key header missing")
		}
		var body struct {
			System   string        `json:"system"`
			Messages []ChatMessage `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		if body.System != "sys" || len(body.Messages) != 1 {
			t.Errorf("system=%q messages=%+v", body.System, body.Messages)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "claude-test",
			"content": []any{map[string]string{"type": "text", "text": "ok"}},
			"usage":   map[string]int{"input_tokens": 4, "output_tokens": 2},
		})
	}))
	defer srv.Close()

	c, err := NewClient(Provider{Format: FormatAnthropic, BaseURL: srv.URL, Model: "claude-test", AllowPrivate: true, TimeoutSec: 5}, "ant-test")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Chat(context.Background(), ChatRequest{
		Model: "claude-test",
		Messages: []ChatMessage{
			{Role: "system", Content: "sys"},
			{Role: "user", Content: "hi"},
		},
		MaxTokens: 8,
	})
	if err != nil || resp.Content != "ok" || resp.PromptTokens != 4 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

func TestClientRejectsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad", http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, err := NewClient(Provider{Format: FormatOpenAI, BaseURL: srv.URL, Model: "m1", AllowPrivate: true, TimeoutSec: 5}, "k")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Chat(context.Background(), ChatRequest{Messages: []ChatMessage{{Role: "user", Content: "hi"}}}); err == nil {
		t.Fatal("401 should return an error")
	}
}
