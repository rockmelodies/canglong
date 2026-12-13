package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/policy"
)

const maxResponseBytes = 2 << 20

type client struct {
	provider Provider
	key      string
	http     *http.Client
}

// NewClient builds a provider client with a guarded dialer. allowPrivate is
// implied for Ollama because the default endpoint is local.
func NewClient(p Provider, apiKey string) (Client, error) {
	if strings.TrimSpace(p.BaseURL) == "" {
		return nil, errors.New("模型地址为空")
	}
	if strings.TrimSpace(p.Model) == "" {
		return nil, errors.New("模型名称为空")
	}
	switch p.Format {
	case FormatOpenAI, FormatAnthropic, FormatOllama:
	default:
		return nil, errors.New("不支持的模型格式")
	}
	allowPrivate := p.AllowPrivate || p.Format == FormatOllama
	if err := policy.CheckBaseURL(p.BaseURL, allowPrivate); err != nil {
		return nil, err
	}
	timeout := time.Duration(p.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := &http.Transport{
		DialContext:           policy.GuardedDialContext(allowPrivate, timeout),
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	if strings.TrimSpace(p.Proxy) != "" {
		u, err := url.Parse(p.Proxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("代理地址只允许 http/https")
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &client{provider: p, key: apiKey, http: &http.Client{Timeout: timeout, Transport: transport}}, nil
}

func (c *client) Probe(ctx context.Context) (Health, error) {
	started := time.Now()
	_, err := c.Chat(ctx, ChatRequest{
		Model:       c.provider.Model,
		Messages:    []ChatMessage{{Role: "user", Content: "ping"}},
		Temperature: 0,
		MaxTokens:   1,
	})
	h := Health{LatencyMS: time.Since(started).Milliseconds(), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	if err != nil {
		h.Status = "error"
		h.Error = err.Error()
		return h, err
	}
	h.Status = "ok"
	return h, nil
}

func (c *client) Chat(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	if strings.TrimSpace(req.Model) == "" {
		req.Model = c.provider.Model
	}
	if len(req.Messages) == 0 {
		return ChatResponse{}, errors.New("消息为空")
	}
	switch c.provider.Format {
	case FormatAnthropic:
		return c.chatAnthropic(ctx, req)
	default:
		return c.chatOpenAI(ctx, req)
	}
}

func (c *client) chatOpenAI(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	payload := map[string]any{
		"model":       req.Model,
		"messages":    req.Messages,
		"temperature": req.Temperature,
		"max_tokens":  maxTokens,
	}
	headers := map[string]string{}
	if c.key != "" {
		headers["Authorization"] = "Bearer " + c.key
	}
	raw, err := c.postJSON(ctx, openAIEndpoint(c.provider.BaseURL), headers, payload)
	if err != nil {
		return ChatResponse{}, err
	}
	var doc struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ChatResponse{}, errors.New("模型响应不是有效 JSON")
	}
	if len(doc.Choices) == 0 {
		return ChatResponse{}, errors.New("模型没有返回内容")
	}
	content := strings.TrimSpace(doc.Choices[0].Message.Content)
	if content == "" {
		return ChatResponse{}, errors.New("模型返回空内容")
	}
	model := doc.Model
	if model == "" {
		model = req.Model
	}
	return ChatResponse{Content: content, Model: model, PromptTokens: doc.Usage.PromptTokens, CompletionTokens: doc.Usage.CompletionTokens}, nil
}

func (c *client) chatAnthropic(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	var system strings.Builder
	messages := make([]ChatMessage, 0, len(req.Messages))
	for _, m := range req.Messages {
		if strings.EqualFold(strings.TrimSpace(m.Role), "system") {
			if system.Len() > 0 {
				system.WriteString("\n")
			}
			system.WriteString(m.Content)
			continue
		}
		messages = append(messages, m)
	}
	payload := map[string]any{
		"model":       req.Model,
		"max_tokens":  maxTokens,
		"temperature": req.Temperature,
		"messages":    messages,
	}
	if system.Len() > 0 {
		payload["system"] = system.String()
	}
	headers := map[string]string{"anthropic-version": "2023-06-01"}
	if c.key != "" {
		headers["x-api-key"] = c.key
	}
	raw, err := c.postJSON(ctx, anthropicEndpoint(c.provider.BaseURL), headers, payload)
	if err != nil {
		return ChatResponse{}, err
	}
	var doc struct {
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ChatResponse{}, errors.New("模型响应不是有效 JSON")
	}
	var out strings.Builder
	for _, block := range doc.Content {
		if block.Type == "" || block.Type == "text" {
			out.WriteString(block.Text)
		}
	}
	content := strings.TrimSpace(out.String())
	if content == "" {
		return ChatResponse{}, errors.New("模型返回空内容")
	}
	model := doc.Model
	if model == "" {
		model = req.Model
	}
	return ChatResponse{Content: content, Model: model, PromptTokens: doc.Usage.InputTokens, CompletionTokens: doc.Usage.OutputTokens}, nil
}

func (c *client) postJSON(ctx context.Context, endpoint string, headers map[string]string, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("模型请求失败: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("模型接口返回 %d", resp.StatusCode)
	}
	return raw, nil
}

func openAIEndpoint(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	switch {
	case strings.HasSuffix(base, "/chat/completions"):
		return base
	case strings.HasSuffix(base, "/v1"):
		return base + "/chat/completions"
	default:
		return base + "/v1/chat/completions"
	}
}

func anthropicEndpoint(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	switch {
	case strings.HasSuffix(base, "/messages"):
		return base
	case strings.HasSuffix(base, "/v1"):
		return base + "/messages"
	default:
		return base + "/v1/messages"
	}
}
