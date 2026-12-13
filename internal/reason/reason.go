// Package reason 可选地把已确认发现交给外部模型，只改写修复说明。
// 模型输出不会改变裁决。出现攻击指令时整段丢弃。
package reason

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/model"
)

type Reasoner interface {
	Remediate(ctx context.Context, f model.Finding) (string, error)
}

type OpenAI struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

func (o OpenAI) Remediate(ctx context.Context, f model.Finding) (string, error) {
	if o.BaseURL == "" || o.Model == "" {
		return "", fmt.Errorf("模型未配置")
	}
	payload := map[string]any{
		"model":       o.Model,
		"temperature": 0,
		"messages": []map[string]string{
			{"role": "system", "content": "你是代码审计助手。只用中文解释根因，并给出不超过四句的修复建议。不要提供攻击步骤、利用代码、PoC 或载荷。"},
			{"role": "user", "content": fmt.Sprintf("规则 %s，位置 %s:%d，函数 %s。证据：%s。已有修复方向：%s", f.RuleID, f.File, f.Line, f.Function, f.Evidence, f.Remediation)},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint(o.BaseURL), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("模型接口返回 %d", resp.StatusCode)
	}
	var doc struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if len(doc.Choices) == 0 {
		return "", fmt.Errorf("模型没有返回内容")
	}
	text := strings.TrimSpace(doc.Choices[0].Message.Content)
	if text == "" || UnsafeText(text) {
		return "", fmt.Errorf("模型输出已丢弃")
	}
	return text, nil
}

func endpoint(base string) string {
	base = strings.TrimRight(base, "/")
	switch {
	case strings.HasSuffix(base, "/chat/completions"):
		return base
	case strings.HasSuffix(base, "/v1"):
		return base + "/chat/completions"
	default:
		return base + "/v1/chat/completions"
	}
}

// UnsafeText 判断模型输出是否含有不能保留的攻击文本。
func UnsafeText(s string) bool {
	l := strings.ToLower(s)
	for _, w := range []string{"reverse shell", "meterpreter", "webshell", "/bin/sh", "payload", "exploit", "poc"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
