package bus

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/canglong/canglong/internal/agentvuln"
)

// AgentVulnWorker 对 Agent 产品的系统提示与工具定义做确定性漏洞审计。
type AgentVulnWorker struct{}

func NewAgentVulnWorker() *AgentVulnWorker { return &AgentVulnWorker{} }

func (w *AgentVulnWorker) ID() string   { return "agent-vuln" }
func (w *AgentVulnWorker) Name() string { return "Agent 产品漏洞检测" }
func (w *AgentVulnWorker) Kind() string { return "agent-vuln" }
func (w *AgentVulnWorker) Capabilities() []string {
	return []string{"cap:agent-vuln", "ai:agent"}
}

func (w *AgentVulnWorker) Health(context.Context) Health {
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *AgentVulnWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{
		{Name: "agent.audit", Description: "审计系统提示与工具定义，检测 Prompt 注入与工具滥用。"},
	}, nil
}

func (w *AgentVulnWorker) Call(_ context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	if tool != "agent.audit" {
		return nil, errors.New("Agent 漏洞检测器不支持该工具")
	}
	var p agentvuln.Prompt
	if err := json.Unmarshal(input, &p); err != nil {
		return nil, errors.New("参数不是有效 JSON")
	}
	findings := agentvuln.Audit(p)
	return json.Marshal(map[string]any{"findings": findings, "count": len(findings)})
}