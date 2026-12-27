package bus

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/binfact"
	"github.com/canglong/canglong/internal/pwn"
)

// PwnWorker 在逆向事实之上做确定性利用规划并生成 pwntools 模板。它只做规划，
// 不执行利用；任何真实运行都必须经执行放行后在受控沙箱中进行。
type PwnWorker struct{}

func NewPwnWorker() *PwnWorker { return &PwnWorker{} }

func (w *PwnWorker) ID() string   { return "pwn" }
func (w *PwnWorker) Name() string { return "PWN 利用规划" }
func (w *PwnWorker) Kind() string { return "pwn" }
func (w *PwnWorker) Capabilities() []string {
	return []string{"cap:pwn", "bin:pwn"}
}

func (w *PwnWorker) Health(context.Context) Health {
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *PwnWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{
		{Name: "pwn.plan", Description: "依据保护位生成利用策略与 pwntools 模板。"},
	}, nil
}

func (w *PwnWorker) Call(_ context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	if tool != "pwn.plan" {
		return nil, errors.New("PWN 规划器不支持该工具")
	}
	var in struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("参数不是有效 JSON")
	}
	path := strings.TrimSpace(in.Path)
	if path == "" {
		return nil, errors.New("path 不能为空")
	}
	profile, err := binfact.Inspect(path)
	if err != nil {
		return nil, err
	}
	plan := pwn.PlanFor(profile)
	return json.Marshal(plan)
}