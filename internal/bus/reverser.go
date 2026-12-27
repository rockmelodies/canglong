package bus

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/binfact"
)

// ReverseWorker 暴露二进制的确定性逆向事实层（debug/elf、debug/pe），纯静态
// 解析，不执行目标。
type ReverseWorker struct{}

func NewReverseWorker() *ReverseWorker { return &ReverseWorker{} }

func (w *ReverseWorker) ID() string   { return "reverser" }
func (w *ReverseWorker) Name() string { return "二进制逆向事实层" }
func (w *ReverseWorker) Kind() string { return "reverser" }
func (w *ReverseWorker) Capabilities() []string {
	return []string{"cap:rev", "bin:elf", "bin:pe", "bin:checksec"}
}

func (w *ReverseWorker) Health(context.Context) Health {
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *ReverseWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{
		{Name: "bin.facts", Description: "提取二进制架构、保护位、导入、符号、危险函数与字符串。"},
		{Name: "bin.checksec", Description: "仅输出 checksec 风格的保护摘要。"},
	}, nil
}

func (w *ReverseWorker) Call(_ context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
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
	switch tool {
	case "bin.facts":
		return json.Marshal(profile)
	case "bin.checksec":
		return json.Marshal(map[string]any{
			"format": profile.Format, "arch": profile.Arch, "bits": profile.Bits,
			"nx": profile.NX, "pie": profile.PIE, "relro": profile.RELRO,
			"canary": profile.Canary, "fortify": profile.Fortify,
		})
	default:
		return nil, errors.New("逆向事实层不支持该工具")
	}
}