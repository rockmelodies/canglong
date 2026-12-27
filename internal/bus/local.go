package bus

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/canglong/canglong/internal/facts"
)

// LocalWorker exposes the in-process Go facts engine. It performs no network
// or shell access.
type LocalWorker struct{}

func NewLocalWorker() *LocalWorker { return &LocalWorker{} }

func (w *LocalWorker) ID() string           { return "local" }
func (w *LocalWorker) Name() string         { return "本地确定性引擎" }
func (w *LocalWorker) Kind() string         { return "local" }
func (w *LocalWorker) Capabilities() []string {
	return []string{"go:ast", "go:facts", "go:sniff", "go:govulncheck", "go:gosec", "local:deterministic", "cap:whitebox"}
}

func (w *LocalWorker) Health(context.Context) Health {
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *LocalWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{
		{Name: "facts.sniff", Description: "统计目录里的语言、构建文件和源码数量。"},
		{Name: "facts.extract", Description: "提取 Go 程序事实摘要（文件、函数、调用、汇点面）。"},
		{Name: "supply.govulncheck", Description: "运行 govulncheck，把依赖漏洞作为外部假设返回。"},
		{Name: "scan.gosec", Description: "运行 gosec，把告警作为待复核外部假设返回。"},
	}, nil
}

func (w *LocalWorker) Call(ctx context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	var in struct {
		Path         string `json:"path"`
		IncludeTests bool   `json:"include_tests"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("参数不是有效 JSON")
	}
	if in.Path == "" {
		return nil, errors.New("path 不能为空")
	}
	switch tool {
	case "facts.sniff":
		profile, err := facts.Sniff(in.Path)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{
			"languages": profile.Languages, "go_files": profile.GoFiles,
			"java_files": profile.JavaFiles, "python_files": profile.PyFiles,
			"php_files": profile.PHPFiles, "js_files": profile.JSFiles,
			"advice": profile.Advice(),
		})
	case "facts.extract":
		prog, err := facts.Extract(ctx, in.Path, facts.Options{IncludeTests: in.IncludeTests})
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{
			"module": prog.Module, "files": len(prog.Files), "funcs": len(prog.Funcs),
			"calls": len(prog.Calls), "surfaces": len(prog.Surfaces),
			"requires": prog.Requires, "notes": prog.Notes,
		})
	case "supply.govulncheck":
		hits, note, err := facts.Govulncheck(ctx, in.Path)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"hits": hits, "note": note})
	case "scan.gosec":
		hits, note, err := facts.Gosec(ctx, in.Path)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"hits": hits, "note": note})
	default:
		return nil, errors.New("本地引擎不支持该工具")
	}
}
