package bus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const sandboxOutputLimit = 1 << 20

// SandboxWorker runs the audit binary in a fixed, offline Docker container.
// It is opt-in (CANGLONG_SANDBOX_IMAGE) and has no shell surface.
type SandboxWorker struct {
	Image   string
	Enabled bool
}

func NewSandboxWorker(image string) *SandboxWorker {
	image = strings.TrimSpace(image)
	return &SandboxWorker{Image: image, Enabled: image != ""}
}

func (w *SandboxWorker) ID() string   { return "sandbox" }
func (w *SandboxWorker) Name() string { return "受控 Docker 沙箱" }
func (w *SandboxWorker) Kind() string { return "sandbox" }
func (w *SandboxWorker) Capabilities() []string {
	return []string{"docker", "audit:offline", "network:none"}
}

func (w *SandboxWorker) Health(context.Context) Health {
	if !w.Enabled {
		return Health{Status: "disabled", CheckedAt: time.Now().UTC().Format(time.RFC3339), Error: "未配置沙箱镜像"}
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return Health{Status: "error", CheckedAt: time.Now().UTC().Format(time.RFC3339), Error: "本机未找到 docker"}
	}
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *SandboxWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{{Name: "audit.run", Description: "在断网只读容器中运行确定性审计器。"}}, nil
}

func (w *SandboxWorker) Call(ctx context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	if !w.Enabled {
		return nil, errors.New("沙箱未启用，请设置 CANGLONG_SANDBOX_IMAGE")
	}
	if strings.ContainsAny(w.Image, " \t;&|`$(){}<>\\\"'*?[]\x00\r\n") {
		return nil, errors.New("沙箱镜像名不合法")
	}
	if tool != "audit.run" {
		return nil, errors.New("沙箱只支持 audit.run")
	}
	var in struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("参数不是有效 JSON")
	}
	path, err := filepath.Abs(strings.TrimSpace(in.Path))
	if err != nil || path == "" {
		return nil, errors.New("目标路径不合法")
	}
	if strings.ContainsAny(path, ",\x00\r\n") {
		return nil, errors.New("目标路径包含不支持的字符")
	}
	if _, err := os.Stat(path); err != nil {
		return nil, errors.New("目标路径不存在")
	}
	args := []string{
		"run", "--rm", "--network", "none", "--read-only",
		"--memory", "512m", "--pids-limit", "128",
		"--security-opt", "no-new-privileges",
		"--mount", "type=bind,src=" + path + ",dst=/src,readonly",
		w.Image, "audit", "--path", "/src", "--vulncheck=false",
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	buf := &limitedBuffer{limit: sandboxOutputLimit}
	cmd.Stdout = buf
	cmd.Stderr = buf
	runErr := cmd.Run()
	out := map[string]any{"output": buf.String(), "exit_code": 0}
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			out["exit_code"] = exitErr.ExitCode()
		} else {
			return nil, runErr
		}
	}
	return json.Marshal(out)
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remain := b.limit - b.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }
