package bus

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/policy"
)

const nucleiTimeout = 3 * time.Minute

// BlackboxWorker 把本机 nuclei 包装成 Web 黑盒探测节点。它只对操作者授权的
// 目标做模板探测，结果作为「待复核」外部假设，绝不自行升级为确认。
type BlackboxWorker struct{}

func NewBlackboxWorker() *BlackboxWorker { return &BlackboxWorker{} }

func (w *BlackboxWorker) ID() string   { return "blackbox" }
func (w *BlackboxWorker) Name() string { return "Web 黑盒探测（nuclei）" }
func (w *BlackboxWorker) Kind() string { return "blackbox" }
func (w *BlackboxWorker) Capabilities() []string {
	return []string{"cap:web-blackbox", "nuclei", "web:probe"}
}

func (w *BlackboxWorker) Health(context.Context) Health {
	if _, err := exec.LookPath("nuclei"); err != nil {
		return Health{Status: "idle", CheckedAt: time.Now().UTC().Format(time.RFC3339), Error: "本机未找到 nuclei"}
	}
	return Health{Status: "ok", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (w *BlackboxWorker) ListTools(context.Context) ([]Tool, error) {
	return []Tool{
		{Name: "probe.nuclei", Description: "对目标 URL 运行 nuclei 模板（可选 templates/tags/severity）。"},
		{Name: "probe.tech", Description: "识别目标的技术指纹（nuclei -td）。"},
	}, nil
}

func (w *BlackboxWorker) Call(ctx context.Context, tool string, input json.RawMessage) (json.RawMessage, error) {
	if _, err := exec.LookPath("nuclei"); err != nil {
		return nil, errors.New("本机未安装 nuclei")
	}
	var in struct {
		Target    string `json:"target"`
		Templates string `json:"templates"`
		Tags      string `json:"tags"`
		Severity  string `json:"severity"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("参数不是有效 JSON")
	}
	target, err := parseTarget(in.Target)
	if err != nil {
		return nil, err
	}
	switch tool {
	case "probe.nuclei":
		sev := strings.TrimSpace(in.Severity)
		if sev == "" {
			sev = "critical,high,medium"
		}
		args := []string{"-u", target, "-severity", sev, "-jsonl", "-silent", "-no-color", "-timeout", "30"}
		if t := strings.TrimSpace(in.Templates); t != "" {
			args = append(args, "-t", t)
		}
		if tags := strings.TrimSpace(in.Tags); tags != "" {
			args = append(args, "-tags", tags)
		}
		out, err := runNuclei(ctx, args...)
		if err != nil {
			return nil, err
		}
		results := parseNuclei(out)
		return json.Marshal(map[string]any{"target": target, "matched": len(results), "results": results})
	case "probe.tech":
		out, err := runNuclei(ctx, "-u", target, "-td", "-silent", "-no-color", "-timeout", "30")
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"target": target, "fingerprint": strings.TrimSpace(out)})
	default:
		return nil, errors.New("黑盒探测不支持该工具")
	}
}

func parseTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("target 不能为空")
	}
	if strings.ContainsAny(raw, "\x00\r\n \t") {
		return "", errors.New("target 包含非法字符")
	}
	// 黑盒目标是操作者自己授权范围内的资产，允许私网/本机，但必须 http(s)。
	if err := policy.CheckBaseURL(raw, true); err != nil {
		return "", err
	}
	return raw, nil
}

func runNuclei(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, nucleiTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "nuclei", args...)
	buf := &limitedBuffer{limit: 4 << 20}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	if cctx.Err() != nil {
		return "", errors.New("nuclei 运行超时")
	}
	if err != nil {
		return "", fmt.Errorf("nuclei 运行失败: %s", truncateNuclei(buf.String()))
	}
	return buf.String(), nil
}

type nucleiHit struct {
	TemplateID  string   `json:"template_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	MatchedAt   string   `json:"matched_at"`
	Host        string   `json:"host,omitempty"`
	Type        string   `json:"type,omitempty"`
	Extracted   []string `json:"extracted,omitempty"`
}

func parseNuclei(out string) []nucleiHit {
	var hits []nucleiHit
	scanner := bufio.NewScanner(strings.NewReader(out))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var raw struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
			MatchedAt        string   `json:"matched-at"`
			Host             string   `json:"host"`
			Type             string   `json:"type"`
			ExtractedResults []string `json:"extracted-results"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil || raw.TemplateID == "" {
			continue
		}
		hits = append(hits, nucleiHit{
			TemplateID: raw.TemplateID, Name: raw.Info.Name, Severity: raw.Info.Severity,
			MatchedAt: raw.MatchedAt, Host: raw.Host, Type: raw.Type, Extracted: raw.ExtractedResults,
		})
	}
	return hits
}

func truncateNuclei(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 3 {
		lines = lines[:3]
	}
	return strings.Join(lines, " | ")
}