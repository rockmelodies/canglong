// Package semgrep runs the local Semgrep CLI with embedded multi-language
// rules. Results are external hypotheses; they never bypass the verifier.
package semgrep

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/policy"
)

//go:embed rules/default.yaml
var ruleFiles embed.FS

const maxResults = 2000

// Available reports whether the semgrep CLI is on PATH.
func Available() bool {
	_, err := exec.LookPath("semgrep")
	return err == nil
}

// Run executes Semgrep with the embedded rules. It returns structured external
// hits and a note when the tool is missing or produced no parseable output.
func Run(ctx context.Context, root string, paths, ignore []string) ([]facts.ExternalHit, string, error) {
	if !Available() {
		return nil, "未安装 semgrep，多语言目标无法分析", nil
	}
	rules, err := ruleFiles.ReadFile("rules/default.yaml")
	if err != nil {
		return nil, "", err
	}
	dir, err := os.MkdirTemp("", "canglong-semgrep-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	rulesPath := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(rulesPath, rules, 0o600); err != nil {
		return nil, "", err
	}
	args := []string{"--config", rulesPath, "--json", "--quiet", "--no-git-ignore", "--max-target-bytes", "2000000"}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pattern := p
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err == nil && info.IsDir() {
			pattern = strings.TrimRight(p, "/") + "/**"
		}
		args = append(args, "--include", pattern)
	}
	for _, p := range ignore {
		if p = strings.TrimSpace(p); p != "" {
			args = append(args, "--exclude", p)
		}
	}
	args = append(args, root)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "semgrep", args...)
	cmd.Env = append(policy.SafeEnv(), "SEMGREP_SEND_METRICS=off", "SEMGREP_SETTINGS_FILE="+filepath.Join(dir, "settings.yml"))
	out := &cappedBuffer{limit: 8 << 20}
	cmd.Stdout = out
	cmd.Stderr = out
	runErr := cmd.Run()
	if cctx.Err() != nil {
		return nil, "semgrep 超时", cctx.Err()
	}
	hits, parseErr := parseResults(out.Bytes(), root)
	if runErr != nil && len(hits) == 0 {
		return nil, "semgrep 执行失败: " + truncate(out.String(), 300), nil
	}
	if parseErr != nil {
		return hits, "semgrep 输出解析不完整", nil
	}
	if len(hits) == 0 {
		return nil, "semgrep 未发现匹配项", nil
	}
	return hits, "", nil
}

func parseResults(raw []byte, root string) ([]facts.ExternalHit, error) {
	start := bytes.IndexByte(raw, '{')
	if start < 0 {
		return nil, errors.New("semgrep 没有返回 JSON")
	}
	var doc struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Metadata struct {
					CWE json.RawMessage `json:"cwe"`
				} `json:"metadata"`
			} `json:"extra"`
		} `json:"results"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(raw[start:], &doc); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []facts.ExternalHit
	for _, r := range doc.Results {
		if len(out) >= maxResults {
			break
		}
		file := r.Path
		if rel, err := filepath.Rel(root, filepath.FromSlash(r.Path)); err == nil && !strings.HasPrefix(rel, "..") {
			file = filepath.ToSlash(rel)
		}
		key := fmt.Sprintf("%s|%s|%d", r.CheckID, file, r.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		title := strings.TrimSpace(r.Extra.Message)
		if title == "" {
			title = "semgrep " + r.CheckID
		}
		out = append(out, facts.ExternalHit{
			Source: "semgrep", ID: r.CheckID, Title: title, Detail: r.CheckID,
			File: file, Line: r.Start.Line, Severity: mapSeverity(r.Extra.Severity),
			CWE: parseCWE(r.Extra.Metadata.CWE),
		})
	}
	return out, nil
}

func parseCWE(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return firstCWE(s)
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		return firstCWE(list[0])
	}
	return ""
}

func firstCWE(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ": "); i > 0 {
		s = s[:i]
	}
	if strings.HasPrefix(strings.ToUpper(s), "CWE-") {
		return strings.ToUpper(s)
	}
	return ""
}

func mapSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ERROR":
		return "high"
	case "WARNING":
		return "medium"
	case "INFO":
		return "low"
	default:
		return "medium"
	}
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.limit {
		remain := b.limit - b.buf.Len()
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte { return b.buf.Bytes() }
func (b *cappedBuffer) String() string { return b.buf.String() }
