package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// NonGoVulncheck 在本机存在对应扫描器时检查 npm 与 Python 依赖。
// 未安装或超时只返回说明，不中断审计。外部结果仍是假设。
func NonGoVulncheck(ctx context.Context, root string) ([]ExternalHit, string, error) {
	var hits []ExternalHit
	var notes []string
	if fileExists(filepath.Join(root, "package.json")) {
		h, note := npmAudit(ctx, root)
		hits = append(hits, h...)
		if note != "" {
			notes = append(notes, note)
		}
	}
	if fileExists(filepath.Join(root, "requirements.txt")) || fileExists(filepath.Join(root, "pyproject.toml")) {
		h, note := pipAudit(ctx, root)
		hits = append(hits, h...)
		if note != "" {
			notes = append(notes, note)
		}
	}
	return hits, joinNotes(notes), nil
}

func npmAudit(ctx context.Context, root string) ([]ExternalHit, string) {
	bin, err := exec.LookPath("npm")
	if err != nil {
		return nil, "未安装 npm，已保留 package.json 清单"
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "audit", "--json")
	cmd.Dir = root
	out, _ := cmd.CombinedOutput()
	if cctx.Err() != nil {
		return parseNPMAudit(out), "npm audit 超时，已保留已解析的结果"
	}
	return parseNPMAudit(out), ""
}

func parseNPMAudit(out []byte) []ExternalHit {
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		return nil
	}
	var doc struct {
		Vulnerabilities map[string]struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
			Range    string `json:"range"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(out[start:], &doc) != nil {
		return nil
	}
	var hits []ExternalHit
	for name, v := range doc.Vulnerabilities {
		if name == "" {
			name = v.Name
		}
		if name == "" {
			continue
		}
		hits = append(hits, ExternalHit{
			Source:   "npm-audit",
			ID:       "npm:" + name,
			Title:    "npm 依赖存在已知漏洞 " + name,
			Detail:   name + " " + v.Range,
			Severity: mapNPMSeverity(v.Severity),
			CWE:      "CWE-1395",
		})
	}
	return hits
}

func pipAudit(ctx context.Context, root string) ([]ExternalHit, string) {
	bin, err := exec.LookPath("pip-audit")
	if err != nil {
		return nil, "未安装 pip-audit，已保留 Python 依赖清单"
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-f", "json")
	cmd.Dir = root
	out, _ := cmd.CombinedOutput()
	if cctx.Err() != nil {
		return parsePipAudit(out), "pip-audit 超时，已保留已解析的结果"
	}
	return parsePipAudit(out), ""
}

func parsePipAudit(out []byte) []ExternalHit {
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		start = bytes.IndexByte(out, '[')
	}
	if start < 0 {
		return nil
	}
	payload := out[start:]
	var deps []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Vulns   []struct {
			ID          string `json:"id"`
			Description string `json:"description"`
		} `json:"vulns"`
	}
	if payload[0] == '{' {
		var wrap struct {
			Dependencies []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Vulns   []struct {
					ID          string `json:"id"`
					Description string `json:"description"`
				} `json:"vulns"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(payload, &wrap) != nil {
			return nil
		}
		deps = wrap.Dependencies
	} else if json.Unmarshal(payload, &deps) != nil {
		return nil
	}
	var hits []ExternalHit
	for _, dep := range deps {
		for _, v := range dep.Vulns {
			id := v.ID
			if id == "" {
				id = dep.Name
			}
			hits = append(hits, ExternalHit{
				Source:   "pip-audit",
				ID:       id,
				Title:    "Python 依赖存在已知漏洞 " + dep.Name,
				Detail:   dep.Name + "@" + dep.Version + " " + v.Description,
				Severity: "high",
				CWE:      "CWE-1395",
			})
		}
	}
	return hits
}

func mapNPMSeverity(s string) string {
	switch s {
	case "critical", "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func joinNotes(notes []string) string {
	switch len(notes) {
	case 0:
		return ""
	case 1:
		return notes[0]
	default:
		out := notes[0]
		for _, n := range notes[1:] {
			out += "；" + n
		}
		return out
	}
}
