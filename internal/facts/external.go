package facts

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"time"
)

// Govulncheck 调用本机 govulncheck。未安装或超时只返回说明，不中断审计。
func Govulncheck(ctx context.Context, root string) ([]ExternalHit, string, error) {
	bin, err := exec.LookPath("govulncheck")
	if err != nil {
		return nil, "未安装 govulncheck，依赖事实仅保留 go.mod 清单", nil
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-json", "./...")
	cmd.Dir = root
	out, runErr := cmd.CombinedOutput()
	hits := parseGovulncheck(out)
	if cctx.Err() != nil {
		return hits, "govulncheck 超时，已保留已解析的结果", nil
	}
	if runErr != nil && len(hits) == 0 && len(bytes.TrimSpace(out)) == 0 {
		return nil, "govulncheck 未产生结果", nil
	}
	return hits, "", nil
}

func parseGovulncheck(out []byte) []ExternalHit {
	dec := json.NewDecoder(bytes.NewReader(out))
	var hits []ExternalHit
	seen := map[string]bool{}
	for {
		var raw map[string]json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			break
		}
		body, ok := raw["finding"]
		if !ok {
			continue
		}
		var finding struct {
			OSV   string `json:"osv"`
			Trace []struct {
				Module   string `json:"module"`
				Package  string `json:"package"`
				Version  string `json:"version"`
				Function string `json:"function"`
			} `json:"trace"`
		}
		if err := json.Unmarshal(body, &finding); err != nil || finding.OSV == "" {
			continue
		}
		if seen[finding.OSV] {
			continue
		}
		seen[finding.OSV] = true
		detail := finding.OSV
		if len(finding.Trace) > 0 {
			tr := finding.Trace[0]
			detail = finding.OSV + " " + tr.Module + "@" + tr.Version
			if tr.Function != "" {
				detail += " " + tr.Function
			}
		}
		hits = append(hits, ExternalHit{
			Source:   "govulncheck",
			ID:       finding.OSV,
			Title:    "依赖中的已知漏洞 " + finding.OSV,
			Detail:   detail,
			Severity: "high",
			CWE:      "CWE-1395",
		})
	}
	return hits
}

// Gosec 调用本机 gosec。它的告警只作为外部假设，验证器不会据此直接确认。
func Gosec(ctx context.Context, root string) ([]ExternalHit, string, error) {
	bin, err := exec.LookPath("gosec")
	if err != nil {
		return nil, "未安装 gosec", nil
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-fmt=json", "-quiet", "./...")
	cmd.Dir = root
	out, _ := cmd.CombinedOutput()
	if cctx.Err() != nil {
		return nil, "gosec 超时", nil
	}
	return parseGosec(out), "", nil
}

func parseGosec(out []byte) []ExternalHit {
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		return nil
	}
	var doc struct {
		Issues []struct {
			Severity string `json:"severity"`
			RuleID   string `json:"rule_id"`
			Details  string `json:"details"`
			File     string `json:"file"`
			Line     string `json:"line"`
			CWE      struct {
				ID string `json:"id"`
			} `json:"cwe"`
		} `json:"Issues"`
	}
	if err := json.Unmarshal(out[start:], &doc); err != nil {
		return nil
	}
	var hits []ExternalHit
	for _, iss := range doc.Issues {
		line := 0
		for _, c := range iss.Line {
			if c < '0' || c > '9' {
				break
			}
			line = line*10 + int(c-'0')
		}
		cwe := ""
		if iss.CWE.ID != "" {
			cwe = "CWE-" + iss.CWE.ID
		}
		hits = append(hits, ExternalHit{
			Source:   "gosec",
			ID:       iss.RuleID,
			Title:    "gosec " + iss.RuleID,
			Detail:   iss.Details,
			File:     iss.File,
			Line:     line,
			Severity: mapGosecSeverity(iss.Severity),
			CWE:      cwe,
		})
	}
	return hits
}

func mapGosecSeverity(s string) string {
	switch s {
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	default:
		return "info"
	}
}
