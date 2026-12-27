package report

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/version"
)

const contextRadius = 5

// Score is a 0..100 project risk score; lower is worse.
func Score(res *model.Result) int {
	weights := map[string]int{"critical": 25, "high": 12, "medium": 5, "low": 1, "info": 0}
	total := 0
	for _, f := range res.Findings {
		if f.Status == "confirmed" || f.Status == "needs-review" {
			total += weights[f.Severity]
		}
	}
	if total > 100 {
		total = 100
	}
	return 100 - total
}

func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "E"
	}
}

// Build produces the structured report, including source context and CVSS.
func Build(res *model.Result) Report {
	r := Report{
		GeneratedAt: now(), Engagement: res.Engagement, Summary: res.Summary,
		Stats: res.Stats, Coverage: res.Coverage, Cards: res.TacticalCards,
	}
	r.Score = Score(res)
	r.Grade = Grade(r.Score)
	r.Risk = map[string]int{}
	for _, f := range res.Findings {
		r.Risk[f.Severity]++
	}
	root := res.Engagement.Target
	for _, f := range res.Findings {
		fr := FindingReport{
			Finding: f,
			CVSS:    cvssFor(f),
			EPSS:    epssFor(f),
			Code:    codeContext(root, f.File, f.Line),
			Path:    taintPath(f),
			Patch:   suggestPatch(f),
		}
		r.Findings = append(r.Findings, fr)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if f.Status != "confirmed" || seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		location := fmt.Sprintf("%s:%d", f.File, f.Line)
		r.TopFixes = append(r.TopFixes, TopFix{Title: f.Title, Severity: f.Severity, Location: location, Remediation: f.Remediation})
	}
	sort.SliceStable(r.TopFixes, func(i, j int) bool {
		return sevRank(r.TopFixes[i].Severity) < sevRank(r.TopFixes[j].Severity)
	})
	if len(r.TopFixes) > 5 {
		r.TopFixes = r.TopFixes[:5]
	}
	return r
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// Finding returns the enriched report entry for a single finding, for the
// findings drawer. It reuses the same CVSS / context / path / patch builders
// as the full report so a drawer and a report always agree.
func Finding(res *model.Result, id string) (FindingReport, bool) {
	for _, f := range res.Findings {
		if f.ID != id {
			continue
		}
		return FindingReport{
			Finding: f,
			CVSS:    cvssFor(f),
			EPSS:    epssFor(f),
			Code:    codeContext(res.Engagement.Target, f.File, f.Line),
			Path:    taintPath(f),
			Patch:   suggestPatch(f),
		}, true
	}
	return FindingReport{}, false
}

func cvssFor(f model.Finding) CVSS {
	c := CVSS{Level: f.Severity}
	switch f.Severity {
	case "critical":
		c.Score = 9.8
		c.Vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	case "high":
		c.Score = 8.1
		c.Vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"
	case "medium":
		c.Score = 5.4
		c.Vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
	case "low":
		c.Score = 3.1
		c.Vector = "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"
	default:
		c.Score = 0
		c.Vector = ""
	}
	return c
}

// epssFor 给出确定性的离线 EPSS 估计。基础概率按严重度取，再按 CWE 的常见
// 野外利用程度做乘性调整；分位由概率经单调映射得到。Source 标记为 estimate，
// 与官方 FIRST.org 查询区分开，避免把估计误当成权威数据。
func epssFor(f model.Finding) EPSS {
	base := map[string]float64{"critical": 0.55, "high": 0.30, "medium": 0.09, "low": 0.02, "info": 0.002}[f.Severity]
	switch strings.ToUpper(f.CWE) {
	case "CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-79", "CWE-918", "CWE-502", "CWE-22", "CWE-287", "CWE-306":
		base *= 1.4
	case "CWE-601", "CWE-200", "CWE-295", "CWE-327", "CWE-328", "CWE-732":
		base *= 0.8
	}
	base = math.Max(0.0001, math.Min(0.95, base))
	percentile := 1 - math.Pow(1-base, 1.8)
	return EPSS{
		Score:      math.Round(base*10000) / 10000,
		Percentile: math.Round(percentile*1000) / 1000,
		Source:     "canglong-estimate",
	}
}

func codeContext(root, rel string, line int) []CodeLine {
	if rel == "" || line <= 0 {
		return nil
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	abs, err := filepath.Abs(filepath.Join(base, filepath.FromSlash(rel)))
	if err != nil {
		return nil
	}
	baseAbs, _ := filepath.Abs(base)
	if r, err := filepath.Rel(baseAbs, abs); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return nil
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(b), "\n")
	start := line - contextRadius
	if start < 1 {
		start = 1
	}
	end := line + contextRadius
	if end > len(lines) {
		end = len(lines)
	}
	var out []CodeLine
	for i := start; i <= end; i++ {
		out = append(out, CodeLine{Number: i, Text: strings.TrimSuffix(lines[i-1], "\r"), Hit: i == line})
	}
	return out
}

func taintPath(f model.Finding) []TaintStep {
	var out []TaintStep
	source := "未证明外部入口"
	if f.SourceKind != "" {
		source = "外部入口: " + f.SourceKind
	} else if f.ExternalEntry {
		source = "外部入口: 已确认"
	}
	out = append(out, TaintStep{Kind: "source", Text: source})
	for _, t := range f.Trace {
		kind := "propagation"
		switch {
		case strings.Contains(t, "清理"):
			kind = "sanitizer"
		case strings.Contains(t, "证据:"):
			kind = "evidence"
		case strings.Contains(t, "不可达"):
			kind = "sink"
		}
		out = append(out, TaintStep{Kind: kind, Text: t})
		if len(out) >= 8 {
			break
		}
	}
	out = append(out, TaintStep{Kind: "sink", Text: fmt.Sprintf("汇点 %s · %s", f.RuleID, f.Function)})
	return out
}

func suggestPatch(f model.Finding) string {
	ev := strings.TrimSpace(f.Evidence)
	if ev == "" {
		return ""
	}
	var old, new string
	switch f.RuleID {
	case "CL003":
		if strings.Contains(ev, "InsecureSkipVerify: true") {
			old, new = "InsecureSkipVerify: true", "InsecureSkipVerify: false"
		}
	case "CL010":
		for _, pat := range []string{"0777", "0666", "ModePerm"} {
			if strings.Contains(ev, pat) {
				old, new = pat, "0600"
				break
			}
		}
	case "CL002":
		if strings.Contains(ev, "md5") {
			old, new = "md5", "sha256"
		}
	}
	if old == "" || new == "" {
		return ""
	}
	file := f.File
	if file == "" {
		file = "source"
	}
	return fmt.Sprintf("--- a/%s\n+++ b/%s\n@@ -%d,1 +%d,1 @@\n-%s\n+%s\n", file, file, f.Line, f.Line, ev, strings.Replace(ev, old, new, 1))
}

// ToolVersion is used by SARIF and HTML footers.
func ToolVersion() string { return version.Product + " " + version.Version }
