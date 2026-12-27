package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/model"
)

// RenderJSON serializes the structured report.
func RenderJSON(r Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderSARIF returns SARIF 2.1.0 JSON.
func RenderSARIF(r Report) ([]byte, error) {
	rules := map[string]string{}
	for _, f := range r.Findings {
		if f.Finding.RuleID != "" {
			rules[f.Finding.RuleID] = f.Finding.CWE
		}
	}
	var ruleIDs []string
	for id := range rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	type rule struct {
		ID   string `json:"id"`
		Name string `json:"name,omitempty"`
		CWE  string `json:"cwe,omitempty"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type location struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region region `json:"region"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   struct{ Text string `json:"text"` } `json:"message"`
		Locations []location `json:"locations"`
	}
	doc := struct {
		Version string `json:"version"`
		Schema  string `json:"$schema"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []rule `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []result `json:"results"`
		} `json:"runs"`
	}{Version: "2.1.0", Schema: "https://json.schemastore.org/sarif-2.1.0.json"}
	doc.Runs = append(doc.Runs, struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []rule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []result `json:"results"`
	}{})
	doc.Runs[0].Tool.Driver.Name = ToolVersion()
	for _, id := range ruleIDs {
		doc.Runs[0].Tool.Driver.Rules = append(doc.Runs[0].Tool.Driver.Rules, rule{ID: id, Name: id, CWE: rules[id]})
	}
	for _, f := range r.Findings {
		var res result
		res.RuleID = f.Finding.RuleID
		res.Level = sarifLevel(f.Finding.Severity)
		res.Message.Text = f.Finding.Title
		var loc location
		loc.PhysicalLocation.ArtifactLocation.URI = filepath.ToSlash(f.Finding.File)
		loc.PhysicalLocation.Region.StartLine = f.Finding.Line
		res.Locations = []location{loc}
		doc.Runs[0].Results = append(doc.Runs[0].Results, res)
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"pct":  func(v float64) string { return fmt.Sprintf("%.1f%%", v*100) },
	"epss": func(v float64) string { return fmt.Sprintf("%.2f%%", v*100) },
	"cvss": func(v float64) string { return fmt.Sprintf("%.1f", v) },
}).Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>{{.Engagement.Name}} · 审计报告</title>
<style>
:root{--bg:#070d18;--card:#10192b;--text:#e7eefc;--muted:#8ea0bd;--line:#223049;--danger:#ff5d5d;--warn:#ff9f43;--ok:#3dd68c;--primary:#3c7eff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.6 "Segoe UI","PingFang SC",sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 24px 80px}
h1,h2,h3{font-weight:600;line-height:1.3}h1{font-size:26px;margin:0 0 6px}h2{font-size:18px;margin:28px 0 12px;border-bottom:1px solid var(--line);padding-bottom:8px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.stat b{display:block;font-size:24px}.stat span{color:var(--muted);font-size:12px}
.sev{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;margin-right:6px}
.critical{background:rgba(255,93,93,.15);color:var(--danger)}.high{background:rgba(255,159,67,.15);color:var(--warn)}.medium{background:rgba(255,193,7,.12);color:#ffd166}.low{background:rgba(62,126,255,.15);color:#8ab4ff}.info{background:rgba(142,160,189,.15);color:var(--muted)}
pre.code{background:#0c1424;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;font-family:ui-monospace,Consolas,monospace;font-size:12px}
pre.code .hit{background:rgba(255,159,67,.18);display:block}pre.code span{display:block}.ln{display:inline-block;width:40px;color:var(--muted);user-select:none}
.path{display:flex;flex-direction:column;gap:6px}.path span{font-size:12px;color:var(--muted)}.path b{color:var(--text)}
.muted{color:var(--muted)}table{width:100%;border-collapse:collapse;font-size:12px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left}
</style></head><body><div class="wrap">
<h1>{{.Engagement.Name}}</h1><p class="muted">{{.Engagement.Target}} · {{.Engagement.Status}} · 报告生成于 {{.GeneratedAt}}</p>
<div class="grid">
<div class="card stat"><span>安全评分</span><b>{{.Score}}</b><span>等级 {{.Grade}}</span></div>
<div class="card stat"><span>确认发现</span><b>{{.Stats.Confirmed}}</b></div>
<div class="card stat"><span>待复核</span><b>{{.Stats.Likely}}</b></div>
<div class="card stat"><span>精确率</span><b>{{pct .Stats.Precision}}</b></div>
</div>
<h2>风险分布</h2><div class="card">{{range $sev, $n := .Risk}}<span class="sev {{$sev}}">{{$sev}} {{$n}}</span>{{end}}</div>
<h2>优先修复</h2><div class="card">{{range .TopFixes}}<div><b>{{.Title}}</b> <span class="sev {{.Severity}}">{{.Severity}}</span><span class="muted">{{.Location}}</span><p class="muted">{{.Remediation}}</p></div>{{end}}</div>
{{if .Cards}}<h2>战术卡</h2><div class="card">{{range .Cards}}<h3>{{.Name}}</h3><p class="muted">{{.Description}}</p>{{end}}</div>{{end}}
<h2>发现</h2>{{range .Findings}}
<div class="card"><h3><span class="sev {{.Finding.Severity}}">{{.Finding.Severity}}</span>{{.Finding.Title}}</h3>
<p class="muted">{{.Finding.RuleID}} · {{.Finding.CWE}} · {{.Finding.File}}:{{.Finding.Line}} · {{.Finding.Function}}</p>
<div class="grid" style="margin-top:8px">
<div class="card stat"><span>CVSS</span><b>{{cvss .CVSS.Score}}</b><span class="muted">{{.CVSS.Vector}}</span></div>
<div class="card stat"><span>EPSS 概率</span><b>{{epss .EPSS.Score}}</b><span class="muted">分位 {{epss .EPSS.Percentile}} · {{.EPSS.Source}}</span></div>
</div>
{{if .Path}}<h4>污点路径</h4><div class="path">{{range .Path}}<span><b>{{.Kind}}</b> {{.Text}}</span>{{end}}</div>{{end}}
{{if .Code}}<h4>代码上下文</h4><pre class="code">{{range .Code}}<span{{if .Hit}} class="hit"{{end}}><span class="ln">{{.Number}}</span>{{.Text}}</span>{{end}}</pre>{{end}}
{{if .Patch}}<h4>修复示例</h4><pre class="code">{{.Patch}}</pre>{{end}}
{{if .Finding.Reproduction}}<h4>复现过程</h4><ol>{{range .Finding.Reproduction}}<li>{{.}}</li>{{end}}</ol>{{end}}
{{if .Finding.PoC}}{{if .Finding.PoC.Script}}<h4>复现 PoC（{{.Finding.PoC.Engine}}）</h4><pre class="code">{{.Finding.PoC.Script}}</pre>{{end}}
{{if .Finding.PoC.Target}}<p class="muted">验证目标：{{.Finding.PoC.Target}} · 状态：{{.Finding.PoC.Status}}{{if .Finding.PoC.Verified}} · 已验证{{end}}</p>{{end}}
{{if .Finding.PoC.Output}}<h4>验证输出</h4><pre class="code">{{.Finding.PoC.Output}}</pre>{{end}}
{{if .Finding.PoC.Screenshot}}<p class="muted">复现截图：{{.Finding.PoC.Screenshot}}</p>{{end}}
{{if .Finding.PoC.Pcap}}<h4>验证抓包（pcap）</h4><pre class="code">{{.Finding.PoC.Pcap}}</pre>{{end}}
{{if .Finding.PoC.Suricata}}<h4>Suricata 检测规则</h4><pre class="code">{{range .Finding.PoC.Suricata}}{{.}}
{{end}}</pre>{{end}}{{end}}
<p class="muted">{{.Finding.Remediation}}</p></div>{{end}}
</div></body></html>`))

func RenderHTML(r Report) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, map[string]any{
		"Engagement": r.Engagement, "GeneratedAt": r.GeneratedAt, "Score": r.Score,
		"Grade": r.Grade, "Stats": r.Stats, "Risk": r.Risk, "TopFixes": r.TopFixes,
		"Cards": r.Cards, "Findings": r.Findings,
	}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderPDF tries a headless Chrome/Edge binary for print-to-PDF.
func RenderPDF(ctx context.Context, r Report) ([]byte, error) {
	html, err := RenderHTML(r)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "canglong-report-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	htmlPath := filepath.Join(dir, "report.html")
	pdfPath := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(htmlPath, html, 0o600); err != nil {
		return nil, err
	}
	bin, err := findChrome()
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	args := []string{"--headless", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer", "--print-to-pdf=" + pdfPath, "file:///" + filepath.ToSlash(htmlPath)}
	cmd := exec.CommandContext(cctx, bin, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("无头浏览器渲染失败: %s", strings.TrimSpace(string(out))[:minInt(200, len(strings.TrimSpace(string(out))))])
	}
	return os.ReadFile(pdfPath)
}

func findChrome() (string, error) {
	candidates := []string{"msedge", "microsoft-edge", "chrome", "google-chrome", "chromium", "chromium-browser"}
	if env := strings.TrimSpace(os.Getenv("CANGLONG_CHROME")); env != "" {
		candidates = append([]string{env}, candidates...)
	}
	for _, name := range candidates {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	for _, p := range []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("未找到可用的无头浏览器，请安装 Edge/Chrome 或设置 CANGLONG_CHROME")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// RenderMarkdown delegates to the existing Markdown renderer.
func RenderMarkdown(res *model.Result) string { return Markdown(res) }
