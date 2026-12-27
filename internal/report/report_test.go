package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func testResult() *model.Result {
	return &model.Result{
		Engagement: model.Engagement{ID: "eng_test", Name: "demo", Target: ".", Status: "completed", Stage: "done"},
		Summary:    model.FactSummary{Files: 2, Funcs: 3, Calls: 4, Module: "example"},
		Stats:      model.Stats{Confirmed: 1, Likely: 1, Rejected: 3, Precision: 0.25, Rounds: 2},
		Findings: []model.Finding{
			{
				ID: "f1", RuleID: "CL003", Title: "TLS 证书校验被跳过 <script>alert(1)</script>",
				Severity: "critical", Status: "confirmed", CWE: "CWE-295",
				File: "main.go", Line: 10, Function: "dial", Evidence: "InsecureSkipVerify: true",
				Remediation: "校验证书", SourceKind: "http", ExternalEntry: true,
				Trace: []string{"入口: handler"},
			},
			{
				ID: "f2", RuleID: "CL010", Title: "宽松文件权限", Severity: "medium", Status: "needs-review",
				CWE: "CWE-732", File: "util.go", Line: 20, Function: "write", Evidence: "os.ModePerm",
				Remediation: "收紧权限",
			},
		},
	}
}

func TestScoreAndGrade(t *testing.T) {
	res := testResult()
	// critical confirmed (25) + medium needs-review (5) => 30 => score 70 => grade C.
	if got := Score(res); got != 70 {
		t.Fatalf("Score = %d, want 70", got)
	}
	if got := Grade(Score(res)); got != "C" {
		t.Fatalf("Grade = %s, want C", got)
	}
}

func TestRenderSARIF(t *testing.T) {
	b, err := RenderSARIF(Build(testResult()))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v, want 2.1.0", doc["version"])
	}
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) == 0 {
		t.Fatal("SARIF runs missing")
	}
	run := runs[0].(map[string]any)
	results := run["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	first := results[0].(map[string]any)
	if first["level"] != "error" {
		t.Fatalf("critical severity should map to error level, got %v", first["level"])
	}
	if first["ruleId"] != "CL003" {
		t.Fatalf("ruleId = %v, want CL003", first["ruleId"])
	}
}

func TestRenderHTMLEscapesTitle(t *testing.T) {
	b, err := RenderHTML(Build(testResult()))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "<script>alert(1)</script>") {
		t.Fatal("HTML output must escape finding titles")
	}
	if !strings.Contains(s, "&lt;script&gt;") {
		t.Fatal("expected escaped script tag in HTML output")
	}
}

func TestEPSSBoundsAndSource(t *testing.T) {
	fr, ok := Finding(testResult(), "f1")
	if !ok {
		t.Fatal("f1 should be found")
	}
	if fr.EPSS.Source != "canglong-estimate" {
		t.Fatalf("EPSS source = %q, want canglong-estimate", fr.EPSS.Source)
	}
	if fr.EPSS.Score <= 0 || fr.EPSS.Score > 0.95 {
		t.Fatalf("EPSS score = %v, want 0..0.95", fr.EPSS.Score)
	}
	if fr.EPSS.Percentile <= 0 || fr.EPSS.Percentile > 1 {
		t.Fatalf("EPSS percentile = %v, want 0..1", fr.EPSS.Percentile)
	}
}

func TestCodeContextRejectsTraversal(t *testing.T) {
	got := codeContext(".", "../../../etc/passwd", 1)
	if len(got) != 0 {
		t.Fatalf("traversal path must return no context, got %v", got)
	}
}

func TestCodeContextMarksHit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := codeContext(dir, "app.go", 3)
	if len(got) == 0 {
		t.Fatal("expected code context")
	}
	hit := false
	for _, l := range got {
		if l.Number == 3 && l.Hit {
			hit = true
		}
	}
	if !hit {
		t.Fatal("line 3 should be marked as the hit line")
	}
}
