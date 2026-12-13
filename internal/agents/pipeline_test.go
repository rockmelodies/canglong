package agents

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canglong/canglong/internal/model"
)

func TestPipelineSeparatesConfirmedFromRejected(t *testing.T) {
	res, err := Run(context.Background(), Request{
		Name:            "demo",
		Target:          filepath.Join(moduleRoot(t), "testdata", "vulnapp"),
		Budget:          30 * time.Second,
		DisableExternal: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Engagement.Status != "completed" {
		t.Fatalf("status %s err %s", res.Engagement.Status, res.Engagement.Error)
	}

	confirmed := map[string]bool{}
	likely := map[string]bool{}
	for _, f := range res.Findings {
		key := f.RuleID + ":" + f.Function
		switch f.Status {
		case "confirmed":
			confirmed[key] = true
		case "needs-review":
			likely[key] = true
		}
	}
	want := []string{
		"CL005:queryUser",
		"CL006:runCmd",
		"CL007:readFile",
		"CL007:save",
		"CL008:fetch",
		"CL011:jump",
		"CL010:save",
		"CL002:hashToken",
		"CL004:token",
		"CL003:client",
		"CL009:main",
		"CL001:apiKey",
	}
	for _, key := range want {
		if !confirmed[key] {
			t.Errorf("缺少已确认发现 %s", key)
		}
	}
	if confirmed["CL005:safeQuery"] || confirmed["CL006:safeCmd"] {
		t.Fatal("常量汇点不应被确认")
	}
	if !likely["CL005:deadSQL"] {
		t.Error("不可达的动态 SQL 应为待复核")
	}
	if status(res, "CL005", "safeQuery") != "rejected" {
		t.Errorf("safeQuery 裁决=%s", status(res, "CL005", "safeQuery"))
	}
	if status(res, "CL006", "safeCmd") != "rejected" {
		t.Errorf("safeCmd 裁决=%s", status(res, "CL006", "safeCmd"))
	}
	if res.Stats.Precision < 0.5 {
		t.Fatalf("精确率过低: %.2f", res.Stats.Precision)
	}
	if len(res.Approvals) < 5 {
		t.Fatalf("高影响审批过少: %d", len(res.Approvals))
	}
	for _, a := range res.Approvals {
		if a.Status != "pending" {
			t.Fatalf("审批初始状态 %s", a.Status)
		}
	}
	if res.Campaign == nil || len(res.Campaign.Steps) == 0 {
		t.Fatal("缺少验证战役")
	}
	for _, step := range res.Campaign.Steps {
		switch step.Kind {
		case "evidence", "impact", "remediate", "signoff":
		default:
			t.Fatalf("不允许的步骤 %s", step.Kind)
		}
	}
	var verifies bool
	for _, e := range res.Memory.Edges {
		if e.Rel == "verified_by" {
			verifies = true
			break
		}
	}
	if !verifies {
		t.Fatal("记忆图缺少验证边")
	}
	if len(res.ReportMarkdown) < 80 {
		t.Fatal("报告过短")
	}
	if len(res.Rounds) == 0 || res.Stats.Rounds != len(res.Rounds) {
		t.Fatalf("缺少编排轮次: rounds=%d stats=%d", len(res.Rounds), res.Stats.Rounds)
	}
	if len(res.Coverage) == 0 {
		t.Fatal("缺少覆盖账本")
	}
	met := false
	for _, g := range res.Goals {
		if g.Status == "met" {
			met = true
		}
		if g.Status == "" {
			t.Fatalf("目标状态为空: %+v", g)
		}
	}
	if !met {
		t.Fatalf("至少应有一个目标覆盖完整: %+v", res.Goals)
	}
	for _, h := range res.Hypotheses {
		if h.Source == "" || h.Fingerprint == "" || h.Status == "" {
			t.Fatalf("假设账本字段不完整: %+v", h)
		}
	}
	if t.Failed() {
		for _, f := range res.Findings {
			t.Logf("finding %s %s %s %s", f.Status, f.RuleID, f.Function, f.Evidence)
		}
		for _, v := range res.Verdicts {
			t.Logf("verdict %s %s %s", v.Status, v.RuleID, v.FuncName)
		}
	}
}

func status(res *model.Result, rule, fn string) string {
	for _, v := range res.Verdicts {
		if v.RuleID == rule && v.FuncName == fn {
			return v.Status
		}
	}
	return ""
}

func TestConfirmedTaintWithoutExternalEntryIsCapped(t *testing.T) {
	f := toFinding(
		model.Hypothesis{RuleID: "CL005", Kind: "taint", Severity: "critical", Title: "SQL"},
		model.Verdict{Status: "confirmed", Confidence: "high", ExternalEntry: false},
	)
	if f.Severity != "medium" {
		t.Fatalf("confirmed taint without HTTP/CLI/env entry severity=%s", f.Severity)
	}
	f = toFinding(
		model.Hypothesis{RuleID: "CL005", Kind: "taint", Severity: "critical", Title: "SQL"},
		model.Verdict{Status: "confirmed", Confidence: "high", ExternalEntry: true},
	)
	if f.Severity != "critical" {
		t.Fatalf("external taint severity=%s", f.Severity)
	}
}

func TestUnsupportedLanguageIsNotCompleted(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "App.java"), []byte("class App {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 10 * time.Second, DisableExternal: true}, nil)
	if err == nil {
		t.Fatal("非 Go 项目不应静默成功")
	}
	if res == nil || res.Engagement.Status != "unsupported" {
		t.Fatalf("status=%s err=%v", statusOf(res), err)
	}
	if !strings.Contains(res.Engagement.Error, "java") {
		t.Fatal(res.Engagement.Error)
	}
}

func TestConstantSQLAndItoaAreRejected(t *testing.T) {
	dir := t.TempDir()
	src := `package main
import ("database/sql"; "os"; "os/exec"; "strconv")
func main() {
	db, _ := sql.Open("mysql", "local")
	const q = "SELECT DISTINCT id FROM t"
	db.Query(q)
	s := "SELECT " + "1"
	db.Query(s)
	db.Query(strconv.Itoa(os.Getpid()))
	exec.Command("echo", strconv.Itoa(1)).Run()
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 20 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if (f.RuleID == "CL005" || f.RuleID == "CL006") && (f.Severity == "critical" || f.Severity == "high") {
			t.Fatalf("噪声样本不应标成高危: %+v", f)
		}
	}
	for _, v := range res.Verdicts {
		if (v.RuleID == "CL005" || v.RuleID == "CL006") && v.Status == "confirmed" {
			t.Fatalf("噪声样本被确认: %+v", v)
		}
	}
}

func statusOf(res *model.Result) string {
	if res == nil {
		return ""
	}
	return res.Engagement.Status
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("找不到 go.mod")
		}
		dir = parent
	}
}
