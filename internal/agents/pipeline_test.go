package agents

import (
	"context"
	"os"
	"path/filepath"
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
	if err := os.WriteFile(filepath.Join(dir, "app.rb"), []byte("puts 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 10 * time.Second, DisableExternal: true}, nil)
	if err == nil {
		t.Fatal("尚未支持的语言不应静默成功")
	}
	if res == nil || res.Engagement.Status != "unsupported" {
		t.Fatalf("status=%s err=%v", statusOf(res), err)
	}
}

func TestJavaPythonPHPNativeScanCompletes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "App.java"), []byte("class App { void run(String c) throws Exception { Runtime.getRuntime().exec(c); new java.io.ObjectInputStream(null); } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("import pickle, os\nos.system(cmd)\npickle.loads(data)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.php"), []byte("<?php unserialize($x); eval($y);"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 15 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Engagement.Status != "completed" {
		t.Fatalf("多语言目标应能完成审计, status=%s err=%s", res.Engagement.Status, res.Engagement.Error)
	}
	if status(res, "CL092", "") != "confirmed" {
		t.Fatalf("ObjectInputStream 应确认, got %s", status(res, "CL092", ""))
	}
	if status(res, "CL100", "") != "confirmed" {
		t.Fatalf("os.system 应确认, got %s", status(res, "CL100", ""))
	}
	if status(res, "CL101", "") != "confirmed" {
		t.Fatalf("pickle 应确认, got %s", status(res, "CL101", ""))
	}
	if status(res, "CL112", "") != "confirmed" {
		t.Fatalf("unserialize 应确认, got %s", status(res, "CL112", ""))
	}
}

func TestXSSAndMissingAuthStayWithinVerifier(t *testing.T) {
	dir := t.TempDir()
	src := `package main
import ("database/sql"; "html"; "net/http")
func leak(w http.ResponseWriter, r *http.Request) {
	db, _ := sql.Open("mysql", "local")
	q := r.URL.Query().Get("q")
	db.Query("SELECT * FROM t WHERE q = '" + q + "'")
	_, _ = w.Write([]byte(q))
}
func safe(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(html.EscapeString(r.URL.Query().Get("q"))))
}
func guarded(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" { return }
	db, _ := sql.Open("mysql", "local")
	db.Query("SELECT 1")
}
func main() {
	http.HandleFunc("/leak", leak)
	http.HandleFunc("/safe", safe)
	http.HandleFunc("/guarded", guarded)
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 20 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status(res, "CL015", "leak") != "confirmed" {
		t.Fatalf("未转义响应输出应确认, got %s", status(res, "CL015", "leak"))
	}
	if status(res, "CL015", "safe") != "rejected" {
		t.Fatalf("EscapeString 后的输出应驳回, got %s", status(res, "CL015", "safe"))
	}
	if status(res, "CL016", "leak") != "likely" {
		t.Fatalf("缺少鉴权的敏感处理函数应为待复核, got %s", status(res, "CL016", "leak"))
	}
	if status(res, "CL016", "guarded") != "rejected" && status(res, "CL016", "guarded") != "" {
		t.Fatalf("看到 Authorization 检查后不应保留鉴权缺口, got %s", status(res, "CL016", "guarded"))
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

func TestAndroidAndIOSNativeScanCompletes(t *testing.T) {
	dir := t.TempDir()
	manifest := `<manifest>
  <application android:allowBackup="true">
    <activity android:name=".ExportActivity" android:exported="true" />
  </application>
</manifest>`
	if err := os.WriteFile(filepath.Join(dir, "AndroidManifest.xml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	plist := `<plist><dict>
  <key>NSAllowsArbitraryLoads</key>
  <true/>
</dict></plist>`
	if err := os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(plist), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 15 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Engagement.Status != "completed" {
		t.Fatalf("移动端目标应能完成审计, status=%s err=%s", res.Engagement.Status, res.Engagement.Error)
	}
	if status(res, "CL070", "") != "confirmed" {
		t.Fatalf("导出组件应确认, got %s", status(res, "CL070", ""))
	}
	if status(res, "CL080", "") != "confirmed" {
		t.Fatalf("ATS 任意加载应确认, got %s", status(res, "CL080", ""))
	}
}

func TestLinuxKernelNativeScanCompletes(t *testing.T) {
	dir := t.TempDir()
	src := `#include <linux/uaccess.h>
static long demo_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	char buf[16];
	unsigned long len = arg;
	if (copy_from_user(buf, (void __user *)arg, len))
		return -EFAULT;
	return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 15 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Engagement.Status != "completed" {
		t.Fatalf("内核 C 目标应能完成审计, status=%s err=%s", res.Engagement.Status, res.Engagement.Error)
	}
	if status(res, "CL040", "demo_ioctl") != "confirmed" {
		t.Fatalf("未检查长度的 copy_from_user 应确认, got %s", status(res, "CL040", "demo_ioctl"))
	}
}

func TestCrossPackageSQLAndCookieCORS(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main
import ("encoding/gob"; "net/http"; "example.com/app/store")
func find(w http.ResponseWriter, r *http.Request) {
	store.Find(r.URL.Query().Get("name"))
	var v map[string]string
	_ = gob.NewDecoder(r.Body).Decode(&v)
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x"})
	w.Header().Set("Access-Control-Allow-Origin", "*")
}
func main() { http.HandleFunc("/find", find) }
`
	storeSrc := `package store
import "database/sql"
func Find(name string) {
	db, _ := sql.Open("sqlite3", "app.db")
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store", "store.go"), []byte(storeSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Request{Target: dir, Budget: 20 * time.Second, DisableExternal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status(res, "CL005", "Find") != "confirmed" {
		t.Fatalf("跨包动态 SQL 应确认, got %s", status(res, "CL005", "Find"))
	}
	if status(res, "CL017", "find") != "confirmed" {
		t.Fatalf("请求体进入 gob 解码应确认, got %s", status(res, "CL017", "find"))
	}
	if status(res, "CL019", "find") != "confirmed" {
		t.Fatalf("缺少安全属性的 Cookie 应确认, got %s", status(res, "CL019", "find"))
	}
	if status(res, "CL021", "find") != "confirmed" {
		t.Fatalf("CORS * 应确认, got %s", status(res, "CL021", "find"))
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
