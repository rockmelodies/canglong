package evolution

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func TestIngestStopsBeforeFleetUntilAccepted(t *testing.T) {
	lib := openTest(t)
	rep, err := lib.Ingest(sampleResult())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pending < 1 {
		t.Fatal("antipattern should wait for review")
	}
	var tactic, anti bool
	for _, asset := range lib.Snapshot().Assets {
		if asset.Stage == StageFleetActive || asset.Stage == StageHardenedCode {
			t.Fatalf("asset %s entered the fleet without review", asset.ID)
		}
		if strings.Contains(asset.Body, "supersecret") || strings.Contains(asset.Body, "http://") {
			t.Fatalf("asset kept raw target material: %s", asset.Body)
		}
		if asset.RuleID == "CL005" && asset.Kind == KindTactic {
			tactic = asset.Stage == StageDraftSkill
		}
		if asset.Kind == KindAnti {
			anti = asset.Stage == StagePendingPR
		}
	}
	if !tactic || !anti {
		t.Fatalf("tactic draft=%v antipattern pending=%v", tactic, anti)
	}
}

func TestUnsafeTitleNeverBecomesPending(t *testing.T) {
	lib := openTest(t)
	res := sampleResult()
	res.Findings[0].Title = "drop a payload on the host"
	rep, err := lib.Ingest(res)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Notes) == 0 {
		t.Fatal("unsafe title was not recorded")
	}
	for _, asset := range lib.Snapshot().Assets {
		if asset.Kind == KindTactic {
			t.Fatal("unsafe tactic was stored")
		}
		if strings.Contains(strings.ToLower(asset.Body+" "+asset.Title), "payload") {
			t.Fatal("attack text reached the library")
		}
	}
}

func TestAcceptThenHardenAfterRepeatedHits(t *testing.T) {
	lib := openTest(t)
	for i := 0; i < 3; i++ {
		if _, err := lib.Ingest(sampleResult()); err != nil {
			t.Fatal(err)
		}
	}
	var checkerID string
	for _, asset := range lib.Snapshot().Assets {
		if asset.RuleID == "CL005" && asset.Kind == KindChecker && asset.Stage == StagePendingPR {
			checkerID = asset.ID
		}
	}
	if checkerID == "" {
		t.Fatal("repeated SQL tactic was not crystallized into a reviewable checker")
	}
	if err := lib.Accept(checkerID); err != nil {
		t.Fatal(err)
	}
	var found Asset
	for _, asset := range lib.Snapshot().Assets {
		if asset.ID == checkerID {
			found = asset
		}
	}
	if found.Stage != StageHardenedCode {
		t.Fatalf("stage = %s, want hardened", found.Stage)
	}
	if err := vetGenerated(found.Source); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(found.Source, "os/exec") || found.Semgrep == "" {
		t.Fatal("hardened SQL checker missing a safe Semgrep rule")
	}
	if err := lib.RollbackLatest(); err != nil {
		t.Fatal(err)
	}
	for _, asset := range lib.Snapshot().Assets {
		if asset.ID == checkerID && asset.Stage == StageHardenedCode {
			t.Fatal("rollback kept the hardened asset active")
		}
	}
}

func TestAlwaysConfirmFailsTheArena(t *testing.T) {
	asset := Asset{Kind: KindTactic, RuleID: "CL005", Predicate: PredAlways}
	score := Evaluate(asset, DefaultCases())
	if err := NoRegression(score, ParetoScore{}); err == nil {
		t.Fatal("always-confirm passed the false-positive gate")
	}
}

func TestAbsorbPatternScrubsAndRejectsAttackText(t *testing.T) {
	lib := openTest(t)
	asset, err := lib.AbsorbPattern("CL005", "根因是拼接查询 http://example.com/a 10.1.2.3 password=hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(asset.Body, "example.com") || strings.Contains(asset.Body, "hunter2") || strings.Contains(asset.Body, "10.1.2.3") {
		t.Fatalf("pattern kept sensitive text: %s", asset.Body)
	}
	if _, err := lib.AbsorbPattern("CL005", "waf bypass stealth payload"); err == nil {
		t.Fatal("attack text was stored")
	}
	if _, err := lib.AbsorbPattern("CL999", "未知规则"); err == nil {
		t.Fatal("unknown rule was stored")
	}
}

func TestCuratorRetiresUnusedFleetCard(t *testing.T) {
	out := Curate([]Asset{{
		Fingerprint: "fp", Stage: StageFleetActive, Hits: 0, Misses: 3,
	}})
	if out[0].Stage != StageRetired {
		t.Fatalf("stage = %s", out[0].Stage)
	}
}

func TestParetoGateStages(t *testing.T) {
	policy := DefaultPolicy()
	base := ArenaMetrics{P0Recall: 1, OverallRecall: 1, FalsePosRate: 0.02, AvgTokens: 100, AvgLatencyMs: 80}
	if decision, _ := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 0.9, OverallRecall: 0.9, AvgTokens: 10, AvgLatencyMs: 10}, policy); decision != DecisionReject {
		t.Fatalf("p0 drop = %s", decision)
	}
	if decision, _ := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 1, OverallRecall: 1, FalsePosRate: 0.4, AvgTokens: 10}, policy); decision != DecisionReject {
		t.Fatalf("fpr = %s", decision)
	}
	if decision, _ := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 1, OverallRecall: 1, RecallStdDev: 0.2, AvgTokens: 10, AvgLatencyMs: 10}, policy); decision != DecisionReject {
		t.Fatalf("stddev = %s", decision)
	}
	if decision, err := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 1, OverallRecall: 1, FalsePosRate: 0.02, AvgTokens: 40, AvgLatencyMs: 70}, policy); decision != DecisionPromotePR || err != nil {
		t.Fatalf("dominating candidate = %s %v", decision, err)
	}
	if decision, _ := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 1, OverallRecall: 1, FalsePosRate: 0.02, AvgTokens: 100, AvgLatencyMs: 80}, policy); decision != DecisionReject {
		t.Fatalf("equivalent = %s", decision)
	}
	if decision, _ := EvaluateParetoGate(base, ArenaMetrics{P0Recall: 1, OverallRecall: 1, FalsePosRate: 0.01, AvgTokens: 140, AvgLatencyMs: 80}, policy); decision != DecisionTradeoffReview {
		t.Fatalf("tradeoff = %s", decision)
	}
}

func TestShadowFixtureSeparatesPatch(t *testing.T) {
	root := fixturesRoot()
	if root == "" {
		t.Fatal("missing arena fixtures")
	}
	fx, err := LoadFixture(filepath.Join(root, "go-sqli-001"))
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := Replay(context.Background(), fx)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.TP != 1 || receipt.FN != 0 || receipt.FP != 0 {
		t.Fatalf("tp=%d fn=%d fp=%d vulnerable=%+v patched=%+v", receipt.TP, receipt.FN, receipt.FP, receipt.Alerts, receipt.Patched)
	}
}

func TestContainerAndBundleBoundaries(t *testing.T) {
	if _, err := ContainerArgs(Isolation{NetworkMode: "bridge", ReadOnly: true}, "snap"); err == nil {
		t.Fatal("networked container was allowed")
	}
	args, err := ContainerArgs(Isolation{NetworkMode: "none", ReadOnly: true, MemoryMB: 256}, "snap")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "--network none") {
		t.Fatalf("args = %v", args)
	}
	root := t.TempDir()
	if err := WriteBundle(root, "arena/fixtures/go-sqli-001/manifest.yaml", []byte("x")); err == nil {
		t.Fatal("fixture truth was writable")
	}
	if err := WriteBundle(root, "rules/semgrep/CL005.yaml", []byte("rules: []\n")); err != nil {
		t.Fatal(err)
	}
}

func TestSealKeepsThePolicyGate(t *testing.T) {
	if err := Seal(); err != nil {
		t.Fatal(err)
	}
}

func openTest(t *testing.T) *Library {
	t.Helper()
	lib, err := Open(t.TempDir() + "/library.json")
	if err != nil {
		t.Fatal(err)
	}
	return lib
}

func sampleResult() *model.Result {
	return &model.Result{
		Engagement: model.Engagement{ID: "eng_test", Status: "completed", Target: `C:\secret\app`},
		Findings: []model.Finding{{
			RuleID: "CL005", Title: "SQL 查询由动态字符串构成", Status: "confirmed", Domain: "injection",
			Evidence: "password=supersecret http://tenant.example/admin",
		}},
		Verdicts: []model.Verdict{{RuleID: "CL005", Status: "rejected"}},
		Stats:    model.Stats{Hypotheses: 4, DurationMS: 30},
	}
}
