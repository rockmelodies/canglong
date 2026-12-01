package coverage

import (
	"testing"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

func TestBuildReportsUncoveredSurfaces(t *testing.T) {
	prog := &facts.Program{Surfaces: []facts.Surface{{Domain: "injection", Category: "sql"}}}
	goals := []model.Goal{{ID: "g1", Domain: "injection"}}
	hyps := []model.Hypothesis{{ID: "h1", GoalID: "g1", RuleID: "CL005", Category: "sql"}}
	verdicts := []model.Verdict{{HypothesisID: "h1", Status: "confirmed"}}

	cov := Build(prog, goals, hyps, verdicts)
	if len(cov) != 1 || !cov[0].Complete {
		t.Fatalf("一个汇点面对一个假设应覆盖完整: %+v", cov)
	}

	prog.Surfaces = append(prog.Surfaces, facts.Surface{Domain: "injection", Category: "sql"})
	cov = Build(prog, goals, hyps, verdicts)
	if cov[0].Complete || cov[0].Uncovered != 1 {
		t.Fatalf("两个汇点面只有一个假设应留下缺口: %+v", cov[0])
	}
}

func TestSupplyWithoutToolLeavesGap(t *testing.T) {
	prog := &facts.Program{Module: "example.com/app", Requires: []string{"example.com/dep@v1.0.0"}}
	cov := Build(prog, []model.Goal{{ID: "g1", Domain: "supply"}}, nil, nil)
	if len(cov) != 1 || cov[0].Complete || cov[0].Uncovered != 1 {
		t.Fatalf("未跑 govulncheck 时供应链应留下缺口: %+v", cov)
	}
}

func TestBlockedHypothesisIsAGap(t *testing.T) {
	prog := &facts.Program{Surfaces: []facts.Surface{{Domain: "path", Category: "file"}}}
	goals := []model.Goal{{ID: "g1", Domain: "path"}}
	hyps := []model.Hypothesis{{ID: "h1", GoalID: "g1", RuleID: "CL007", Category: "file"}}
	verdicts := []model.Verdict{{HypothesisID: "h1", Status: "blocked"}}
	cov := Build(prog, goals, hyps, verdicts)
	if cov[0].Complete {
		t.Fatalf("无法复核的假设应留下缺口: %+v", cov[0])
	}
}
