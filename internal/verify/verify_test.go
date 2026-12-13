package verify

import (
	"testing"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

func testProgram(arg facts.Arg) *facts.Program {
	return &facts.Program{
		Funcs: []facts.Func{{ID: "f1", Name: "handler", Pkg: "main", File: "main.go", Line: 1, Handler: true, Reachable: true}},
		Calls: []facts.Call{{
			FuncID: "f1", File: "main.go", Line: 10, Sel: "Query", PkgPath: "database/sql",
			Category: "sql", Args: []facts.Arg{arg},
		}},
	}
}

func TestSanitizedTaintIsRejected(t *testing.T) {
	p := testProgram(facts.Arg{Index: 0, Kind: "concat", Tainted: true, Sanitized: true, Sanitizer: "strconv"})
	h := model.Hypothesis{RuleID: "CL005", Kind: "taint", File: "main.go", Line: 10, Sink: "Query", FuncID: "f1", ArgIndexes: []int{0}}
	v := Verify(p, h)
	if v.Status != "rejected" || !v.Sanitized {
		t.Fatalf("数值解析后的污点应被驳回: %+v", v)
	}
}

func TestUncoveredTaintIsConfirmed(t *testing.T) {
	p := testProgram(facts.Arg{Index: 0, Kind: "ident", Tainted: true, Idents: []string{"id"}})
	h := model.Hypothesis{RuleID: "CL005", Kind: "taint", File: "main.go", Line: 10, Sink: "Query", FuncID: "f1", ArgIndexes: []int{0}}
	v := Verify(p, h)
	if v.Status != "confirmed" || v.Confidence != "high" {
		t.Fatalf("可达的污点参数应确认: %+v", v)
	}
	p = testProgram(facts.Arg{Index: 0, Kind: "ident", Tainted: true, Idents: []string{"id"}, SourceKind: "http"})
	v = Verify(p, h)
	if !v.ExternalEntry || v.SourceKind != "http" {
		t.Fatalf("HTTP 来源应标记为外部入口: %+v", v)
	}
}

func TestHeuristicNeverConfirmed(t *testing.T) {
	p := testProgram(facts.Arg{Index: 0, Kind: "ident", Tainted: true, Idents: []string{"q"}})
	h := model.Hypothesis{RuleID: "CL014", Kind: "heuristic", File: "main.go", Line: 10, Sink: "Query", FuncID: "f1", ArgIndexes: []int{0}}
	v := Verify(p, h)
	if v.Status == "confirmed" {
		t.Fatalf("启发式规则不能单独确认: %+v", v)
	}
}

func TestExternalStaysLikely(t *testing.T) {
	v := Verify(&facts.Program{}, model.Hypothesis{RuleID: "EXT-G101", Kind: "external"})
	if v.Status != "likely" {
		t.Fatalf("外部告警只能是待复核: %+v", v)
	}
}
