package redteam

import (
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func TestPolicyRejectsExploitKinds(t *testing.T) {
	for _, kind := range []string{"exploit", "payload", "shell", "credential-dump", "webshell", "c2", "destructive", "lateral"} {
		if err := Allow(kind); err == nil {
			t.Fatalf("%s 应被拒绝", kind)
		}
	}
	for _, kind := range []string{"evidence", "impact", "remediate", "signoff"} {
		if err := Allow(kind); err != nil {
			t.Fatalf("%s 应被允许: %v", kind, err)
		}
	}
}

func TestSignoffWaitsForApproval(t *testing.T) {
	f := model.Finding{
		ID: "f1", RuleID: "CL006", Title: "命令执行", Severity: "critical",
		Status: "confirmed", Function: "run", File: "main.go", Reachable: true,
		Remediation: "不要把外部输入传给 shell。", Trace: []string{"参数带污点"},
	}
	camp, approvals := Build([]model.Finding{f})
	if len(approvals) != 1 || approvals[0].Status != "pending" {
		t.Fatalf("审批 = %+v", approvals)
	}
	if approvals[0].Kind != "signoff" || approvals[0].Location != "main.go:0" {
		t.Fatalf("signoff metadata = %+v", approvals[0])
	}
	res := &model.Result{Findings: []model.Finding{f}, Approvals: approvals, Campaign: camp}
	var signoff string
	for _, step := range camp.Steps {
		if step.Kind == "signoff" {
			signoff = step.ID
		}
		if err := Allow(step.Kind); err != nil {
			t.Fatal(err)
		}
	}
	if err := Advance(res, signoff); err == nil {
		t.Fatal("未签收时不应完成")
	}
	res.Approvals[0].Status = "approved"
	res.Approvals[0].Comment = "同意记录，不执行"
	if err := Advance(res, signoff); err != nil {
		t.Fatal(err)
	}
}

func TestExecutionApprovalRequiresMCPBinding(t *testing.T) {
	f := model.Finding{ID: "f1", RuleID: "CL006", Title: "命令执行", Severity: "high", Status: "confirmed", File: "main.go"}
	_, approvals := BuildWithOptions([]model.Finding{f}, true)
	if len(approvals) != 2 {
		t.Fatalf("approvals=%+v", approvals)
	}
	var signoff, execution bool
	for _, a := range approvals {
		if a.Kind == "signoff" {
			signoff = true
		}
		if a.Kind == "execution" && a.ActionPreview != "" {
			execution = true
		}
	}
	if !signoff || !execution {
		t.Fatalf("approvals=%+v", approvals)
	}
}
