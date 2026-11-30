package auth

import (
	"path/filepath"
	"testing"
)

func TestLoginAndLastAdmin(t *testing.T) {
	dir := t.TempDir()
	d, err := Open(filepath.Join(dir, "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	created, password, err := d.Bootstrap("auditor-pass")
	if err != nil || !created || password != "" {
		t.Fatalf("bootstrap created=%v password=%q err=%v", created, password, err)
	}
	token, p, err := d.Login("admin", "auditor-pass")
	if err != nil || token == "" || p.Role != RoleAdmin {
		t.Fatal(err)
	}
	if _, _, err := d.Login("admin", "wrong-password"); err == nil {
		t.Fatal("错误口令不应登录")
	}
	if _, err := d.Create(UserInput{
		Username: "alice", DisplayName: "爱丽丝", Password: "alice-pass",
		Role: RoleReviewer, Team: "red", Clearance: ClearanceStandard, Scopes: []string{`F:\allowed`},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Update(p.ID, UserInput{DisplayName: "管理员", Role: RoleViewer, Clearance: ClearanceStandard, Disabled: true}, false); err == nil {
		t.Fatal("不能停用最后一名管理员")
	}
}

func TestABAC(t *testing.T) {
	reviewer := Principal{
		ID: "u1", Role: RoleReviewer, Team: "blue", Clearance: ClearanceStandard,
		Permissions: permissions(RoleReviewer), Scopes: []string{filepath.Join("F:", "src")},
	}
	if err := Allow(reviewer, Request{Permission: PermEngagementCreate}); err == nil {
		t.Fatal("复核员不能发起审计")
	}
	if err := Allow(reviewer, Request{Permission: PermEngagementRead, Target: filepath.Join("F:", "other")}); err == nil {
		t.Fatal("路径范围应拒绝")
	}
	if err := Allow(reviewer, Request{Permission: PermEngagementRead, Target: filepath.Join("F:", "src", "app"), Team: "red", OwnerID: "other"}); err == nil {
		t.Fatal("团队隔离应拒绝")
	}
	target := filepath.Join("F:", "src", "app")
	if err := Allow(reviewer, Request{Permission: PermEngagementRead, Target: target, Team: "blue"}); err != nil {
		t.Fatal(err)
	}
	if err := Allow(reviewer, Request{Permission: PermApprovalDecide, Target: target, Team: "blue", Severity: "high"}); err == nil {
		t.Fatal("标准许可不能签收高危")
	}
	reviewer.Clearance = ClearanceElevated
	if err := Allow(reviewer, Request{Permission: PermApprovalDecide, Target: target, Team: "blue", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	if err := Allow(reviewer, Request{Permission: PermApprovalDecide, Target: target, Team: "blue", Severity: "critical"}); err == nil {
		t.Fatal("提升许可不能签收严重")
	}
	auditor := Principal{
		ID: "u2", Role: RoleAuditor, Team: "blue", Clearance: ClearanceStandard,
		Permissions: permissions(RoleAuditor),
	}
	if err := Allow(auditor, Request{Permission: PermCampaignRun, OwnerID: "u9", Team: "red"}); err == nil {
		t.Fatal("不能推进其他团队的步骤")
	}
	if err := Allow(auditor, Request{Permission: PermCampaignRun, OwnerID: "u2", Team: "red"}); err != nil {
		t.Fatal(err)
	}
}
