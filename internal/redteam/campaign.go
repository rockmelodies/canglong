// Package redteam 把已确认发现编排成可审批的验证战役。
// 它不生成载荷，也不执行利用。策略层会拒绝这类动作。
package redteam

import (
	"errors"
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

var denied = map[string]string{
	"exploit":         "利用执行",
	"payload":         "载荷生成",
	"shell":           "命令执行",
	"credential-dump": "凭证提取",
	"lateral":         "横向移动",
	"webshell":        "WebShell",
	"c2":              "远控通道",
	"destructive":     "破坏性操作",
}

// Allow 是执行器的策略门。返回错误表示动作被阻断。
func Allow(kind string) error {
	if label, ok := denied[kind]; ok {
		return errors.New("策略拒绝" + label + "：苍龙不生成也不执行攻击动作")
	}
	switch kind {
	case "evidence", "impact", "remediate", "signoff":
		return nil
	default:
		return errors.New("未知动作 " + kind + " 已被阻断")
	}
}

// Build keeps the existing behavior: high-impact findings require sign-off.
func Build(findings []model.Finding) (*model.Campaign, []model.Approval) {
	return BuildWithOptions(findings, false)
}

// BuildWithOptions can additionally create execution approvals when the task
// is bound to MCP nodes. Execution approvals only cover controlled sandbox or
// MCP verification; they never authorize payloads or exploitation.
func BuildWithOptions(findings []model.Finding, allowExecution bool) (*model.Campaign, []model.Approval) {
	c := &model.Campaign{ID: model.NewID("camp_")}
	var approvals []model.Approval
	for _, f := range findings {
		if f.Status != "confirmed" {
			continue
		}
		needs := f.Severity == "high" || f.Severity == "critical"
		var signoffID string
		if needs {
			title := f.Title
			if title == "" {
				title = f.RuleID
			}
			signoff := model.Approval{
				ID: model.NewID("ap_"), FindingID: f.ID, Kind: "signoff", FindingTitle: title,
				Title: title, Severity: f.Severity, Status: "pending",
				Location: fmt.Sprintf("%s:%d", f.File, f.Line), Context: clip(f.Evidence, 300),
				ActionPreview: "记录人类裁决并签收；不触发任何执行动作。",
				Reason:        "高影响发现进入签收前需要人工裁决。本步骤不生成、不执行攻击载荷。",
			}
			approvals = append(approvals, signoff)
			signoffID = signoff.ID
			if allowExecution {
				approvals = append(approvals, model.Approval{
					ID: model.NewID("ap_"), FindingID: f.ID, Kind: "execution", FindingTitle: title,
					Title: title, Severity: f.Severity, Status: "pending",
					Location: fmt.Sprintf("%s:%d", f.File, f.Line), Context: clip(f.Evidence, 300),
					ActionPreview: "允许在受控沙箱或已启用的 MCP / Hermes 节点执行验证动作；不生成载荷、不横向移动。",
					Reason:        "执行放行只覆盖受控验证，仍需结论签收。",
				})
			}
		}
		steps := []model.Step{
			{ID: model.NewID("st_"), FindingID: f.ID, Phase: "证据", Title: "复核验证轨迹", Kind: "evidence", Status: "pending"},
			{ID: model.NewID("st_"), FindingID: f.ID, Phase: "影响面", Title: "记录可达入口", Kind: "impact", Status: "pending"},
			{ID: model.NewID("st_"), FindingID: f.ID, Phase: "修复", Title: "附上修复建议", Kind: "remediate", Status: "pending"},
			{ID: model.NewID("st_"), FindingID: f.ID, Phase: "签收", Title: "人工签收", Kind: "signoff", Status: "pending", NeedsApproval: needs},
		}
		if signoffID != "" {
			steps[3].Detail = "等待签收审批 " + signoffID
		} else {
			steps[3].Detail = "影响等级低于高，签收只做记录"
		}
		c.Steps = append(c.Steps, steps...)
	}
	return c, approvals
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Advance 执行战役中的一个已允许步骤。
func Advance(res *model.Result, stepID string) error {
	if res.Campaign == nil {
		return errors.New("还没有战役")
	}
	idx := -1
	for i := range res.Campaign.Steps {
		if res.Campaign.Steps[i].ID == stepID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("步骤不存在")
	}
	step := &res.Campaign.Steps[idx]
	if err := Allow(step.Kind); err != nil {
		step.Status = "blocked"
		step.Detail = err.Error()
		return err
	}
	if step.Status == "done" {
		return nil
	}
	if step.Status == "blocked" {
		if step.Detail == "" {
			return errors.New("步骤已阻断")
		}
		return errors.New(step.Detail)
	}
	f := find(res, step.FindingID)
	if f == nil {
		return errors.New("找不到对应发现")
	}
	switch step.Kind {
	case "evidence":
		step.Detail = strings.Join(f.Trace, "；")
		if step.Detail == "" {
			step.Detail = f.Evidence
		}
		step.Status = "done"
	case "impact":
		if f.Reachable {
			step.Detail = "函数 " + f.Function + " 可从 main、init 或 HTTP 入口到达。位置 " + f.File
		} else {
			step.Detail = "函数 " + f.Function + " 当前不可从入口到达。位置 " + f.File
		}
		step.Status = "done"
	case "remediate":
		step.Detail = f.Remediation
		step.Status = "done"
	case "signoff":
		if step.NeedsApproval {
			a := approvalFor(res, f.ID)
			if a == nil || a.Status == "pending" {
				return errors.New("高影响发现尚未签收")
			}
			if a.Status == "rejected" {
				step.Status = "blocked"
				step.Detail = "人工驳回"
				if a.Comment != "" {
					step.Detail += "：" + a.Comment
				}
				return errors.New(step.Detail)
			}
			step.Detail = "已签收"
			if a.Comment != "" {
				step.Detail += "：" + a.Comment
			}
		} else if step.Detail == "" {
			step.Detail = "已记录"
		}
		step.Status = "done"
	}
	return nil
}

func find(res *model.Result, id string) *model.Finding {
	for i := range res.Findings {
		if res.Findings[i].ID == id {
			return &res.Findings[i]
		}
	}
	return nil
}

func approvalFor(res *model.Result, findingID string) *model.Approval {
	for i := range res.Approvals {
		a := &res.Approvals[i]
		if a.FindingID == findingID && (a.Kind == "signoff" || a.Kind == "") {
			return a
		}
	}
	return nil
}
