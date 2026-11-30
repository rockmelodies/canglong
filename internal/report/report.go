package report

import (
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/version"
)

func Markdown(res *model.Result) string {
	var b strings.Builder
	e := res.Engagement
	fmt.Fprintf(&b, "# %s 审计报告\n\n", version.Product)
	fmt.Fprintf(&b, "- 任务：%s\n- 目标：`%s`\n- 状态：%s\n- 阶段：%s\n\n", e.Name, e.Target, e.Status, e.Stage)
	fmt.Fprintf(&b, "## 方法\n\n")
	b.WriteString("事实来自 Go 语法树、包内污点传播和入口可达性，不依赖模型自由发挥。规则只产生假设。验证器重新检查常量参数、污点和可达性之后，假设才可能成为发现。高影响发现在签收前不会进入下一步。本报告不包含利用步骤。\n\n")
	s := res.Stats
	fmt.Fprintf(&b, "## 验证摘要\n\n")
	fmt.Fprintf(&b, "| 指标 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 扫描文件 | %d |\n| 函数 | %d |\n| 调用点 | %d |\n", res.Summary.Files, res.Summary.Funcs, res.Summary.Calls)
	fmt.Fprintf(&b, "| 假设 | %d |\n| 确认 | %d |\n| 待复核 | %d |\n| 驳回 | %d |\n| 阻断 | %d |\n", s.Hypotheses, s.Confirmed, s.Likely, s.Rejected, s.Blocked)
	fmt.Fprintf(&b, "| 精确率 | %.1f%% |\n| 耗时 | %d ms |\n\n", s.Precision*100, s.DurationMS)
	b.WriteString("精确率 = 确认 / (确认 + 驳回)。驳回表示验证器判定数据流条件不可满足。\n\n")
	b.WriteString("## 已确认与待复核\n\n")
	if len(res.Findings) == 0 {
		b.WriteString("没有升级为发现的假设。\n\n")
	}
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "### %s %s\n\n", sevLabel(f.Severity), f.Title)
		fmt.Fprintf(&b, "- 状态：%s\n- 规则：%s\n- CWE：%s\n- 位置：`%s:%d` `%s`\n- 可达：%t\n", statusLabel(f.Status), f.RuleID, f.CWE, f.File, f.Line, f.Function, f.Reachable)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- 证据：`%s`\n", f.Evidence)
		}
		if len(f.Trace) > 0 {
			fmt.Fprintf(&b, "- 裁决：%s\n", strings.Join(f.Trace, "；"))
		}
		fmt.Fprintf(&b, "- 修复：%s\n\n", f.Remediation)
	}
	if len(res.Approvals) > 0 {
		b.WriteString("## 审批门\n\n")
		for _, a := range res.Approvals {
			fmt.Fprintf(&b, "- [%s] %s（%s）%s\n", a.Status, a.Title, a.Severity, a.Reason)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func sevLabel(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	default:
		return "信息"
	}
}

func statusLabel(s string) string {
	switch s {
	case "confirmed":
		return "已确认"
	case "needs-review":
		return "待复核"
	default:
		return s
	}
}
