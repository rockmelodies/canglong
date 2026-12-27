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
	score := Score(res)
	fmt.Fprintf(&b, "# %s 审计报告\n\n", version.Product)
	fmt.Fprintf(&b, "- 任务：%s\n- 目标：`%s`\n- 状态：%s\n- 阶段：%s\n- 安全评分：%d / 100（等级 %s）\n\n", e.Name, e.Target, e.Status, e.Stage, score, Grade(score))
	fmt.Fprintf(&b, "## 方法\n\n")
	b.WriteString("事实来自 Go 语法树、包内与跨函数污点传播、清理函数识别和入口可达性，不依赖模型自由发挥。规则只产生假设。编排按轮次推进，覆盖账本把汇点面和假设对账，没有检查过的类别不会被写成干净。验证器重新检查常量参数、清理函数、污点和可达性之后，假设才可能成为发现。高影响发现在签收前不会进入下一步。模型复核只补充意见，不改变裁决。本报告不包含利用步骤。\n\n")
	s := res.Stats
	fmt.Fprintf(&b, "## 验证摘要\n\n")
	fmt.Fprintf(&b, "| 指标 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 扫描文件 | %d |\n| 函数 | %d |\n| 调用点 | %d |\n", res.Summary.Files, res.Summary.Funcs, res.Summary.Calls)
	fmt.Fprintf(&b, "| 假设 | %d |\n| 确认 | %d |\n| 待复核 | %d |\n| 驳回 | %d |\n| 阻断 | %d |\n", s.Hypotheses, s.Confirmed, s.Likely, s.Rejected, s.Blocked)
	fmt.Fprintf(&b, "| 编排轮次 | %d |\n| 未覆盖汇点面 | %d |\n| 模型复核 | %d |\n", s.Rounds, s.Uncovered, s.Advised)
	fmt.Fprintf(&b, "| 精确率 | %.1f%% |\n| 耗时 | %d ms |\n\n", s.Precision*100, s.DurationMS)
	b.WriteString("精确率 = 确认 / (确认 + 驳回)。驳回表示验证器判定数据流条件不可满足。\n\n")

	if len(res.Rounds) > 0 {
		b.WriteString("## 编排轮次\n\n")
		b.WriteString("| 轮次 | 目标 | 新假设 | 确认 | 待复核 | 驳回 | 备注 |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, r := range res.Rounds {
			note := strings.Join(r.Notes, "；")
			if note == "" {
				note = "—"
			}
			fmt.Fprintf(&b, "| %d | %s | %d | %d | %d | %d | %s |\n", r.Index, strings.Join(r.Goals, ", "), r.New, r.Confirmed, r.Likely, r.Rejected, note)
		}
		b.WriteString("\n第一轮只跑高信号规则，后续轮次展开 ORM、模板等启发式规则。某一轮没有新假设时提前收口，避免重复轮询。\n\n")
	}

	if len(res.Coverage) > 0 {
		b.WriteString("## 覆盖账本\n\n")
		b.WriteString("| 领域 | 汇点类别 | 汇点面 | 假设 | 确认 | 待复核 | 驳回 | 未覆盖 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range res.Coverage {
			for _, cat := range c.Categories {
				fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %d |\n", c.Domain, cat.Category, cat.Surfaces, cat.Hypotheses, cat.Confirmed, cat.Likely, cat.Rejected, cat.Uncovered)
			}
		}
		var gaps []string
		for _, c := range res.Coverage {
			if !c.Complete {
				gaps = append(gaps, c.Domain+"："+strings.Join(c.Gaps, "；"))
			}
		}
		if len(gaps) > 0 {
			b.WriteString("\n仍有缺口，不能把对应领域视为干净：\n\n")
			for _, g := range gaps {
				fmt.Fprintf(&b, "- %s\n", g)
			}
		}
		b.WriteString("\n")
	}
	if len(res.TacticalCards) > 0 {
		b.WriteString("## 战术卡\n\n")
		for _, card := range res.TacticalCards {
			fmt.Fprintf(&b, "### %s\n\n", card.Name)
			if card.Description != "" {
				fmt.Fprintf(&b, "%s\n\n", card.Description)
			}
			if len(card.FalsifyChecks) > 0 {
				b.WriteString("证伪检查：\n\n")
				for _, item := range card.FalsifyChecks {
					fmt.Fprintf(&b, "- %s\n", item)
				}
				b.WriteString("\n")
			}
			if len(card.OracleCriteria) > 0 {
				b.WriteString("验证标准：\n\n")
				for _, item := range card.OracleCriteria {
					fmt.Fprintf(&b, "- %s\n", item)
				}
				b.WriteString("\n")
			}
			if card.Remediation != "" {
				fmt.Fprintf(&b, "修复方向：%s\n\n", card.Remediation)
			}
		}
	}

	b.WriteString("## 已确认与待复核\n\n")
	if len(res.Findings) == 0 {
		b.WriteString("没有升级为发现的假设。\n\n")
	}
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "### %s %s\n\n", sevLabel(f.Severity), f.Title)
		fmt.Fprintf(&b, "- 状态：%s\n- 规则：%s\n- CWE：%s\n- 位置：`%s:%d` `%s`\n- 可达：%t\n", statusLabel(f.Status), f.RuleID, f.CWE, f.File, f.Line, f.Function, f.Reachable)
		cvss := cvssFor(f)
		epss := epssFor(f)
		if cvss.Score > 0 || cvss.Vector != "" {
			fmt.Fprintf(&b, "- CVSS %.1f：`%s`\n", cvss.Score, cvss.Vector)
		}
		fmt.Fprintf(&b, "- EPSS 概率 %.2f%% / 分位 %.1f%%（%s，离线估计）\n", epss.Score*100, epss.Percentile*100, epss.Source)
		if f.Source != "" {
			fmt.Fprintf(&b, "- 假设来源：%s\n", f.Source)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- 证据：`%s`\n", f.Evidence)
		}
		if len(f.Trace) > 0 {
			fmt.Fprintf(&b, "- 裁决：%s\n", strings.Join(f.Trace, "；"))
		}
		if f.Advisory != nil {
			fmt.Fprintf(&b, "- 模型复核：%s / %s（不改变裁决）\n", f.Advisory.Verdict, f.Advisory.Priority)
			fmt.Fprintf(&b, "- 复核意见：%s\n", f.Advisory.Rationale)
		}
		fmt.Fprintf(&b, "- 修复：%s\n\n", f.Remediation)
		if f.Narrative != "" {
			fmt.Fprintf(&b, "- 修复叙述：%s\n\n", f.Narrative)
		}
		if len(f.Reproduction) > 0 {
			b.WriteString("#### 复现过程\n\n")
			for _, step := range f.Reproduction {
				fmt.Fprintf(&b, "1. %s\n", step)
			}
			b.WriteString("\n")
		}
		if f.PoC != nil {
			if f.PoC.Script != "" {
				fmt.Fprintf(&b, "#### 复现 PoC（%s）\n\n```python\n%s\n```\n\n", f.PoC.Engine, f.PoC.Script)
			}
			if f.PoC.Status != "" || f.PoC.Target != "" {
				verify := "未验证"
				if f.PoC.Verified {
					verify = "已验证"
				} else if f.PoC.Status == "failed" {
					verify = "验证失败"
				}
				fmt.Fprintf(&b, "**验证状态**：%s（%s）", verify, f.PoC.Status)
				if f.PoC.Target != "" {
					fmt.Fprintf(&b, "，目标 `%s`", f.PoC.Target)
				}
				b.WriteString("\n\n")
			}
			if f.PoC.Output != "" {
				fmt.Fprintf(&b, "**验证输出**：\n\n```\n%s\n```\n\n", f.PoC.Output)
			}
			if f.PoC.Screenshot != "" {
				fmt.Fprintf(&b, "**复现截图**：`%s`\n\n", f.PoC.Screenshot)
			}
			if f.PoC.Pcap != "" {
				fmt.Fprintf(&b, "#### 验证抓包（pcap）\n\n```\n%s\n```\n\n", f.PoC.Pcap)
			}
			if len(f.PoC.Suricata) > 0 {
				b.WriteString("#### Suricata 检测规则\n\n```suricata\n")
				for _, r := range f.PoC.Suricata {
					fmt.Fprintf(&b, "%s\n", r)
				}
				b.WriteString("```\n\n")
			}
		}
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
