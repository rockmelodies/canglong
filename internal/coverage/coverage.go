// Package coverage 把代码里的汇点面、假设和裁决对账，形成按领域目标
// 聚合的覆盖账本。没有覆盖证据的类别会留下缺口，不能当作干净。
package coverage

import (
	"fmt"
	"sort"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/rules"
)

// domainCategories 是一个安全域需要交代的汇点类别。类别越细，
// “没有发现问题”和“根本没有检查”之间的区别就越清楚。
var domainCategories = map[string][]string{
	"injection": {"sql", "orm", "command", "template", "xss", "deserialization"},
	"exposure":  {"perm", "auth", "cookie"},
	"path":      {"file", "archive"},
	"network":   {"http-client", "redirect", "server", "cors"},
	"crypto":    {"hash", "cipher", "random", "tls"},
	"secret":    {"secret", "log-leak"},
	"supply":    {"module"},
	"native":    {"bounds", "command", "format"},
	"kernel":    {"copy-user", "alloc", "ioctl", "deserialization", "lifetime"},
	"mobile":    {"ipc", "storage", "network", "webview", "injection", "command", "exposure"},
	"script":    {"command", "sql", "deserialization", "eval", "xss", "file", "xxe"},
}

type counts struct {
	hypotheses int
	confirmed  int
	likely     int
	rejected   int
	blocked    int
}

// Build 汇总覆盖账本。surfaces 来自 facts 层，hypotheses 和 verdicts 来自
// 编排轮次。Uncovered 表示有汇点面但没有生成任何假设，属于真正的检查缺口。
func Build(prog *facts.Program, goals []model.Goal, hyps []model.Hypothesis, verdicts []model.Verdict) []model.Coverage {
	surfaces := map[string]map[string]int{}
	if prog != nil {
		for _, s := range prog.Surfaces {
			if s.Domain == "" || s.Category == "" {
				continue
			}
			if surfaces[s.Domain] == nil {
				surfaces[s.Domain] = map[string]int{}
			}
			surfaces[s.Domain][s.Category]++
		}
		// 依赖清单本身是一个需要交代的面；没有跑 govulncheck 时会留下缺口。
		if prog.Module != "" || len(prog.Requires) > 0 {
			if surfaces["supply"] == nil {
				surfaces["supply"] = map[string]int{}
			}
			surfaces["supply"]["module"] = 1
		}
	}

	verdictByHyp := map[string]model.Verdict{}
	for _, v := range verdicts {
		verdictByHyp[v.HypothesisID] = v
	}
	byGoal := map[string]map[string]*counts{}
	for _, h := range hyps {
		if h.GoalID == "" {
			continue
		}
		category := h.Category
		if category == "" {
			category = rules.Category(h.RuleID)
		}
		if category == "" {
			continue
		}
		if byGoal[h.GoalID] == nil {
			byGoal[h.GoalID] = map[string]*counts{}
		}
		c := byGoal[h.GoalID][category]
		if c == nil {
			c = &counts{}
			byGoal[h.GoalID][category] = c
		}
		c.hypotheses++
		switch verdictByHyp[h.ID].Status {
		case "confirmed":
			c.confirmed++
		case "likely":
			c.likely++
		case "rejected":
			c.rejected++
		case "blocked":
			c.blocked++
		}
	}

	out := make([]model.Coverage, 0, len(goals))
	for _, g := range goals {
		cov := model.Coverage{GoalID: g.ID, Domain: g.Domain}
		seen := map[string]bool{}
		categories := append([]string(nil), domainCategories[g.Domain]...)
		var extra []string
		for cat := range byGoal[g.ID] {
			found := false
			for _, known := range categories {
				if known == cat {
					found = true
					break
				}
			}
			if !found {
				extra = append(extra, cat)
			}
		}
		sort.Strings(extra)
		categories = append(categories, extra...)

		for _, cat := range categories {
			if seen[cat] {
				continue
			}
			seen[cat] = true
			sc := model.SinkCoverage{Category: cat, Surfaces: surfaces[g.Domain][cat]}
			if c := byGoal[g.ID][cat]; c != nil {
				sc.Hypotheses = c.hypotheses
				sc.Confirmed = c.confirmed
				sc.Likely = c.likely
				sc.Rejected = c.rejected
				if c.blocked > 0 {
					cov.Gaps = append(cov.Gaps, fmt.Sprintf("%s: %d 条假设无法复核", cat, c.blocked))
				}
			}
			if sc.Surfaces > sc.Hypotheses {
				sc.Uncovered = sc.Surfaces - sc.Hypotheses
				cov.Gaps = append(cov.Gaps, fmt.Sprintf("%s: %d 个汇点没有生成假设", cat, sc.Uncovered))
			}
			cov.Categories = append(cov.Categories, sc)
			cov.Surfaces += sc.Surfaces
			cov.Hypotheses += sc.Hypotheses
			cov.Uncovered += sc.Uncovered
		}
		cov.Complete = len(cov.Gaps) == 0
		out = append(out, cov)
	}
	return out
}
