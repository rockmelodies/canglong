package evolution

import "errors"

// Case 是一条不会运行被测程序的回归夹具。它只描述验证器已经使用的判定条件。
type Case struct {
	ID        string
	RuleID    string
	ConstArg  bool
	Tainted   bool
	Reachable bool
	Sanitized bool
	Want      string // confirmed, rejected, likely
}

// DefaultCases 覆盖高信号规则的确认、常量驳回、清理驳回和不可达降级。
// 启发式规则只期望待复核，确认它会被当成误报。
func DefaultCases() []Case {
	rules := []string{"CL001", "CL005", "CL006", "CL007", "CL008", "CL011"}
	var out []Case
	for _, id := range rules {
		out = append(out,
			Case{ID: id + "-hit", RuleID: id, Tainted: true, Reachable: true, Want: "confirmed"},
			Case{ID: id + "-const", RuleID: id, ConstArg: true, Tainted: true, Reachable: true, Want: "rejected"},
			Case{ID: id + "-clean", RuleID: id, Tainted: true, Reachable: true, Sanitized: true, Want: "rejected"},
			Case{ID: id + "-dead", RuleID: id, Tainted: true, Reachable: false, Want: "likely"},
		)
	}
	out = append(out, Case{ID: "orm-hit", RuleID: "CL014", Tainted: true, Reachable: true, Want: "likely"})
	return out
}

// Predict 按资产自己的谓词给出裁决。它不执行代码，也不连接外部目标。
func Predict(a Asset, c Case) string {
	if a.RuleID != c.RuleID || a.Kind == KindAnti {
		return ""
	}
	switch a.Predicate {
	case PredAlways:
		return "confirmed"
	case PredNever:
		return "rejected"
	default:
		if c.ConstArg || c.Sanitized || !c.Tainted || !c.Reachable || a.Heuristic {
			if c.ConstArg || c.Sanitized {
				return "rejected"
			}
			return "likely"
		}
		return "confirmed"
	}
}

// Evaluate 计算一张资产在夹具上的召回、误报、文本成本和误报次数。
func Evaluate(a Asset, cases []Case) ParetoScore {
	var wantConfirm, gotConfirm, wantNeg, falseConfirm int
	matched := false
	for _, c := range cases {
		if c.RuleID != a.RuleID {
			continue
		}
		matched = true
		if a.Kind == KindAnti {
			continue
		}
		got := Predict(a, c)
		switch c.Want {
		case "confirmed":
			wantConfirm++
			if got == "confirmed" {
				gotConfirm++
			}
		default:
			wantNeg++
			if got == "confirmed" {
				falseConfirm++
			}
		}
	}
	score := ParetoScore{AvgTokensPerHit: tokenCost(a), NoiseEvents: falseConfirm}
	if !matched {
		return score
	}
	if a.Kind == KindAnti {
		score.RecallRate = 1
		return score
	}
	if wantConfirm == 0 {
		if a.Heuristic {
			score.RecallRate = 1
		}
	} else {
		score.RecallRate = float64(gotConfirm) / float64(wantConfirm)
	}
	if wantNeg > 0 {
		score.FalsePosRate = float64(falseConfirm) / float64(wantNeg)
	}
	return score
}

func tokenCost(a Asset) int {
	switch a.Kind {
	case KindChecker:
		return 0
	case KindAnti:
		return 12
	default:
		return 48
	}
}

// NoRegression 用帕累托硬底线拒绝漏报和超标误报。打平的候选同样不晋升。
func NoRegression(candidate, baseline ParetoScore) error {
	decision, err := EvaluateParetoGate(metricsFromScore(baseline), metricsFromScore(candidate), DefaultPolicy())
	if decision == DecisionReject {
		if err == nil {
			return errors.New("候选与基线相当或更差，拒绝晋升")
		}
		return err
	}
	return nil
}

func metricsFromScore(score ParetoScore) ArenaMetrics {
	return ArenaMetrics{
		P0Recall: score.RecallRate, OverallRecall: score.RecallRate,
		FalsePosRate: score.FalsePosRate, AvgTokens: float64(score.AvgTokensPerHit),
	}
}

// IsParetoBetter 要求先通过防退化门禁，再在召回、误报、文本成本或噪音上至少有一项更好。
func IsParetoBetter(candidate, baseline ParetoScore) bool {
	if NoRegression(candidate, baseline) != nil {
		return false
	}
	return candidate.RecallRate > baseline.RecallRate ||
		candidate.FalsePosRate < baseline.FalsePosRate ||
		candidate.AvgTokensPerHit < baseline.AvgTokensPerHit ||
		candidate.NoiseEvents < baseline.NoiseEvents
}
