package evolution

import "errors"

// ArenaMetrics 是一组断网夹具上的量化结果。
type ArenaMetrics struct {
	P0Recall      float64 `json:"p0_recall"`
	OverallRecall float64 `json:"overall_recall"`
	FalsePosRate  float64 `json:"false_pos_rate"`
	AvgTokens     float64 `json:"avg_tokens"`
	AvgLatencyMs  float64 `json:"avg_latency_ms"`
	RecallStdDev  float64 `json:"recall_std_dev"`
}

// GatePolicy 是帕累托门禁的阈值。
type GatePolicy struct {
	MaxFPR            float64
	MaxFPRIncrease    float64
	MaxRecallStdDev   float64
	ToleranceEpsilon  float64
	TokenImproveRatio float64
}

// GateDecision 是门禁给出的处置。
type GateDecision string

const (
	DecisionReject         GateDecision = "REJECT"
	DecisionPromotePR      GateDecision = "PROMOTE_PR"
	DecisionTradeoffReview GateDecision = "TRADEOFF_REVIEW"
)

// DefaultPolicy 是当前阶段的门限。P0 召回不允许下降，误报率上限 0.15。
func DefaultPolicy() GatePolicy {
	return GatePolicy{
		MaxFPR:            0.15,
		MaxFPRIncrease:    0.02,
		MaxRecallStdDev:   0.05,
		ToleranceEpsilon:  0.005,
		TokenImproveRatio: 0.10,
	}
}

// EvaluateParetoGate 先执行硬性防退化，再判断候选是否支配基线。
// 打平的候选会被拒绝。只有某一维更好、另一维更差时才交给人工权衡。
func EvaluateParetoGate(base, cand ArenaMetrics, p GatePolicy) (GateDecision, error) {
	if cand.P0Recall+p.ToleranceEpsilon < base.P0Recall {
		return DecisionReject, errors.New("P0 基准出现新的漏报，拒绝晋升")
	}
	if cand.FalsePosRate > p.MaxFPR || (cand.FalsePosRate-base.FalsePosRate) > p.MaxFPRIncrease {
		return DecisionReject, errors.New("负样本误报率超过门限，拒绝晋升")
	}
	if cand.RecallStdDev > p.MaxRecallStdDev {
		return DecisionReject, errors.New("重复评测抖动过大，拒绝晋升")
	}

	eps := p.ToleranceEpsilon
	notWorseRecall := cand.OverallRecall+eps >= base.OverallRecall
	notWorseFPR := cand.FalsePosRate <= base.FalsePosRate+eps
	notWorseTokens := cand.AvgTokens <= base.AvgTokens*(1+eps)
	notWorseLatency := cand.AvgLatencyMs <= base.AvgLatencyMs*(1+eps)
	strictlyBetter := cand.OverallRecall > base.OverallRecall+eps ||
		cand.FalsePosRate < base.FalsePosRate-eps ||
		(base.AvgTokens > 0 && cand.AvgTokens < base.AvgTokens*(1-p.TokenImproveRatio)) ||
		(base.AvgLatencyMs > 0 && cand.AvgLatencyMs < base.AvgLatencyMs*(1-p.TokenImproveRatio))

	if notWorseRecall && notWorseFPR && notWorseTokens && notWorseLatency && strictlyBetter {
		return DecisionPromotePR, nil
	}
	if !strictlyBetter {
		return DecisionReject, errors.New("候选与基线相当或更差，拒绝晋升")
	}
	return DecisionTradeoffReview, nil
}
