package evolution

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/rules"
)

// Collect 从一次已完成的审计里抽出脱敏轨迹和候选资产。
// 确认发现变成战术卡，驳回裁决变成反模式。原始证据和目标路径不写入正文。
func Collect(res *model.Result) (assets []Asset, traces []Trace, notes []string) {
	if res == nil {
		return nil, nil, nil
	}
	origin := res.Engagement.ID
	steps := res.Stats.Hypotheses
	tokens := int(res.Stats.DurationMS)
	seenTactic := map[string]bool{}
	seenAnti := map[string]bool{}

	for _, f := range res.Findings {
		if f.Status != "confirmed" || f.RuleID == "" {
			traces = append(traces, Trace{
				ID: model.NewID("tr_"), EngagementID: origin, Class: "likely",
				RuleID: f.RuleID, Category: rules.Category(f.RuleID), Steps: steps, Tokens: tokens,
			})
			continue
		}
		if seenTactic[f.RuleID] {
			continue
		}
		seenTactic[f.RuleID] = true
		title := Scrub(f.Title)
		if err := CheckText(title); err != nil {
			notes = append(notes, f.RuleID+" 的标题不能进入知识库")
			traces = append(traces, Trace{ID: model.NewID("tr_"), EngagementID: origin, Class: "blocked", RuleID: f.RuleID, Steps: steps, Tokens: tokens})
			continue
		}
		category := rules.Category(f.RuleID)
		assets = append(assets, newAsset(KindTactic, title, tacticBody(f.RuleID, category), f, origin))
		traces = append(traces, Trace{
			ID: model.NewID("tr_"), EngagementID: origin, Class: "confirmed",
			RuleID: f.RuleID, Category: category, Steps: steps, Tokens: tokens,
		})
	}

	for _, v := range res.Verdicts {
		if v.Status != "rejected" || v.RuleID == "" || seenAnti[v.RuleID] {
			continue
		}
		seenAnti[v.RuleID] = true
		category := rules.Category(v.RuleID)
		assets = append(assets, Asset{
			ID: model.NewID("evo_"), Kind: KindAnti, Stage: StageDraftSkill,
			Title: "反模式 " + v.RuleID, Body: antiBody(v.RuleID, category),
			RuleID: v.RuleID, Category: category, Predicate: PredVerifier,
			Heuristic: heuristic(v.RuleID), Fingerprint: fingerprint(KindAnti, v.RuleID, PredVerifier),
			Origin: origin, CreatedAt: model.Now(), UpdatedAt: model.Now(),
		})
		traces = append(traces, Trace{
			ID: model.NewID("tr_"), EngagementID: origin, Class: "rejected",
			RuleID: v.RuleID, Category: category, Steps: steps, Tokens: tokens,
		})
	}

	for _, g := range res.Goals {
		if g.Status != "exhausted" {
			continue
		}
		traces = append(traces, Trace{
			ID: model.NewID("tr_"), EngagementID: origin, Class: "stalled",
			Steps: steps, Tokens: tokens,
		})
		notes = append(notes, "目标 "+g.Title+" 仍有缺口，未写成已覆盖")
	}
	return assets, traces, notes
}

func newAsset(kind, title, body string, f model.Finding, origin string) Asset {
	pred := PredVerifier
	return Asset{
		ID: model.NewID("evo_"), Kind: kind, Title: title, Body: body, Stage: StageDraftSkill,
		RuleID: f.RuleID, Category: rules.Category(f.RuleID), Domain: f.Domain,
		Predicate: pred, Heuristic: heuristic(f.RuleID),
		Fingerprint: fingerprint(kind, f.RuleID, pred),
		Origin:      origin, CreatedAt: model.Now(), UpdatedAt: model.Now(),
	}
}

func tacticBody(ruleID, category string) string {
	return fmt.Sprintf("规则 %s（%s）。仅当参数非常量、未经过同类清理、污点成立且入口可达时，验证器才可以确认。常量、清理或不可达保持驳回或待复核。卡片只复述这个判定，不包含目标地址或凭证。", ruleID, emptyAs(category, "未分类"))
}

func antiBody(ruleID, category string) string {
	return fmt.Sprintf("反模式 %s（%s）。验证器已驳回同类调用。后续任务遇到相同规则时，不要把常量参数、已清理参数或不可达函数写成确认。", ruleID, emptyAs(category, "未分类"))
}

func heuristic(ruleID string) bool {
	return ruleID == "CL013" || ruleID == "CL014"
}

func fingerprint(kind, ruleID, predicate string) string {
	sum := sha256.Sum256([]byte(kind + "|" + ruleID + "|" + predicate))
	return hex.EncodeToString(sum[:8])
}

func emptyAs(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
