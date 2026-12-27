// Package agents 编排规划器、领域执行器、验证器与裁决器。
// 编排按轮次推进：第一轮跑高信号规则，后续轮次展开启发式规则；
// 每一轮都用覆盖账本检查“没发现”和“没检查”的区别。执行器之间用
// goroutine 并行，阶段寿命由 context 预算切断。
package agents

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/canglong/canglong/internal/coverage"
	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/memory"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/poc"
	"github.com/canglong/canglong/internal/reason"
	"github.com/canglong/canglong/internal/redteam"
	"github.com/canglong/canglong/internal/report"
	"github.com/canglong/canglong/internal/rules"
	"github.com/canglong/canglong/internal/semgrep"
	"github.com/canglong/canglong/internal/verify"
)

const defaultMaxRounds = 3

type Request struct {
	ID              string
	Name            string
	Target          string
	Budget          time.Duration
	MaxRounds       int
	IncludeTests    bool
	EnableGosec     bool
	EnableVulncheck bool
	EnableTriage    bool
	DisableExternal bool
	Mode            string
	WorkspaceID     string
	Paths           []string
	Ignore          []string
	Domains         []string
	CWEs            []string
	TacticalPacks   []string
	MCPServerIDs    []string
	LLMProviderID   string
	ChangedOnly     bool
	Languages       []string
	Cards           []model.TacticalCard
	Reasoner        reason.Reasoner
	// VerificationEngine / VerifyTarget 控制复现引擎与验证目标。
	// Capabilities 是全链路能力域选择。
	VerificationEngine string
	VerifyTarget       string
	Capabilities       []string
}

type UpdateFunc func(*model.Result)

func Run(parent context.Context, req Request, onUpdate UpdateFunc) (*model.Result, error) {
	if parent == nil {
		parent = context.Background()
	}
	budget := req.Budget
	if budget <= 0 {
		budget = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()

	maxRounds := req.MaxRounds
	if maxRounds <= 0 {
		maxRounds = defaultMaxRounds
	}
	if maxRounds > 8 {
		maxRounds = 8
	}

	started := time.Now()
	name := req.Name
	if name == "" {
		name = filepath.Base(req.Target)
	}
	id := req.ID
	if id == "" {
		id = model.NewID("eng_")
	}
	res := &model.Result{
		Engagement: model.Engagement{
			ID:        id,
			Name:      name,
			Target:    req.Target,
			Status:    "running",
			Stage:     "extract",
			CreatedAt: model.Now(),
			UpdatedAt: model.Now(),
			Options: model.Options{
				BudgetSeconds:      int(budget.Seconds()),
				MaxRounds:          maxRounds,
				IncludeTests:       req.IncludeTests,
				EnableGosec:        req.EnableGosec,
				EnableVulncheck:    req.EnableVulncheck,
				EnableTriage:       req.EnableTriage,
				Mode:               req.Mode,
				WorkspaceID:        req.WorkspaceID,
				Paths:              req.Paths,
				Ignore:             req.Ignore,
				Domains:            req.Domains,
				CWEs:               req.CWEs,
				TacticalPacks:      req.TacticalPacks,
				MCPServerIDs:       req.MCPServerIDs,
				LLMProviderID:      req.LLMProviderID,
				ChangedOnly:        req.ChangedOnly,
				Languages:          req.Languages,
				TacticalCards:      req.Cards,
				VerificationEngine: req.VerificationEngine,
				VerifyTarget:       req.VerifyTarget,
				Capabilities:       req.Capabilities,
			},
		},
	}
	defer func() {
		if rec := recover(); rec != nil {
			res.Engagement.Status = "failed"
			res.Engagement.Error = fmt.Sprint(rec)
			res.Engagement.UpdatedAt = model.Now()
			publish(res, onUpdate)
		}
	}()
	res.TacticalCards = append([]model.TacticalCard(nil), req.Cards...)
	ctx = reason.WithEngagement(ctx, res.Engagement.ID)
	ctx = reason.WithCards(ctx, req.Cards)

	addEvent(res, "orchestrator", "extract", "stage.start", "开始提取程序事实")
	publish(res, onUpdate)

	prog, err := facts.Extract(ctx, req.Target, facts.Options{IncludeTests: req.IncludeTests, Paths: req.Paths, Ignore: req.Ignore})
	if err != nil {
		return fail(res, err, onUpdate), err
	}
	res.Summary = summarize(prog)
	profile, sniffErr := facts.Sniff(req.Target)
	if sniffErr != nil {
		return fail(res, sniffErr, onUpdate), sniffErr
	}
	var nativeHits []facts.NativeHit
	if profile.HasNative() {
		rep, nerr := facts.ScanNative(ctx, req.Target, facts.Options{Paths: req.Paths, Ignore: req.Ignore})
		if nerr != nil {
			return fail(res, nerr, onUpdate), nerr
		}
		if rep != nil {
			nativeHits = rep.Hits
			res.Summary.Files += rep.Files
			res.Summary.Notes = append(res.Summary.Notes, rep.Notes...)
			if len(rep.OS) > 0 {
				res.Summary.Notes = append(res.Summary.Notes, "系统/内核目标: "+strings.Join(rep.OS, "、"))
			}
			addEvent(res, "extractor", "extract", "native", fmt.Sprintf("C/C++ 文件 %d，系统扫描假设 %d", rep.Files, len(rep.Hits)))
		}
	}
	if profile.HasMobile() {
		rep, nerr := facts.ScanMobile(ctx, req.Target, facts.Options{Paths: req.Paths, Ignore: req.Ignore})
		if nerr != nil {
			return fail(res, nerr, onUpdate), nerr
		}
		if rep != nil {
			nativeHits = append(nativeHits, rep.Hits...)
			res.Summary.Files += rep.Files
			res.Summary.Notes = append(res.Summary.Notes, rep.Notes...)
			if len(rep.OS) > 0 {
				res.Summary.Notes = append(res.Summary.Notes, "移动端目标: "+strings.Join(rep.OS, "、"))
			}
			addEvent(res, "extractor", "extract", "mobile", fmt.Sprintf("移动端文件 %d，扫描假设 %d", rep.Files, len(rep.Hits)))
		}
	}
	if profile.HasScript() {
		rep, nerr := facts.ScanScript(ctx, req.Target, facts.Options{Paths: req.Paths, Ignore: req.Ignore})
		if nerr != nil {
			return fail(res, nerr, onUpdate), nerr
		}
		if rep != nil {
			nativeHits = append(nativeHits, rep.Hits...)
			res.Summary.Files += rep.Files
			res.Summary.Notes = append(res.Summary.Notes, rep.Notes...)
			addEvent(res, "extractor", "extract", "script", fmt.Sprintf("脚本源码 %d 个，扫描假设 %d", rep.Files, len(rep.Hits)))
		}
	}
	if len(prog.Files) == 0 {
		if profile.HasNative() || profile.HasMobile() || profile.HasScript() {
			return runNativeOnly(ctx, req, res, profile, nativeHits, maxRounds, started, onUpdate)
		}
		if !profile.Has("go") {
			if req.DisableExternal || !semgrep.Available() {
				return unsupported(res, profile.Advice(), onUpdate)
			}
			hits, note, serr := semgrep.Run(ctx, req.Target, req.Paths, req.Ignore)
			if serr != nil || semgrepUnavailable(note) {
				msg := profile.Advice()
				if note != "" {
					msg += " " + note
				}
				return unsupported(res, msg, onUpdate)
			}
			return runSemgrepOnly(ctx, req, res, profile, hits, note, maxRounds, started, onUpdate)
		}
		return fail(res, fmt.Errorf("%s", profile.Advice()), onUpdate), fmt.Errorf("%s", profile.Advice())
	}
	addEvent(res, "extractor", "extract", "stage.end", fmt.Sprintf("文件 %d，函数 %d，调用 %d，危险汇点面 %d", res.Summary.Files, res.Summary.Funcs, res.Summary.Calls, len(prog.Surfaces)))
	if ctx.Err() != nil {
		return checkpoint(res, started, onUpdate), nil
	}

	var external []facts.ExternalHit
	if !req.DisableExternal {
		res.Engagement.Stage = "external"
		if req.EnableVulncheck {
			hits, note, _ := facts.Govulncheck(ctx, prog.Root)
			external = append(external, hits...)
			if note != "" {
				res.Summary.Notes = append(res.Summary.Notes, note)
				addEvent(res, "supply", "external", "tool", note)
			} else if len(hits) == 0 {
				addEvent(res, "supply", "external", "tool", "govulncheck 未声明可达的已知漏洞")
			}
			more, extra, _ := facts.NonGoVulncheck(ctx, prog.Root)
			external = append(external, more...)
			if extra != "" {
				res.Summary.Notes = append(res.Summary.Notes, extra)
				addEvent(res, "supply", "external", "tool", extra)
			}
		}
		if req.EnableGosec {
			hits, note, _ := facts.Gosec(ctx, prog.Root)
			external = append(external, hits...)
			if note != "" {
				res.Summary.Notes = append(res.Summary.Notes, note)
				addEvent(res, "supply", "external", "tool", note)
			}
		}
		if semgrep.Available() && hasNonGo(req.Languages) {
			hits, note, _ := semgrep.Run(ctx, req.Target, req.Paths, req.Ignore)
			external = append(external, hits...)
			if note != "" {
				res.Summary.Notes = append(res.Summary.Notes, note)
				addEvent(res, "semgrep", "external", "tool", note)
			}
		} else if hasNonGo(req.Languages) {
			note := "检测到非 Go 语言，但未安装 semgrep，只分析 Go 文件"
			res.Summary.Notes = append(res.Summary.Notes, note)
			addEvent(res, "semgrep", "external", "tool", note)
		}
	}

	res.Engagement.Stage = "plan"
	goals := plan(prog, req.Domains, req.CWEs)
	if len(external) > 0 && !hasDomain(goals, "supply") {
		goals = append(goals, model.Goal{ID: "goal_supply", Domain: "supply", Title: "供应链", Brief: "外部确定性工具给出的依赖与扫描假设", Status: "open"})
	}
	if hasExternalSource(external, "semgrep") && !hasDomain(goals, "semgrep") {
		goals = append(goals, model.Goal{ID: "goal_semgrep", Domain: "semgrep", Title: "多语言外部假设", Brief: "Semgrep 规则命中，只作为待复核假设", Status: "open"})
	}
	goals = appendNativeGoals(goals, nativeHits)
	res.Goals = goals
	addEvent(res, "planner", "plan", "stage.end", fmt.Sprintf("下发 %d 个领域目标，最多 %d 轮编排", len(goals), maxRounds))
	publish(res, onUpdate)

	dag := memory.New()
	factID := "fact_program"
	dag.Add(model.Node{ID: factID, Kind: "fact", Title: fmt.Sprintf("%d 个 Go 文件，%d 个函数，%d 个危险汇点面", res.Summary.Files, res.Summary.Funcs, len(prog.Surfaces)), Status: "confirmed"})
	for _, g := range goals {
		dag.Add(model.Node{ID: g.ID, Kind: "goal", GoalID: g.ID, Title: g.Title, Status: "open", Ref: g.Domain})
		dag.Link(factID, g.ID, "scopes")
	}
	for _, card := range res.TacticalCards {
		id := "kb_" + card.ID
		dag.Add(model.Node{ID: id, Kind: "card", Title: card.Name, Status: "matched", Ref: strings.Join(card.Domains, ",")})
		for _, g := range goals {
			for _, d := range card.Domains {
				if d == g.Domain {
					dag.Link(id, g.ID, "informs")
				}
			}
		}
	}

	var seeds []model.Hypothesis
	for _, hit := range external {
		domain := "supply"
		if hit.Source == "semgrep" {
			domain = "semgrep"
		}
		goalID := "goal_" + domain
		for _, g := range goals {
			if g.Domain == domain {
				goalID = g.ID
				break
			}
		}
		seeds = append(seeds, fromExternal(hit, goalID))
	}
	for _, hit := range nativeHits {
		seeds = append(seeds, fromNative(hit, nativeGoalID(goals, hit.Domain)))
	}

	res.Engagement.Stage = "detect"
	orchestrate(ctx, prog, res, dag, seeds, maxRounds, req.Reasoner, onUpdate)

	res.Engagement.Stage = "verify"
	addEvent(res, "arbiter", "verify", "stage.end", fmt.Sprintf("确认 %d，待复核 %d，驳回 %d，未覆盖 %d", countStatus(res.Verdicts, "confirmed"), countStatus(res.Verdicts, "likely"), countStatus(res.Verdicts, "rejected"), uncovered(res.Coverage)))

	for _, c := range res.Coverage {
		title := "覆盖完整"
		if !c.Complete {
			title = "仍有缺口"
		}
		dag.Add(model.Node{ID: "cov_" + c.GoalID, Kind: "coverage", GoalID: c.GoalID, Title: fmt.Sprintf("%s · 面 %d · 假设 %d · %s", c.Domain, c.Surfaces, c.Hypotheses, title), Status: title, Ref: strings.Join(c.Gaps, "；")})
		dag.Link(c.GoalID, "cov_"+c.GoalID, "covered_by")
	}

	res.Engagement.Stage = "campaign"
	camp, approvals := redteam.BuildWithOptions(res.Findings, len(req.MCPServerIDs) > 0)
	res.Campaign = camp
	res.Approvals = approvals
	for _, a := range approvals {
		goalID := ""
		for _, f := range res.Findings {
			if f.ID == a.FindingID {
				goalID = f.GoalID
				break
			}
		}
		dag.Add(model.Node{ID: a.ID, Kind: "approval", GoalID: goalID, Title: a.Title, Status: a.Status, Ref: a.FindingID})
		dag.Link(a.FindingID, a.ID, "gates")
		addEvent(res, "approval", "campaign", "gate", "待签收 "+a.Title)
	}
	res.Memory = dag.Graph()

	if req.EnableTriage && ctx.Err() == nil {
		reviewFindings(ctx, req.Reasoner, res)
	}
	if req.Reasoner != nil && ctx.Err() == nil {
		annotate(ctx, req.Reasoner, res)
	}
	return complete(res, started, onUpdate), nil
}

func runNativeOnly(ctx context.Context, req Request, res *model.Result, profile facts.Profile, hits []facts.NativeHit, maxRounds int, started time.Time, onUpdate UpdateFunc) (*model.Result, error) {
	res.Summary.Files = profile.CFiles + profile.MobileFiles + profile.JavaFiles + profile.PyFiles + profile.PHPFiles + profile.JSFiles + profile.KotlinFiles
	if res.Summary.Files == 0 {
		res.Summary.Files = 1
	}
	res.Summary.Notes = append(res.Summary.Notes, "C/C++、内核、Android / iOS 与 Java / Python / PHP / JS 目标使用原生结构扫描。高信号模式经重读源码后可以确认，其余保留为待复核。")
	if len(profile.NativeOS) > 0 {
		res.Summary.Notes = append(res.Summary.Notes, "系统/内核/移动端目标: "+strings.Join(profile.NativeOS, "、"))
	}
	res.Goals = appendNativeGoals(nil, hits)
	if len(res.Goals) == 0 {
		if profile.HasMobile() {
			res.Goals = []model.Goal{{ID: "goal_mobile", Domain: "mobile", Title: "Android / iOS", Brief: "移动端组件导出、明文传输、备份与本地存储", Status: "open"}}
		} else if profile.HasScript() {
			res.Goals = []model.Goal{{ID: "goal_script", Domain: "script", Title: "多语言源码", Brief: "Java、Python、PHP 与 JS/TS 的命令执行、注入与反序列化", Status: "open"}}
		} else {
			res.Goals = []model.Goal{{ID: "goal_kernel", Domain: "kernel", Title: "系统与内核", Brief: "用户态 C 与操作系统内核的危险模式", Status: "open"}}
		}
	}
	addEvent(res, "extractor", "extract", "stage.end", fmt.Sprintf("原生源码 %d 个，扫描假设 %d", res.Summary.Files, len(hits)))
	publish(res, onUpdate)

	root := req.Target
	if info, err := os.Stat(req.Target); err == nil && !info.IsDir() {
		root = filepath.Dir(req.Target)
	}
	prog := &facts.Program{Root: root}

	dag := memory.New()
	factID := "fact_program"
	dag.Add(model.Node{ID: factID, Kind: "fact", Title: fmt.Sprintf("C/C++ 源码 %d 个，系统扫描假设 %d", profile.CFiles, len(hits)), Status: "confirmed"})
	for _, g := range res.Goals {
		dag.Add(model.Node{ID: g.ID, Kind: "goal", GoalID: g.ID, Title: g.Title, Status: "open", Ref: g.Domain})
		dag.Link(factID, g.ID, "scopes")
	}
	seeds := make([]model.Hypothesis, 0, len(hits))
	for _, hit := range hits {
		seeds = append(seeds, fromNative(hit, nativeGoalID(res.Goals, hit.Domain)))
	}
	addEvent(res, "planner", "plan", "stage.end", fmt.Sprintf("下发 %d 个系统/内核目标", len(res.Goals)))
	res.Engagement.Stage = "detect"
	orchestrate(ctx, prog, res, dag, seeds, maxRounds, req.Reasoner, onUpdate)
	res.Engagement.Stage = "verify"
	addEvent(res, "arbiter", "verify", "stage.end", fmt.Sprintf("确认 %d，待复核 %d，驳回 %d", countStatus(res.Verdicts, "confirmed"), countStatus(res.Verdicts, "likely"), countStatus(res.Verdicts, "rejected")))
	for _, c := range res.Coverage {
		title := "覆盖完整"
		if !c.Complete {
			title = "仍有缺口"
		}
		dag.Add(model.Node{ID: "cov_" + c.GoalID, Kind: "coverage", GoalID: c.GoalID, Title: fmt.Sprintf("%s · 假设 %d · %s", c.Domain, c.Hypotheses, title), Status: title, Ref: strings.Join(c.Gaps, "；")})
		dag.Link(c.GoalID, "cov_"+c.GoalID, "covered_by")
	}
	res.Engagement.Stage = "campaign"
	camp, approvals := redteam.BuildWithOptions(res.Findings, len(req.MCPServerIDs) > 0)
	res.Campaign = camp
	res.Approvals = approvals
	res.Memory = dag.Graph()
	if req.EnableTriage && ctx.Err() == nil {
		reviewFindings(ctx, req.Reasoner, res)
	}
	if req.Reasoner != nil && ctx.Err() == nil {
		annotate(ctx, req.Reasoner, res)
	}
	return complete(res, started, onUpdate), nil
}

// orchestrate 是多轮编排核心。每一轮只处理仍有缺口的目标，生成新假设、
// 逐条重放验证、更新覆盖账本和目标状态。某一轮没有任何新假设时提前收口，
// 对应 ARTEX 的防重复轮询思路。
func runSemgrepOnly(ctx context.Context, req Request, res *model.Result, profile facts.Profile, hits []facts.ExternalHit, note string, maxRounds int, started time.Time, onUpdate UpdateFunc) (*model.Result, error) {
	total := profile.GoFiles + profile.JavaFiles + profile.PyFiles + profile.PHPFiles + profile.JSFiles
	res.Summary = model.FactSummary{Files: total, Notes: append([]string(nil), res.Summary.Notes...)}
	if note != "" {
		res.Summary.Notes = append(res.Summary.Notes, note)
	}
	res.Summary.Notes = append(res.Summary.Notes, "多语言目标仅使用 Semgrep 外部假设，未经 Go 污点验证。")
	goal := model.Goal{ID: "goal_semgrep", Domain: "semgrep", Title: "多语言外部假设", Brief: "Semgrep 规则命中，只作为待复核假设", Status: "open"}
	res.Goals = []model.Goal{goal}
	addEvent(res, "extractor", "extract", "stage.end", fmt.Sprintf("多语言源码 %d 个，Semgrep 命中 %d", total, len(hits)))
	publish(res, onUpdate)

	dag := memory.New()
	factID := "fact_program"
	dag.Add(model.Node{ID: factID, Kind: "fact", Title: fmt.Sprintf("多语言源码 %d 个，Semgrep 命中 %d", total, len(hits)), Status: "confirmed"})
	dag.Add(model.Node{ID: goal.ID, Kind: "goal", GoalID: goal.ID, Title: goal.Title, Status: "open", Ref: goal.Domain})
	dag.Link(factID, goal.ID, "scopes")
	for _, card := range res.TacticalCards {
		id := "kb_" + card.ID
		dag.Add(model.Node{ID: id, Kind: "card", Title: card.Name, Status: "matched", Ref: strings.Join(card.Domains, ",")})
		for _, d := range card.Domains {
			if d == goal.Domain {
				dag.Link(id, goal.ID, "informs")
			}
		}
	}

	seeds := make([]model.Hypothesis, 0, len(hits))
	for _, hit := range hits {
		seeds = append(seeds, model.Hypothesis{
			GoalID: goal.ID, RuleID: "SEMGREP-" + hit.ID, Domain: "semgrep", Kind: "external",
			Source: "semgrep", Status: "open", Category: "external",
			Title: hit.Title, Severity: hit.Severity, CWE: hit.CWE,
			File: hit.File, Line: hit.Line, Sink: hit.ID, Evidence: hit.Detail, Detail: hit.Detail,
		})
	}
	addEvent(res, "planner", "plan", "stage.end", "下发 1 个多语言目标")
	res.Engagement.Stage = "detect"
	orchestrate(ctx, &facts.Program{}, res, dag, seeds, maxRounds, req.Reasoner, onUpdate)
	res.Engagement.Stage = "verify"
	addEvent(res, "arbiter", "verify", "stage.end", fmt.Sprintf("多语言待复核 %d", countStatus(res.Verdicts, "likely")))
	for _, c := range res.Coverage {
		title := "覆盖完整"
		if !c.Complete {
			title = "仍有缺口"
		}
		dag.Add(model.Node{ID: "cov_" + c.GoalID, Kind: "coverage", GoalID: c.GoalID, Title: fmt.Sprintf("%s · 假设 %d · %s", c.Domain, c.Hypotheses, title), Status: title, Ref: strings.Join(c.Gaps, "；")})
		dag.Link(c.GoalID, "cov_"+c.GoalID, "covered_by")
	}
	res.Engagement.Stage = "campaign"
	camp, approvals := redteam.BuildWithOptions(res.Findings, len(req.MCPServerIDs) > 0)
	res.Campaign = camp
	res.Approvals = approvals
	for _, a := range approvals {
		goalID := ""
		for _, f := range res.Findings {
			if f.ID == a.FindingID {
				goalID = f.GoalID
				break
			}
		}
		dag.Add(model.Node{ID: a.ID, Kind: "approval", GoalID: goalID, Title: a.Title, Status: a.Status, Ref: a.FindingID})
		dag.Link(a.FindingID, a.ID, "gates")
	}
	res.Memory = dag.Graph()
	if req.EnableTriage && ctx.Err() == nil {
		reviewFindings(ctx, req.Reasoner, res)
	}
	if req.Reasoner != nil && ctx.Err() == nil {
		annotate(ctx, req.Reasoner, res)
	}
	return complete(res, started, onUpdate), nil
}

func orchestrate(ctx context.Context, prog *facts.Program, res *model.Result, dag *memory.DAG, seeds []model.Hypothesis, maxRounds int, reviewer reason.Reasoner, onUpdate UpdateFunc) {
	seen := map[string]bool{}
	res.Coverage = coverage.Build(prog, res.Goals, res.Hypotheses, res.Verdicts)
	for round := 1; round <= maxRounds; round++ {
		if ctx.Err() != nil {
			break
		}
		open := openGoals(res.Goals)
		if len(open) == 0 {
			break
		}
		addEvent(res, "planner", "detect", "round.start", fmt.Sprintf("第 %d 轮编排开始，待检查目标 %d 个", round, len(open)))
		publish(res, onUpdate)

		var pending []model.Hypothesis
		if round == 1 {
			for _, h := range seeds {
				fp := hypothesisFingerprint(h)
				if seen[fp] {
					continue
				}
				seen[fp] = true
				h.Fingerprint = fp
				pending = append(pending, h)
			}
		}
		pending = append(pending, detectRound(ctx, prog, res.Goals, open, round, seen)...)
		pending = dedupeExternal(pending)
		sortHypotheses(pending)

		roundNew := map[string]int{}
		roundCounts := map[string]int{}
		for _, h := range pending {
			h.ID = fmt.Sprintf("h_%03d", len(res.Hypotheses)+1)
			h.Round = round
			h.Status = "open"
			if h.Source == "" {
				h.Source = "rule"
			}
			h.Fingerprint = hypothesisFingerprint(h)
			res.Hypotheses = append(res.Hypotheses, h)
			roundNew[h.GoalID]++

			dag.Add(model.Node{ID: h.ID, Kind: "hypothesis", GoalID: h.GoalID, Title: h.Title, Ref: h.RuleID, Status: "open"})
			dag.Link(h.GoalID, h.ID, "assigns")

			v := verify.Verify(prog, h)
			if v.Status == "likely" {
				if refuted, why := refuteLikely(ctx, reviewer, h, v); refuted {
					v.Status = "refuted"
					v.Trace = append(v.Trace, "模型反证: "+why)
				}
			}
			v.ID = fmt.Sprintf("v_%03d", len(res.Verdicts)+1)
			res.Verdicts = append(res.Verdicts, v)
			res.Hypotheses[len(res.Hypotheses)-1].Status = v.Status
			roundCounts[v.Status]++
			dag.Add(model.Node{ID: v.ID, Kind: "verdict", GoalID: h.GoalID, Title: v.Status, Status: v.Status, Ref: h.ID})
			dag.Link(h.ID, v.ID, "verified_by")
			dag.SetStatus(h.ID, v.Status)

			if v.Status != "confirmed" && v.Status != "likely" {
				continue
			}
			f := toFinding(h, v)
			f.Fingerprint = findingFingerprint(f)
			if hasFinding(res.Findings, f.Fingerprint) {
				continue
			}
			f.Round = round
			res.Findings = append(res.Findings, f)
			dag.Add(model.Node{ID: f.ID, Kind: "finding", GoalID: f.GoalID, Title: f.Title, Status: f.Status, Ref: f.RuleID})
			dag.Link(v.ID, f.ID, "promotes")
			if v.Status == "confirmed" {
				addEvent(res, "arbiter", "verify", "finding", f.Severity+" "+f.RuleID+" "+f.Title+" @ "+f.File)
			}
		}
		sortFindings(res.Findings)

		cov := coverage.Build(prog, res.Goals, res.Hypotheses, res.Verdicts)
		res.Coverage = cov
		var notes []string
		for i := range res.Goals {
			g := &res.Goals[i]
			c := coverageFor(cov, g.ID)
			g.Coverage = c
			switch {
			case c != nil && c.Complete:
				if g.Status != "met" {
					g.Status = "met"
					g.Round = round
					addEvent(res, "planner", "detect", "goal.met", fmt.Sprintf("%s 覆盖完整", g.Title))
				}
			case round >= maxRounds:
				if g.Status != "exhausted" {
					g.Status = "exhausted"
					g.Round = round
					note := fmt.Sprintf("%s 仍有缺口：%s", g.Title, gapText(c))
					notes = append(notes, note)
					addEvent(res, "planner", "detect", "goal.exhausted", note)
				}
			default:
				g.Status = "open"
				if roundNew[g.ID] == 0 && c != nil && len(c.Gaps) > 0 {
					note := fmt.Sprintf("%s 本轮无新假设，缺口：%s", g.Title, gapText(c))
					notes = append(notes, note)
				}
			}
			dag.SetStatus(g.ID, g.Status)
		}

		res.Rounds = append(res.Rounds, model.Round{
			Index: round, Goals: sortedKeys(open), New: len(pending),
			Confirmed: roundCounts["confirmed"], Likely: roundCounts["likely"], Rejected: roundCounts["rejected"],
			Notes: compact(notes, 8),
		})
		addEvent(res, "planner", "detect", "round.end", fmt.Sprintf("第 %d 轮结束：新假设 %d，确认 %d，待复核 %d，驳回 %d", round, len(pending), roundCounts["confirmed"], roundCounts["likely"], roundCounts["rejected"]))
		publish(res, onUpdate)
		if len(pending) == 0 {
			break
		}
	}

	for i := range res.Goals {
		if res.Goals[i].Status == "open" || res.Goals[i].Status == "" {
			res.Goals[i].Status = "exhausted"
			c := coverageFor(res.Coverage, res.Goals[i].ID)
			addEvent(res, "planner", "detect", "goal.exhausted", fmt.Sprintf("%s 编排收口，缺口：%s", res.Goals[i].Title, gapText(c)))
		}
	}
}

// detectRound 并行领取仍开放的目标，只返回本轮新出现的假设。
func detectRound(ctx context.Context, prog *facts.Program, goals []model.Goal, open map[string]bool, round int, seen map[string]bool) []model.Hypothesis {
	var wg sync.WaitGroup
	ch := make(chan []model.Hypothesis, len(goals))
	for _, g := range goals {
		if !open[g.ID] {
			continue
		}
		wg.Add(1)
		go func(g model.Goal) {
			defer wg.Done()
			if ctx.Err() != nil {
				ch <- nil
				return
			}
			hs := rules.ForDomainRound(prog, g.Domain, round)
			for i := range hs {
				hs[i].GoalID = g.ID
			}
			ch <- hs
		}(g)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	var all []model.Hypothesis
	for hs := range ch {
		all = append(all, hs...)
	}
	sortHypotheses(all)
	fresh := make([]model.Hypothesis, 0, len(all))
	for _, h := range all {
		fp := hypothesisFingerprint(h)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		h.Fingerprint = fp
		fresh = append(fresh, h)
	}
	return fresh
}

func openGoals(goals []model.Goal) map[string]bool {
	out := map[string]bool{}
	for _, g := range goals {
		if g.Status == "" || g.Status == "open" {
			out[g.ID] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func coverageFor(cov []model.Coverage, goalID string) *model.Coverage {
	for i := range cov {
		if cov[i].GoalID == goalID {
			return &cov[i]
		}
	}
	return nil
}

func gapText(c *model.Coverage) string {
	if c == nil || len(c.Gaps) == 0 {
		return "无"
	}
	return strings.Join(c.Gaps, "；")
}

func compact(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func plan(p *facts.Program, domains, cwes []string) []model.Goal {
	specs := []model.Goal{
		{ID: "goal_injection", Domain: "injection", Title: "注入", Brief: "SQL、命令执行、响应输出与反序列化是否吃进动态数据"},
		{ID: "goal_path", Domain: "path", Title: "路径", Brief: "文件路径与压缩条目是否越出预期目录"},
		{ID: "goal_network", Domain: "network", Title: "网络", Brief: "出站请求、重定向、服务超时与跨域配置"},
		{ID: "goal_crypto", Domain: "crypto", Title: "密码学", Brief: "弱哈希、弱随机数与 TLS 校验"},
		{ID: "goal_secret", Domain: "secret", Title: "凭据", Brief: "源码中的密钥与令牌字面量，以及日志是否带出凭据"},
		{ID: "goal_exposure", Domain: "exposure", Title: "暴露面", Brief: "过宽的文件权限、Cookie 属性，以及敏感处理函数是否缺少鉴权"},
		{ID: "goal_supply", Domain: "supply", Title: "供应链", Brief: "模块清单与已知漏洞声明"},
	}
	allowed := map[string]bool{}
	explicit := len(domains) > 0 || len(cwes) > 0
	all := !explicit
	for _, raw := range domains {
		if d := normalizeDomain(raw); d == "all" {
			all = true
			continue
		} else if d != "" {
			allowed[d] = true
		}
	}
	for _, raw := range cwes {
		if d := cweDomain(raw); d != "" {
			allowed[d] = true
		}
	}
	if explicit && !all && len(allowed) == 0 {
		return nil
	}
	var out []model.Goal
	for _, g := range specs {
		if !domainRelevant(p, g.Domain) {
			continue
		}
		if !all && len(allowed) > 0 && !allowed[g.Domain] {
			continue
		}
		g.Status = "open"
		out = append(out, g)
	}
	return out
}

func normalizeDomain(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "all", "*":
		return "all"
	case "injection", "sqli", "sql", "command", "cmd", "template", "orm", "xss", "deserialization":
		return "injection"
	case "path", "file", "archive", "traversal":
		return "path"
	case "network", "ssrf", "redirect", "http-client", "server", "cors":
		return "network"
	case "crypto", "hash", "cipher", "random", "tls":
		return "crypto"
	case "secret", "credential", "credentials", "log-leak":
		return "secret"
	case "exposure", "perm", "permission", "auth", "authz", "cookie":
		return "exposure"
	case "supply", "sca", "dependency":
		return "supply"
	case "native", "c", "cpp", "userspace":
		return "native"
	case "kernel", "linux", "driver", "ioctl", "windows", "xnu", "bsd":
		return "kernel"
	case "mobile", "android", "ios", "swift", "objc":
		return "mobile"
	case "script", "java", "python", "php", "javascript", "typescript", "kotlin":
		return "script"
	default:
		return ""
	}
}

func cweDomain(raw string) string {
	c := strings.ToUpper(strings.TrimSpace(raw))
	c = strings.TrimPrefix(c, "CWE-")
	switch c {
	case "89", "78", "77", "94", "1336", "79", "80", "116", "502":
		return "injection"
	case "22", "23", "59", "61", "200":
		return "path"
	case "918", "601", "400", "942", "SSRF":
		return "network"
	case "327", "328", "295", "338", "326", "330":
		return "crypto"
	case "798", "259", "321", "532":
		return "secret"
	case "732", "276", "862", "863", "306", "614", "1004":
		return "exposure"
	case "1395", "1104":
		return "supply"
	default:
		return ""
	}
}

func domainRelevant(p *facts.Program, domain string) bool {
	switch domain {
	case "injection":
		return hasImport(p, "database/sql") || hasImport(p, "os/exec") || hasImport(p, "text/template") || hasImport(p, "html/template") || hasImport(p, "net/http") || hasImport(p, "encoding/gob") || hasImport(p, "encoding/xml") || hasYAMLImport(p)
	case "path":
		return hasImport(p, "os") || hasImport(p, "io/ioutil") || hasImport(p, "archive/zip") || hasImport(p, "archive/tar")
	case "network":
		return hasImport(p, "net/http") || hasImport(p, "net") || hasMarker(p, "cors-star")
	case "crypto":
		return hasImport(p, "crypto/md5") || hasImport(p, "crypto/sha1") || hasImport(p, "crypto/des") || hasImport(p, "crypto/rc4") || hasImport(p, "crypto/tls") || hasImport(p, "math/rand") || hasMarker(p, "tls-skip")
	case "secret":
		return len(p.Secrets) > 0 || hasImport(p, "log") || hasImport(p, "log/slog")
	case "exposure":
		if hasMarker(p, "perm-world") || hasMarker(p, "cookie-insecure") {
			return true
		}
		for _, fn := range p.Funcs {
			if fn.Handler {
				return true
			}
		}
		return false
	case "supply":
		return p.Module != "" || len(p.Requires) > 0
	default:
		return false
	}
}

func hasImport(p *facts.Program, path string) bool {
	for i := range p.Files {
		if p.Files[i].Imports[path] {
			return true
		}
	}
	return false
}

func hasYAMLImport(p *facts.Program) bool {
	for i := range p.Files {
		for path := range p.Files[i].Imports {
			if strings.Contains(path, "yaml") {
				return true
			}
		}
	}
	return false
}

func hasMarker(p *facts.Program, kind string) bool {
	for _, m := range p.Markers {
		if m.Kind == kind {
			return true
		}
	}
	return false
}

func hasDomain(goals []model.Goal, domain string) bool {
	for _, g := range goals {
		if g.Domain == domain {
			return true
		}
	}
	return false
}

func hasNonGo(languages []string) bool {
	for _, lang := range languages {
		switch strings.ToLower(strings.TrimSpace(lang)) {
		case "java", "python", "php", "javascript", "typescript", "kotlin", "swift", "objc":
			return true
		}
	}
	return false
}

func hasExternalSource(hits []facts.ExternalHit, source string) bool {
	for _, hit := range hits {
		if hit.Source == source {
			return true
		}
	}
	return false
}

func appendNativeGoals(goals []model.Goal, hits []facts.NativeHit) []model.Goal {
	needNative, needKernel, needMobile, needScript := false, false, false, false
	for _, hit := range hits {
		switch hit.Domain {
		case "kernel":
			needKernel = true
		case "mobile":
			needMobile = true
		case "script":
			needScript = true
		default:
			needNative = true
		}
	}
	if needNative && !hasDomain(goals, "native") {
		goals = append(goals, model.Goal{ID: "goal_native", Domain: "native", Title: "用户态 C/C++", Brief: "无界拷贝、命令执行与格式化字符串", Status: "open"})
	}
	if needKernel && !hasDomain(goals, "kernel") {
		goals = append(goals, model.Goal{ID: "goal_kernel", Domain: "kernel", Title: "操作系统内核", Brief: "Linux、Windows、XNU 与 BSD 的用户拷贝、ioctl 与驱动入口", Status: "open"})
	}
	if needMobile && !hasDomain(goals, "mobile") {
		goals = append(goals, model.Goal{ID: "goal_mobile", Domain: "mobile", Title: "Android / iOS", Brief: "移动端组件导出、明文传输、备份与本地存储", Status: "open"})
	}
	if needScript && !hasDomain(goals, "script") {
		goals = append(goals, model.Goal{ID: "goal_script", Domain: "script", Title: "多语言源码", Brief: "Java、Python、PHP 与 JS/TS 的命令执行、注入与反序列化", Status: "open"})
	}
	return goals
}

func nativeGoalID(goals []model.Goal, domain string) string {
	if domain == "" {
		domain = "native"
	}
	for _, g := range goals {
		if g.Domain == domain {
			return g.ID
		}
	}
	return "goal_" + domain
}

func fromNative(h facts.NativeHit, goalID string) model.Hypothesis {
	kind := "native"
	return model.Hypothesis{
		GoalID: goalID, RuleID: h.RuleID, Domain: h.Domain, Kind: kind, Source: "native", Status: "open",
		Category: h.Category, Title: h.Title, Severity: h.Severity, CWE: h.CWE,
		File: h.File, Line: h.Line, FuncName: h.Func, Sink: h.Sink, Evidence: h.Evidence, Detail: h.Evidence,
	}
}

func fromExternal(h facts.ExternalHit, goalID string) model.Hypothesis {
	kind := "external"
	rule := "EXT"
	category := "external"
	source := "external"
	domain := "supply"
	if h.Source == "govulncheck" {
		kind = "supply"
		rule = "CL020"
		category = "module"
	}
	if h.Source == "npm-audit" || h.Source == "pip-audit" {
		rule = "CL020"
		category = "module"
	}
	if h.Source == "semgrep" {
		rule = "SEMGREP-" + h.ID
		domain = "semgrep"
		source = "semgrep"
	} else if h.ID != "" {
		rule = "EXT-" + h.ID
	}
	return model.Hypothesis{
		GoalID: goalID, RuleID: rule, Domain: domain, Kind: kind, Source: source, Status: "open",
		Category: category,
		Title:    h.Title, Severity: h.Severity, CWE: h.CWE,
		File: h.File, Line: h.Line, Sink: h.ID, Evidence: h.Detail, Detail: h.Detail,
	}
}

func dedupeExternal(hyps []model.Hypothesis) []model.Hypothesis {
	taken := map[string]bool{}
	for _, h := range hyps {
		if h.Kind == "external" || h.File == "" {
			continue
		}
		taken[fmt.Sprintf("%s:%d", h.File, h.Line)] = true
	}
	var out []model.Hypothesis
	for _, h := range hyps {
		if h.Kind == "external" && taken[fmt.Sprintf("%s:%d", h.File, h.Line)] {
			continue
		}
		out = append(out, h)
	}
	return out
}

func toFinding(h model.Hypothesis, v model.Verdict) model.Finding {
	status := "needs-review"
	if v.Status == "confirmed" {
		status = "confirmed"
	}
	finding := model.Finding{
		ID: fmt.Sprintf("f_%s", h.ID), RuleID: h.RuleID, Domain: h.Domain, Title: h.Title,
		Severity: h.Severity, Status: status, CWE: h.CWE, File: h.File, Line: h.Line,
		Function: h.FuncName, Evidence: h.Evidence, Remediation: rules.Remediation(h.RuleID),
		Source: h.Source, Reachable: v.Reachable, ExternalEntry: v.ExternalEntry, SourceKind: v.SourceKind,
		Trace: append([]string{}, v.Trace...), GoalID: h.GoalID,
	}
	if h.Source == "semgrep" {
		finding.Severity = capSeverity(finding.Severity, "medium")
	} else if status != "confirmed" {
		if v.Reachable {
			finding.Severity = capSeverity(finding.Severity, "medium")
		} else {
			finding.Severity = capSeverity(finding.Severity, "low")
		}
	} else if h.Kind == "taint" && !v.ExternalEntry {
		// A confirmed sink without an HTTP/RPC/CLI/env entry is not a
		// remotely exploitable critical finding; keep it at medium.
		finding.Severity = capSeverity(finding.Severity, "medium")
	}
	return finding
}

func capSeverity(have, max string) string {
	rank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	if rank[have] > rank[max] {
		return max
	}
	return have
}

func refuteLikely(ctx context.Context, reviewer reason.Reasoner, h model.Hypothesis, v model.Verdict) (bool, string) {
	refuter, ok := reviewer.(reason.Refuter)
	if !ok || refuter == nil {
		return false, ""
	}
	refuted, why, err := refuter.Refute(ctx, h, v.Trace)
	if err != nil || !refuted {
		return false, ""
	}
	why = strings.TrimSpace(why)
	if why == "" || reason.UnsafeText(why) {
		return false, ""
	}
	return true, why
}

func hypothesisFingerprint(h model.Hypothesis) string {
	var b strings.Builder
	b.WriteString(h.RuleID)
	b.WriteByte(0)
	b.WriteString(h.File)
	b.WriteByte(0)
	fmt.Fprintf(&b, "%d", h.Line)
	b.WriteByte(0)
	b.WriteString(h.Sink)
	b.WriteByte(0)
	b.WriteString(h.FuncID)
	for _, i := range h.ArgIndexes {
		b.WriteByte(0)
		fmt.Fprintf(&b, "%d", i)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "hf:" + hex.EncodeToString(sum[:8])
}

func findingFingerprint(f model.Finding) string {
	sum := sha256.Sum256([]byte(f.RuleID + "\x00" + f.File + "\x00" + fmt.Sprintf("%d", f.Line) + "\x00" + f.Function))
	return "ff:" + hex.EncodeToString(sum[:8])
}

func hasFinding(findings []model.Finding, fp string) bool {
	for i := range findings {
		if findings[i].Fingerprint == fp {
			return true
		}
	}
	return false
}

func sortHypotheses(hs []model.Hypothesis) {
	sort.SliceStable(hs, func(i, j int) bool {
		if hs[i].GoalID != hs[j].GoalID {
			return hs[i].GoalID < hs[j].GoalID
		}
		if hs[i].File != hs[j].File {
			return hs[i].File < hs[j].File
		}
		if hs[i].Line != hs[j].Line {
			return hs[i].Line < hs[j].Line
		}
		if hs[i].RuleID != hs[j].RuleID {
			return hs[i].RuleID < hs[j].RuleID
		}
		if hs[i].FuncName != hs[j].FuncName {
			return hs[i].FuncName < hs[j].FuncName
		}
		return hs[i].Sink < hs[j].Sink
	})
}

func sortFindings(fs []model.Finding) {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(fs, func(i, j int) bool {
		if rank[fs[i].Severity] != rank[fs[j].Severity] {
			return rank[fs[i].Severity] < rank[fs[j].Severity]
		}
		if fs[i].Status != fs[j].Status {
			return fs[i].Status == "confirmed"
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
}

// reviewFindings 把已确认和待复核的发现交给模型复核，最多 8 条。
// 复核意见只写入 Advisory，不改变 Status。
func reviewFindings(ctx context.Context, r reason.Reasoner, res *model.Result) {
	if r == nil {
		addEvent(res, "reviewer", "report", "skip", "未配置模型，跳过复核")
		return
	}
	reviewer, ok := r.(reason.Reviewer)
	if !ok {
		addEvent(res, "reviewer", "report", "skip", "模型客户端不支持复核")
		return
	}
	idx := make([]int, len(res.Findings))
	for i := range idx {
		idx[i] = i
	}
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(idx, func(i, j int) bool {
		a, b := res.Findings[idx[i]], res.Findings[idx[j]]
		if a.Status != b.Status {
			return a.Status == "confirmed"
		}
		return sevRank[a.Severity] < sevRank[b.Severity]
	})
	n := 0
	for _, i := range idx {
		if n >= 8 || ctx.Err() != nil {
			break
		}
		f := &res.Findings[i]
		cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		adv, err := reviewer.Review(cctx, *f)
		cancel()
		n++
		if err != nil {
			addEvent(res, "reviewer", "report", "skip", "模型复核未采用")
			continue
		}
		f.Advisory = &adv
		addEvent(res, "reviewer", "report", "advisory", fmt.Sprintf("%s %s：%s", adv.Verdict, adv.Priority, adv.Rationale))
	}
}

func annotate(ctx context.Context, r reason.Reasoner, res *model.Result) {
	n := 0
	for i := range res.Findings {
		if res.Findings[i].Status != "confirmed" {
			continue
		}
		if n >= 6 || ctx.Err() != nil {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		text, err := r.Remediate(cctx, res.Findings[i])
		cancel()
		n++
		if err != nil {
			addEvent(res, "reasoner", "report", "skip", "模型说明未采用")
			continue
		}
		res.Findings[i].Narrative = text
	}
}

func summarize(p *facts.Program) model.FactSummary {
	s := model.FactSummary{
		Files:    len(p.Files),
		Funcs:    len(p.Funcs),
		Calls:    len(p.Calls),
		Module:   p.Module,
		Requires: append([]string{}, p.Requires...),
		Notes:    append([]string{}, p.Notes...),
	}
	for _, fn := range p.Funcs {
		if fn.Reachable {
			s.Entries = append(s.Entries, fn.Pkg+"."+fn.Name)
		}
	}
	if len(s.Entries) > 32 {
		s.Entries = s.Entries[:32]
	}
	return s
}

func countStatus(vs []model.Verdict, status string) int {
	n := 0
	for _, v := range vs {
		if v.Status == status {
			n++
		}
	}
	return n
}

func uncovered(cov []model.Coverage) int {
	n := 0
	for _, c := range cov {
		n += c.Uncovered
	}
	return n
}

func addEvent(res *model.Result, agent, stage, kind, msg string) {
	res.Events = append(res.Events, model.Event{
		ID: model.NewID("ev_"), Time: model.Now(), Agent: agent, Stage: stage, Kind: kind, Message: msg,
	})
	if len(res.Events) > 400 {
		res.Events = res.Events[len(res.Events)-400:]
	}
	res.Engagement.UpdatedAt = model.Now()
	res.Engagement.Stage = stage
}

func stamp(res *model.Result, started time.Time) {
	res.Stats.Hypotheses = len(res.Hypotheses)
	res.Stats.Confirmed = countStatus(res.Verdicts, "confirmed")
	res.Stats.Likely = countStatus(res.Verdicts, "likely")
	res.Stats.Rejected = countStatus(res.Verdicts, "rejected")
	res.Stats.Blocked = countStatus(res.Verdicts, "blocked")
	res.Stats.Findings = len(res.Findings)
	res.Stats.Rounds = len(res.Rounds)
	res.Stats.Uncovered = uncovered(res.Coverage)
	res.Stats.Advised = 0
	for i := range res.Findings {
		if res.Findings[i].Advisory != nil {
			res.Stats.Advised++
		}
	}
	if d := res.Stats.Confirmed + res.Stats.Rejected; d > 0 {
		res.Stats.Precision = float64(res.Stats.Confirmed) / float64(d)
	}
	res.Stats.DurationMS = time.Since(started).Milliseconds()
	res.Engagement.UpdatedAt = model.Now()
	enrichFindings(res)
	res.ReportMarkdown = report.Markdown(res)
}

// enrichFindings 为每条发现确定性补全复现材料：复现步骤、复现脚本（pocsuite3 /
// nuclei）、验证抓包方案与 Suricata 检测规则。只生成证据，不执行利用；引擎与目标
// 取自任务选项，auto 依据本机可用工具决定。幂等：已存在的字段不会被覆盖。
func enrichFindings(res *model.Result) {
	engine := poc.Resolve(res.Engagement.Options.VerificationEngine, poc.Available())
	target := res.Engagement.Options.VerifyTarget
	for i := range res.Findings {
		f := &res.Findings[i]
		if len(f.Reproduction) == 0 {
			f.Reproduction = poc.Reproduction(*f, target)
		}
		if f.PoC == nil {
			status := "generated"
			if engine == poc.EngineNone {
				status = "skipped"
			}
			f.PoC = &model.PoC{
				Engine:      string(engine),
				Script:      poc.Generate(*f, engine),
				Target:      target,
				Status:      status,
				GeneratedAt: model.Now(),
				Pcap:        poc.Pcap(*f, target),
				Suricata:    poc.Suricata(*f),
			}
		}
	}
}

func complete(res *model.Result, started time.Time, onUpdate UpdateFunc) *model.Result {
	res.Engagement.Status = "completed"
	res.Engagement.Stage = "done"
	stamp(res, started)
	addEvent(res, "reporter", "done", "stage.end", "报告已生成")
	stamp(res, started)
	publish(res, onUpdate)
	return res
}

func checkpoint(res *model.Result, started time.Time, onUpdate UpdateFunc) *model.Result {
	res.Engagement.Status = "completed"
	res.Engagement.Error = "阶段预算已耗尽，当前结果是检查点"
	addEvent(res, "orchestrator", res.Engagement.Stage, "budget", res.Engagement.Error)
	stamp(res, started)
	publish(res, onUpdate)
	return res
}

func semgrepUnavailable(note string) bool {
	for _, marker := range []string{"执行失败", "超时", "未安装", "解析不完整", "没有返回"} {
		if strings.Contains(note, marker) {
			return true
		}
	}
	return false
}

func unsupported(res *model.Result, msg string, onUpdate UpdateFunc) (*model.Result, error) {
	res.Engagement.Status = "unsupported"
	res.Engagement.Stage = "extract"
	res.Engagement.Error = msg
	res.Engagement.UpdatedAt = model.Now()
	addEvent(res, "extractor", "extract", "unsupported", msg)
	publish(res, onUpdate)
	return res, errors.New(msg)
}

func fail(res *model.Result, err error, onUpdate UpdateFunc) *model.Result {
	res.Engagement.Status = "failed"
	res.Engagement.Error = err.Error()
	res.Engagement.UpdatedAt = model.Now()
	addEvent(res, "orchestrator", res.Engagement.Stage, "error", err.Error())
	publish(res, onUpdate)
	return res
}

func publish(res *model.Result, onUpdate UpdateFunc) {
	if onUpdate == nil {
		return
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return
	}
	var cp model.Result
	if json.Unmarshal(raw, &cp) != nil {
		return
	}
	onUpdate(&cp)
}
