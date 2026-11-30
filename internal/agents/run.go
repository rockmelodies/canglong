// Package agents 编排规划器、领域执行器、验证器与裁决器。
// 执行器之间用 goroutine 并行，阶段寿命由 context 预算切断。
package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/memory"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/reason"
	"github.com/canglong/canglong/internal/redteam"
	"github.com/canglong/canglong/internal/report"
	"github.com/canglong/canglong/internal/rules"
	"github.com/canglong/canglong/internal/verify"
)

type Request struct {
	ID              string
	Name            string
	Target          string
	Budget          time.Duration
	IncludeTests    bool
	EnableGosec     bool
	EnableVulncheck bool
	DisableExternal bool
	Reasoner        reason.Reasoner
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
				BudgetSeconds:   int(budget.Seconds()),
				IncludeTests:    req.IncludeTests,
				EnableGosec:     req.EnableGosec,
				EnableVulncheck: req.EnableVulncheck,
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

	addEvent(res, "orchestrator", "extract", "stage.start", "开始提取程序事实")
	publish(res, onUpdate)

	prog, err := facts.Extract(ctx, req.Target, facts.Options{IncludeTests: req.IncludeTests})
	if err != nil {
		return fail(res, err, onUpdate), err
	}
	res.Summary = summarize(prog)
	addEvent(res, "extractor", "extract", "stage.end", fmt.Sprintf("文件 %d，函数 %d，调用 %d", res.Summary.Files, res.Summary.Funcs, res.Summary.Calls))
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
		}
		if req.EnableGosec {
			hits, note, _ := facts.Gosec(ctx, prog.Root)
			external = append(external, hits...)
			if note != "" {
				res.Summary.Notes = append(res.Summary.Notes, note)
				addEvent(res, "supply", "external", "tool", note)
			}
		}
	}

	res.Engagement.Stage = "plan"
	goals := plan(prog)
	if len(external) > 0 && !hasDomain(goals, "supply") {
		goals = append(goals, model.Goal{ID: "goal_supply", Domain: "supply", Title: "供应链", Brief: "外部确定性工具给出的依赖与扫描假设"})
	}
	res.Goals = goals
	addEvent(res, "planner", "plan", "stage.end", fmt.Sprintf("下发 %d 个领域目标", len(goals)))
	publish(res, onUpdate)

	res.Engagement.Stage = "detect"
	addEvent(res, "planner", "detect", "stage.start", "领域执行器并行生成假设")
	hyps := detect(ctx, prog, goals)
	for _, hit := range external {
		goalID := "goal_supply"
		for _, g := range goals {
			if g.Domain == "supply" {
				goalID = g.ID
				break
			}
		}
		hyps = append(hyps, fromExternal(hit, goalID))
	}
	hyps = dedupeExternal(hyps)
	sort.Slice(hyps, func(i, j int) bool {
		if hyps[i].File != hyps[j].File {
			return hyps[i].File < hyps[j].File
		}
		if hyps[i].Line != hyps[j].Line {
			return hyps[i].Line < hyps[j].Line
		}
		if hyps[i].RuleID != hyps[j].RuleID {
			return hyps[i].RuleID < hyps[j].RuleID
		}
		return hyps[i].FuncName < hyps[j].FuncName
	})
	for i := range hyps {
		hyps[i].ID = fmt.Sprintf("h_%03d", i+1)
	}
	res.Hypotheses = hyps
	addEvent(res, "detector", "detect", "stage.end", fmt.Sprintf("产生 %d 条假设", len(hyps)))
	if ctx.Err() != nil {
		return checkpoint(res, started, onUpdate), nil
	}

	res.Engagement.Stage = "verify"
	dag := memory.New()
	factID := "fact_program"
	dag.Add(model.Node{ID: factID, Kind: "fact", Title: fmt.Sprintf("%d 个 Go 文件，%d 个函数", res.Summary.Files, res.Summary.Funcs), Status: "confirmed"})
	for _, g := range goals {
		dag.Add(model.Node{ID: g.ID, Kind: "goal", GoalID: g.ID, Title: g.Title, Status: "open", Ref: g.Domain})
		dag.Link(factID, g.ID, "scopes")
	}
	addEvent(res, "verifier", "verify", "stage.start", "验证器开始裁决")
	for i := range hyps {
		h := hyps[i]
		dag.Add(model.Node{ID: h.ID, Kind: "hypothesis", GoalID: h.GoalID, Title: h.Title, Ref: h.RuleID, Status: "open"})
		dag.Link(h.GoalID, h.ID, "assigns")
		v := verify.Verify(prog, h)
		v.ID = fmt.Sprintf("v_%03d", i+1)
		res.Verdicts = append(res.Verdicts, v)
		dag.Add(model.Node{ID: v.ID, Kind: "verdict", GoalID: h.GoalID, Title: v.Status, Status: v.Status, Ref: h.ID})
		dag.Link(h.ID, v.ID, "verified_by")
		dag.SetStatus(h.ID, v.Status)
		if v.Status != "confirmed" && v.Status != "likely" {
			continue
		}
		f := toFinding(h, v)
		res.Findings = append(res.Findings, f)
		dag.Add(model.Node{ID: f.ID, Kind: "finding", GoalID: h.GoalID, Title: f.Title, Status: f.Status, Ref: f.RuleID})
		dag.Link(v.ID, f.ID, "promotes")
		if v.Status == "confirmed" {
			addEvent(res, "arbiter", "verify", "finding", f.Severity+" "+f.RuleID+" "+f.Title+" @ "+f.File)
		}
	}
	sortFindings(res.Findings)
	addEvent(res, "arbiter", "verify", "stage.end", fmt.Sprintf("确认 %d，待复核 %d，驳回 %d", countStatus(res.Verdicts, "confirmed"), countStatus(res.Verdicts, "likely"), countStatus(res.Verdicts, "rejected")))

	res.Engagement.Stage = "campaign"
	camp, approvals := redteam.Build(res.Findings)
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

	if req.Reasoner != nil && ctx.Err() == nil {
		annotate(ctx, req.Reasoner, res)
	}
	return complete(res, started, onUpdate), nil
}

func detect(ctx context.Context, prog *facts.Program, goals []model.Goal) []model.Hypothesis {
	if len(goals) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	ch := make(chan []model.Hypothesis, len(goals))
	for _, g := range goals {
		wg.Add(1)
		go func(g model.Goal) {
			defer wg.Done()
			if ctx.Err() != nil {
				ch <- nil
				return
			}
			hs := rules.ForDomain(prog, g.Domain)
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
	var out []model.Hypothesis
	for hs := range ch {
		out = append(out, hs...)
	}
	return out
}

func plan(p *facts.Program) []model.Goal {
	specs := []model.Goal{
		{ID: "goal_injection", Domain: "injection", Title: "注入", Brief: "SQL 与命令执行是否吃进动态数据"},
		{ID: "goal_path", Domain: "path", Title: "路径", Brief: "文件路径与压缩条目是否越出预期目录"},
		{ID: "goal_network", Domain: "network", Title: "网络", Brief: "出站请求、重定向与服务超时"},
		{ID: "goal_crypto", Domain: "crypto", Title: "密码学", Brief: "弱哈希、弱随机数与 TLS 校验"},
		{ID: "goal_secret", Domain: "secret", Title: "凭据", Brief: "源码中的密钥与令牌字面量"},
		{ID: "goal_exposure", Domain: "exposure", Title: "暴露面", Brief: "过宽的文件权限"},
		{ID: "goal_supply", Domain: "supply", Title: "供应链", Brief: "模块清单与已知漏洞声明"},
	}
	var out []model.Goal
	for _, g := range specs {
		if domainRelevant(p, g.Domain) {
			out = append(out, g)
		}
	}
	return out
}

func domainRelevant(p *facts.Program, domain string) bool {
	switch domain {
	case "injection":
		return hasImport(p, "database/sql") || hasImport(p, "os/exec")
	case "path":
		return hasImport(p, "os") || hasImport(p, "io/ioutil") || hasImport(p, "archive/zip")
	case "network":
		return hasImport(p, "net/http")
	case "crypto":
		return hasImport(p, "crypto/md5") || hasImport(p, "crypto/sha1") || hasImport(p, "crypto/des") || hasImport(p, "crypto/rc4") || hasImport(p, "crypto/tls") || hasImport(p, "math/rand") || hasMarker(p, "tls-skip")
	case "secret":
		return len(p.Secrets) > 0
	case "exposure":
		return hasMarker(p, "perm-world")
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

func fromExternal(h facts.ExternalHit, goalID string) model.Hypothesis {
	kind := "external"
	rule := "EXT"
	if h.ID != "" {
		rule = "EXT-" + h.ID
	}
	domain := "supply"
	if h.Source == "govulncheck" {
		kind = "supply"
		rule = "CL020"
	}
	return model.Hypothesis{
		GoalID: goalID, RuleID: rule, Domain: domain, Kind: kind,
		Title: h.Title, Severity: h.Severity, CWE: h.CWE,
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
	return model.Finding{
		ID: fmt.Sprintf("f_%s", h.ID), RuleID: h.RuleID, Domain: h.Domain, Title: h.Title,
		Severity: h.Severity, Status: status, CWE: h.CWE, File: h.File, Line: h.Line,
		Function: h.FuncName, Evidence: h.Evidence, Remediation: rules.Remediation(h.RuleID),
		Reachable: v.Reachable, Trace: append([]string{}, v.Trace...), GoalID: h.GoalID,
	}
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
	if d := res.Stats.Confirmed + res.Stats.Rejected; d > 0 {
		res.Stats.Precision = float64(res.Stats.Confirmed) / float64(d)
	}
	res.Stats.DurationMS = time.Since(started).Milliseconds()
	res.Engagement.UpdatedAt = model.Now()
	res.ReportMarkdown = report.Markdown(res)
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
