package evolution

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/rules"
)

// Library 是本控制面的进化知识库。远端任务不能直接写入；只有本地审计结果能产生候选。
type Library struct {
	mu        sync.Mutex
	path      string
	Soul      []string   `json:"soul"`
	Assets    []Asset    `json:"assets"`
	Traces    []Trace    `json:"traces"`
	Revisions []Revision `json:"revisions,omitempty"`
	baseline  ArenaMetrics
}

// Report 说明一次入库做了什么。
type Report struct {
	Pending  int      `json:"pending"`
	Rejected int      `json:"rejected"`
	Repeated int      `json:"repeated"`
	Notes    []string `json:"notes,omitempty"`
}

// Revision 是合入前的知识库快照，用于按版本回退，不改 Git 历史。
type Revision struct {
	ID     string  `json:"id"`
	Git    string  `json:"git,omitempty"`
	Assets []Asset `json:"assets"`
}

type fileState struct {
	Soul      []string   `json:"soul"`
	Assets    []Asset    `json:"assets"`
	Traces    []Trace    `json:"traces"`
	Revisions []Revision `json:"revisions,omitempty"`
}

// Open 打开或创建知识库。磁盘上的边界文本一律换成本程序的只读副本。
func Open(path string) (*Library, error) {
	if path == "" {
		path = filepath.Join("data", "evolution", "library.json")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	lib := &Library{path: path, Soul: CanonicalSoul()}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		var state fileState
		if err := json.Unmarshal(b, &state); err != nil {
			return nil, err
		}
		lib.Assets = state.Assets
		lib.Traces = state.Traces
		lib.Revisions = state.Revisions
	}
	lib.baseline = detectorBaseline()
	lib.Soul = CanonicalSoul()
	if err := lib.saveLocked(); err != nil {
		return nil, err
	}
	return lib, nil
}

// Ingest 把完成的审计收成候选。通过夹具的资产停在待审阅，不会直接进入活跃库。
func (l *Library) Ingest(res *model.Result) (Report, error) {
	if err := Seal(); err != nil {
		return Report{}, err
	}
	drafts, traces, notes := Collect(res)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Traces = append(l.Traces, traces...)
	if len(l.Traces) > 400 {
		l.Traces = l.Traces[len(l.Traces)-400:]
	}
	rep := Report{Notes: notes}
	for _, d := range drafts {
		if err := CheckText(d.Title + "\n" + d.Body); err != nil {
			d.Stage = StageRawTrace
			d.Rejection = err.Error()
			d.Misses++
			l.Assets = append(l.Assets, d)
			rep.Rejected++
			continue
		}
		if existing := l.byFingerprint(d.Fingerprint); existing != nil {
			existing.Hits++
			existing.UpdatedAt = model.Now()
			rep.Repeated++
			l.considerHarden(existing)
			if promoted, _ := l.applyGate(existing); promoted {
				rep.Pending++
			}
			continue
		}
		d.Hits = 1
		if promoted, rejected := l.applyGate(&d); promoted {
			rep.Pending++
		} else if rejected {
			rep.Rejected++
		}
		l.Assets = append(l.Assets, d)
	}
	l.Assets = Curate(l.Assets)
	return rep, l.saveLocked()
}

// AbsorbPattern 接收一条已经抽象好的检测模式，例如补丁前后的根因判定。
// 它不接收利用步骤。文本先脱敏，再走和审计候选相同的门禁。
func (l *Library) AbsorbPattern(ruleID, summary string) (Asset, error) {
	if err := Seal(); err != nil {
		return Asset{}, err
	}
	summary = Scrub(summary)
	if err := CheckText(summary); err != nil {
		return Asset{}, err
	}
	if ruleID == "" || rules.Category(ruleID) == "" {
		return Asset{}, errors.New("未知规则不能进入知识库")
	}
	finding := model.Finding{RuleID: ruleID, Title: "补丁根因 " + ruleID, Status: "confirmed", Domain: "pattern"}
	asset := newAsset(KindTactic, finding.Title, tacticBody(ruleID, rules.Category(ruleID))+" 根因摘要："+summary, finding, "")
	if err := CheckText(asset.Body); err != nil {
		return Asset{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	asset.Hits = 1
	l.applyGate(&asset)
	l.Assets = append(l.Assets, asset)
	l.Assets = Curate(l.Assets)
	if err := l.saveLocked(); err != nil {
		return Asset{}, err
	}
	if got := l.byFingerprint(asset.Fingerprint); got != nil {
		return *got, nil
	}
	return asset, nil
}

// Accept 把待审阅资产放进活跃库。这一步表示人已经看过。
func (l *Library) Accept(id string) error {
	if err := Seal(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	asset := l.byID(id)
	if asset == nil {
		return errors.New("资产不存在")
	}
	if asset.Stage != StagePendingPR {
		return errors.New("只有待审阅的资产可以合入")
	}
	if err := CheckText(asset.Title + "\n" + asset.Body + "\n" + asset.Source); err != nil {
		return err
	}
	l.Revisions = append(l.Revisions, Revision{ID: model.NewID("rev_"), Git: gitHead(), Assets: append([]Asset(nil), l.Assets...)})
	if len(l.Revisions) > 8 {
		l.Revisions = l.Revisions[len(l.Revisions)-8:]
	}
	asset.Stage = StageFleetActive
	if asset.Source != "" {
		asset.Stage = StageHardenedCode
	}
	asset.Rejection = ""
	asset.UpdatedAt = model.Now()
	l.Assets = Curate(l.Assets)
	return l.saveLocked()
}

// RollbackLatest 回到最近一次合入前的资产快照。策略边界仍使用程序内的只读副本。
func (l *Library) RollbackLatest() error {
	if err := Seal(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.Revisions) == 0 {
		return errors.New("没有可回退的版本")
	}
	last := l.Revisions[len(l.Revisions)-1]
	l.Revisions = l.Revisions[:len(l.Revisions)-1]
	kept := make([]Asset, 0, len(last.Assets))
	for _, asset := range last.Assets {
		if err := CheckText(asset.Title + "\n" + asset.Body + "\n" + asset.Source + "\n" + asset.Semgrep); err != nil {
			continue
		}
		kept = append(kept, asset)
	}
	l.Assets = kept
	l.Soul = CanonicalSoul()
	return l.saveLocked()
}

// Publish 把已合入的硬化产物写到白名单目录。未合入的资产不能发布。
func (l *Library) Publish(repoRoot, id string) error {
	if err := Seal(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	asset := l.byID(id)
	if asset == nil {
		return errors.New("资产不存在")
	}
	if asset.Stage != StageFleetActive && asset.Stage != StageHardenedCode {
		return errors.New("只有已合入的资产可以发布")
	}
	if asset.Semgrep != "" {
		return WriteBundle(repoRoot, "rules/semgrep/"+asset.RuleID+".yaml", []byte(asset.Semgrep))
	}
	if asset.Source != "" {
		return WriteBundle(repoRoot, "internal/drivers/static/generated/"+asset.RuleID+".go", []byte(asset.Source))
	}
	return errors.New("这个资产没有可发布的检测代码")
}

// Snapshot 返回控制台用的视图，不附带原始轨迹正文。
func (l *Library) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := Snapshot{
		Soul: CanonicalSoul(), RedLines: RedLines(),
		Assets: append([]Asset(nil), l.Assets...), Counts: map[string]int{},
		TraceCount: len(l.Traces), RevisionCount: len(l.Revisions),
	}
	for _, a := range out.Assets {
		out.Counts[string(a.Stage)]++
	}
	return out
}

func (l *Library) considerHarden(asset *Asset) {
	if asset.Kind != KindTactic || asset.Hits < 3 || asset.Predicate != PredVerifier || asset.Heuristic {
		return
	}
	source, test, err := Crystallize(*asset)
	if err != nil {
		asset.Rejection = err.Error()
		return
	}
	asset.Kind = KindChecker
	asset.Source = source
	asset.Test = test
	if rule, err := SemgrepRule(*asset); err == nil {
		asset.Semgrep = rule
	}
	asset.UpdatedAt = model.Now()
}

func (l *Library) applyGate(asset *Asset) (promoted, rejected bool) {
	if asset.Stage == StageFleetActive || asset.Stage == StageHardenedCode {
		return false, false
	}
	score := Evaluate(*asset, DefaultCases())
	asset.Score = &score
	if asset.Kind == KindAnti {
		asset.Stage = StagePendingPR
		asset.Decision = string(DecisionTradeoffReview)
		asset.Rejection = "反模式只记录驳回条件，等待人工决定是否剪枝"
		asset.UpdatedAt = model.Now()
		return true, false
	}
	decision, err := EvaluateParetoGate(l.baseline, candidateMetrics(*asset, l.baseline), DefaultPolicy())
	asset.Decision = string(decision)
	asset.UpdatedAt = model.Now()
	if decision == DecisionReject {
		if asset.Stage != StagePendingPR && asset.Stage != StageFleetActive && asset.Stage != StageHardenedCode {
			asset.Stage = StageDraftSkill
		}
		if err != nil {
			asset.Rejection = err.Error()
		}
		asset.Misses++
		return false, true
	}
	asset.Stage = StagePendingPR
	asset.Rejection = ""
	if decision == DecisionTradeoffReview {
		asset.Rejection = "指标互有胜负，等待人工权衡"
	}
	return true, false
}

func candidateMetrics(asset Asset, base ArenaMetrics) ArenaMetrics {
	cand := base
	switch asset.Predicate {
	case PredAlways:
		cand.FalsePosRate = 1
	case PredNever:
		cand.P0Recall = 0
		cand.OverallRecall = 0
	}
	if asset.Kind == KindChecker && asset.Predicate == PredVerifier {
		cand.AvgTokens = 0
		cand.AvgLatencyMs = 1
	}
	return cand
}

func detectorBaseline() ArenaMetrics {
	base := ArenaMetrics{P0Recall: 1, OverallRecall: 1, AvgTokens: 40, AvgLatencyMs: 20}
	fixtures, err := DiscoverFixtures()
	if err != nil || len(fixtures) == 0 {
		return base
	}
	receipts, err := ReplayAll(context.Background(), fixtures)
	if err != nil || len(receipts) == 0 {
		return base
	}
	measured := BaselineFromReceipts(receipts)
	if measured.P0Recall == 0 && measured.FalsePosRate == 0 {
		return base
	}
	if measured.AvgTokens == 0 {
		measured.AvgTokens = base.AvgTokens
	}
	return measured
}

func (l *Library) byID(id string) *Asset {
	for i := range l.Assets {
		if l.Assets[i].ID == id {
			return &l.Assets[i]
		}
	}
	return nil
}

func (l *Library) byFingerprint(fp string) *Asset {
	var found *Asset
	for i := range l.Assets {
		if l.Assets[i].Fingerprint != fp || l.Assets[i].Stage == StageRetired {
			continue
		}
		if found == nil || rank(l.Assets[i].Stage) > rank(found.Stage) {
			found = &l.Assets[i]
		}
	}
	return found
}

func activeEnough(stage AssetStage) bool {
	return stage == StagePendingPR || stage == StageFleetActive || stage == StageHardenedCode
}

func (l *Library) saveLocked() error {
	l.Soul = CanonicalSoul()
	buf, err := json.MarshalIndent(fileState{Soul: l.Soul, Assets: l.Assets, Traces: l.Traces, Revisions: l.Revisions}, "", "  ")
	if err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// Curate 合并相同指纹，并淘汰没有命中却多次失败的活跃卡。
func Curate(in []Asset) []Asset {
	best := map[string]Asset{}
	var order []string
	for _, asset := range in {
		prev, ok := best[asset.Fingerprint]
		if !ok {
			order = append(order, asset.Fingerprint)
			best[asset.Fingerprint] = asset
			continue
		}
		if rank(asset.Stage) > rank(prev.Stage) {
			asset.Hits += prev.Hits
			asset.Misses += prev.Misses
			best[asset.Fingerprint] = asset
			continue
		}
		prev.Hits += asset.Hits
		prev.Misses += asset.Misses
		best[asset.Fingerprint] = prev
	}
	out := make([]Asset, 0, len(order))
	for _, fp := range order {
		asset := best[fp]
		if asset.Stage == StageFleetActive && asset.Hits == 0 && asset.Misses >= 3 {
			asset.Stage = StageRetired
			asset.Rejection = "长期没有命中，已移出活跃库"
		}
		out = append(out, asset)
	}
	return out
}

func gitHead() string {
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func rank(stage AssetStage) int {
	switch stage {
	case StageHardenedCode:
		return 6
	case StageFleetActive:
		return 5
	case StagePendingPR:
		return 4
	case StageArenaTesting:
		return 3
	case StageDraftSkill:
		return 2
	case StageRawTrace:
		return 1
	default:
		return 0
	}
}
