package evolution

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/rules"
	"github.com/canglong/canglong/internal/verify"
)

// Fixture 是一对不可变快照：缺陷版本必须命中，修复版本不得产生已确认告警。
type Fixture struct {
	ID         string
	Severity   string
	Language   string
	Vulnerable string
	Patched    string
	Network    string
	TimeoutSec int
	MemoryMB   int
	Expected   []ExpectedFinding
}

// ExpectedFinding 是正样本上的标注。负样本的期望是零条已确认告警。
type ExpectedFinding struct {
	CWE       string
	File      string
	Symbol    string
	LineStart int
	LineEnd   int
}

// Alert 是审计器在快照上给出的已确认告警。
type Alert struct {
	CWE    string
	File   string
	Symbol string
	Line   int
	RuleID string
}

// Receipt 是一次断网回放的结构化结果。
type Receipt struct {
	CaseID    string
	Alerts    []Alert
	Patched   []Alert
	TP        int
	FN        int
	FP        int
	LatencyMs int64
}

// Isolation 是靶场容器约束。网络模式不是 none 时，调度器拒绝启动。
type Isolation struct {
	NetworkMode string
	ReadOnly    bool
	MemoryMB    int
	TimeoutSec  int
}

// ContainerArgs 只生成断网、只读、用完即弃的容器参数，不启动守护进程。
func ContainerArgs(spec Isolation, snapshot string) ([]string, error) {
	if spec.NetworkMode != "none" {
		return nil, errors.New("靶场必须断网")
	}
	if !spec.ReadOnly {
		return nil, errors.New("靶场快照必须只读")
	}
	if strings.TrimSpace(snapshot) == "" || strings.Contains(snapshot, "..") {
		return nil, errors.New("快照路径不合法")
	}
	mem := spec.MemoryMB
	if mem <= 0 {
		mem = 512
	}
	return []string{
		"docker", "run", "--rm",
		"--network", "none",
		"--read-only",
		"--memory", strconv.Itoa(mem) + "m",
		"--mount", "type=bind,src=" + snapshot + ",dst=/src,readonly",
		"canglong-arena",
		"audit", "--path", "/src", "--vulncheck=false",
	}, nil
}

// LoadFixture 读取一个夹具目录里的 manifest.yaml。
func LoadFixture(dir string) (Fixture, error) {
	text, err := os.ReadFile(filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		return Fixture{}, err
	}
	fx, err := parseManifest(string(text))
	if err != nil {
		return Fixture{}, err
	}
	if fx.Network != "none" {
		return Fixture{}, errors.New("夹具必须声明 network_mode: none")
	}
	fx.Vulnerable = filepath.Join(dir, fx.Vulnerable)
	fx.Patched = filepath.Join(dir, fx.Patched)
	return fx, nil
}

// DiscoverFixtures 从仓库里的 arena/fixtures 读取全部夹具。
func DiscoverFixtures() ([]Fixture, error) {
	root := fixturesRoot()
	if root == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Fixture
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		fx, err := LoadFixture(filepath.Join(root, entry.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, fx)
	}
	return out, nil
}

// ReplayAll 并发回放夹具。每个快照只跑进程内审计器，不访问网络。
func ReplayAll(parent context.Context, fixtures []Fixture) ([]Receipt, error) {
	if len(fixtures) == 0 {
		return nil, nil
	}
	receipts := make([]Receipt, len(fixtures))
	errs := make([]error, len(fixtures))
	var wg sync.WaitGroup
	for i := range fixtures {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			receipts[i], errs[i] = Replay(parent, fixtures[i])
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return receipts, err
		}
	}
	return receipts, nil
}

// Replay 对缺陷快照和修复快照各跑一次审计，并按标注计算 TP、FN、FP。
func Replay(parent context.Context, fx Fixture) (Receipt, error) {
	if fx.Network != "none" && fx.Network != "" {
		return Receipt{}, errors.New("回放拒绝非断网夹具")
	}
	timeout := time.Duration(fx.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	started := time.Now()
	vulnerable, err := confirmedAlerts(ctx, fx.Vulnerable)
	if err != nil {
		return Receipt{}, err
	}
	patched, err := confirmedAlerts(ctx, fx.Patched)
	if err != nil {
		return Receipt{}, err
	}
	rec := Receipt{CaseID: fx.ID, Alerts: vulnerable, Patched: patched, LatencyMs: time.Since(started).Milliseconds()}
	for _, want := range fx.Expected {
		if matchAny(vulnerable, want) {
			rec.TP++
		} else {
			rec.FN++
		}
	}
	rec.FP = len(patched)
	return rec, nil
}

// BaselineFromReceipts 把当前审计器在夹具上的结果收成门禁基线。
func BaselineFromReceipts(receipts []Receipt) ArenaMetrics {
	var p0TP, p0FN, tp, fn, fp, neg int
	var latency float64
	for _, rec := range receipts {
		tp += rec.TP
		fn += rec.FN
		fp += rec.FP
		neg++
		latency += float64(rec.LatencyMs)
		p0TP += rec.TP
		p0FN += rec.FN
	}
	metrics := ArenaMetrics{AvgTokens: 40, RecallStdDev: 0}
	if n := p0TP + p0FN; n > 0 {
		metrics.P0Recall = float64(p0TP) / float64(n)
	}
	if n := tp + fn; n > 0 {
		metrics.OverallRecall = float64(tp) / float64(n)
	}
	if neg > 0 {
		metrics.FalsePosRate = float64(fp) / float64(neg)
		metrics.AvgLatencyMs = latency / float64(neg)
	}
	return metrics
}

func confirmedAlerts(ctx context.Context, root string) ([]Alert, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prog, err := facts.Extract(ctx, root, facts.Options{})
	if err != nil {
		return nil, err
	}
	var alerts []Alert
	for _, domain := range []string{"injection", "path", "network", "crypto", "secret", "exposure"} {
		for _, hypothesis := range rules.ForDomainRound(prog, domain, 1) {
			verdict := verify.Verify(prog, hypothesis)
			if verdict.Status != "confirmed" {
				continue
			}
			alerts = append(alerts, Alert{
				CWE: hypothesis.CWE, File: hypothesis.File, Symbol: hypothesis.FuncName,
				Line: hypothesis.Line, RuleID: hypothesis.RuleID,
			})
		}
	}
	return alerts, nil
}

func matchAny(alerts []Alert, want ExpectedFinding) bool {
	for _, alert := range alerts {
		if alert.CWE != want.CWE {
			continue
		}
		if !sameFile(alert.File, want.File) {
			continue
		}
		if want.Symbol != "" && alert.Symbol != want.Symbol {
			continue
		}
		if want.LineEnd > 0 && (alert.Line < want.LineStart || alert.Line > want.LineEnd) {
			continue
		}
		return true
	}
	return false
}

func sameFile(got, want string) bool {
	got = filepath.ToSlash(got)
	want = filepath.ToSlash(want)
	return got == want || strings.HasSuffix(got, "/"+want) || strings.HasSuffix(want, "/"+got)
}

// RepoRoot 是包含 arena/fixtures 的仓库根目录。找不到时返回空字符串。
func RepoRoot() string {
	root := fixturesRoot()
	if root == "" {
		return ""
	}
	return filepath.Dir(filepath.Dir(root))
}

func fixturesRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for i := 0; i < 6; i++ {
		candidate := filepath.Join(dir, "arena", "fixtures")
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func parseManifest(text string) (Fixture, error) {
	var fx Fixture
	var current *ExpectedFinding
	for _, line := range strings.Split(text, "\n") {
		raw := strings.TrimRight(line, "\r")
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "- ") {
			fx.Expected = append(fx.Expected, ExpectedFinding{})
			current = &fx.Expected[len(fx.Expected)-1]
			trim = strings.TrimSpace(strings.TrimPrefix(trim, "- "))
		}
		key, val, ok := strings.Cut(trim, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if current != nil && strings.HasPrefix(raw, " ") {
			switch key {
			case "cwe":
				current.CWE = val
			case "file":
				current.File = val
			case "symbol":
				current.Symbol = val
			case "line_start":
				current.LineStart, _ = strconv.Atoi(val)
			case "line_end":
				current.LineEnd, _ = strconv.Atoi(val)
			}
			continue
		}
		current = nil
		switch key {
		case "case_id":
			fx.ID = val
		case "severity":
			fx.Severity = val
		case "language":
			fx.Language = val
		case "repo_snapshot":
			fx.Vulnerable = val
		case "patched_snapshot":
			fx.Patched = val
		case "network_mode":
			fx.Network = val
		case "timeout_sec":
			fx.TimeoutSec, _ = strconv.Atoi(val)
		case "memory_mb":
			fx.MemoryMB, _ = strconv.Atoi(val)
		}
	}
	if fx.ID == "" || fx.Vulnerable == "" || fx.Patched == "" {
		return Fixture{}, errors.New("夹具清单缺少编号或快照")
	}
	if len(fx.Expected) == 0 {
		return Fixture{}, errors.New("夹具清单缺少正样本标注")
	}
	return fx, nil
}

func recallStdDev(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum float64
	for _, sample := range samples {
		sum += sample
	}
	mean := sum / float64(len(samples))
	var variance float64
	for _, sample := range samples {
		delta := sample - mean
		variance += delta * delta
	}
	return math.Sqrt(variance / float64(len(samples)))
}
