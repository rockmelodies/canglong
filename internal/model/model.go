// Package model 定义审计任务、假设、裁决与事件的共享结构。
// LLM 与规则引擎只能产出假设；只有验证器的裁决能升级为发现。
package model

// Options 是一次审计的边界。预算用秒，超时后保留检查点并结束本轮。
// MaxRounds 控制编排轮次：第一轮只跑高信号规则，后续轮次再展开启发式规则。
// EnableTriage 打开模型复核对，模型只补充意见，不改变验证器裁决。
type Options struct {
	BudgetSeconds   int      `json:"budget_seconds"`
	MaxRounds       int      `json:"max_rounds,omitempty"`
	IncludeTests    bool     `json:"include_tests"`
	EnableGosec     bool     `json:"enable_gosec"`
	EnableVulncheck bool     `json:"enable_vulncheck"`
	EnableTriage    bool     `json:"enable_triage,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	WorkspaceID     string   `json:"workspace_id,omitempty"`
	Paths           []string `json:"paths,omitempty"`
	Ignore          []string `json:"ignore,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	CWEs            []string `json:"cwes,omitempty"`
	TacticalPacks   []string `json:"tactical_packs,omitempty"`
	MCPServerIDs    []string `json:"mcp_server_ids,omitempty"`
	LLMProviderID   string   `json:"llm_provider_id,omitempty"`
	ChangedOnly     bool     `json:"changed_only,omitempty"`
	Languages       []string `json:"languages,omitempty"`
	TacticalCards   []TacticalCard `json:"tactical_cards,omitempty"`
	// VerificationEngine 选择漏洞复现引擎：auto / pocsuite3 / nuclei / none。
	// VerifyTarget 是可选的运行中目标 URL，用于实际验证与截图。
	VerificationEngine string `json:"verification_engine,omitempty"`
	VerifyTarget       string `json:"verify_target,omitempty"`
	// Capabilities 是全链路能力域选择（web-blackbox / whitebox / rev / pwn /
	// social / agent-vuln）。空表示使用当前默认能力集。
	Capabilities []string `json:"capabilities,omitempty"`
}

// Engagement 是一次面向目标代码的审计任务。
type Engagement struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Target    string  `json:"target"`
	Status    string  `json:"status"`
	Stage     string  `json:"stage"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
	Error     string  `json:"error,omitempty"`
	Options   Options `json:"options"`
	OwnerID   string  `json:"owner_id,omitempty"`
	Owner     string  `json:"owner,omitempty"`
	Team      string  `json:"team,omitempty"`
}

// FactSummary 是与模型无关的程序事实摘要。
type FactSummary struct {
	Files    int      `json:"files"`
	Funcs    int      `json:"funcs"`
	Calls    int      `json:"calls"`
	Module   string   `json:"module,omitempty"`
	Requires []string `json:"requires,omitempty"`
	Entries  []string `json:"entries,omitempty"`
	Notes    []string `json:"notes,omitempty"`
}

// Goal 是规划器下发的领域目标。执行器只领取自己的目标，不接收逐步指令。
// Status 记录目标的收口状态：open 仍在检查、met 覆盖完整、exhausted 仍有缺口但预算或规则已用尽。
type Goal struct {
	ID       string    `json:"id"`
	Domain   string    `json:"domain"`
	Title    string    `json:"title"`
	Brief    string    `json:"brief"`
	Status   string    `json:"status,omitempty"`
	Round    int       `json:"round,omitempty"`
	Coverage *Coverage `json:"coverage,omitempty"`
}

// Hypothesis 是待验证的漏洞假设，本身不是结论。
type Hypothesis struct {
	ID          string `json:"id"`
	GoalID      string `json:"goal_id,omitempty"`
	RuleID      string `json:"rule_id"`
	Domain      string `json:"domain"`
	Kind        string `json:"kind"` // taint, structural, heuristic, supply, external
	Source      string `json:"source,omitempty"`
	Status      string `json:"status,omitempty"` // open, confirmed, likely, rejected, blocked
	Fingerprint string `json:"fingerprint,omitempty"`
	Round       int    `json:"round,omitempty"`
	Category    string `json:"category,omitempty"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	CWE         string `json:"cwe,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	FuncID      string `json:"func_id,omitempty"`
	FuncName    string `json:"func_name,omitempty"`
	Sink        string `json:"sink,omitempty"`
	ArgIndexes  []int  `json:"arg_indexes,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// Verdict 是验证器对单条假设的确定性裁决。
type Verdict struct {
	ID            string   `json:"id"`
	HypothesisID  string   `json:"hypothesis_id"`
	RuleID        string   `json:"rule_id"`
	FuncName      string   `json:"func_name,omitempty"`
	Status        string   `json:"status"` // confirmed, likely, rejected, blocked
	Confidence    string   `json:"confidence,omitempty"` // high, medium, low
	Reachable     bool     `json:"reachable"`
	Sanitized     bool     `json:"sanitized,omitempty"`
	SourceKind    string   `json:"source_kind,omitempty"`
	ExternalEntry bool     `json:"external_entry,omitempty"`
	Trace         []string `json:"trace"`
}

// Finding 是裁决通过后才允许出现的发现。
type Finding struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	Domain      string    `json:"domain"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"` // confirmed, needs-review
	CWE         string    `json:"cwe,omitempty"`
	File        string    `json:"file,omitempty"`
	Line        int       `json:"line,omitempty"`
	Function    string    `json:"function,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
	Remediation string    `json:"remediation"`
	Narrative   string    `json:"narrative,omitempty"`
	Source      string    `json:"source,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Round       int       `json:"round,omitempty"`
	Reachable   bool      `json:"reachable"`
	ExternalEntry bool    `json:"external_entry,omitempty"`
	SourceKind  string    `json:"source_kind,omitempty"`
	Trace       []string  `json:"trace,omitempty"`
	PoC         *PoC      `json:"poc,omitempty"`
	Reproduction []string `json:"reproduction,omitempty"`
	GoalID      string    `json:"goal_id,omitempty"`
	Advisory    *Advisory `json:"advisory,omitempty"`
}

// PoC 是确定性生成的复现脚本与验证结果。它只编码复现证据，不自动执行利用；
// 实际验证需要执行放行，并且只作用于操作者授权的目标。
type PoC struct {
	Engine      string   `json:"engine"`                // pocsuite3 / nuclei
	Script      string   `json:"script"`                // 生成的脚本内容
	Target      string   `json:"target,omitempty"`      // 验证目标 URL
	Status      string   `json:"status"`                // generated / verified / failed / skipped
	Verified    bool     `json:"verified"`
	Output      string   `json:"output,omitempty"`      // 验证输出（截断）
	Screenshot  string   `json:"screenshot,omitempty"`  // 截图文件名或引用
	Pcap        string   `json:"pcap,omitempty"`        // 验证抓包命令与预期流量
	Suricata    []string `json:"suricata,omitempty"`    // 确定性生成的 Suricata 检测规则
	GeneratedAt string   `json:"generated_at,omitempty"`
}

// TacticalCard is a matched knowledge-base card. It guides the audit and is
// shown in the report; it never changes a deterministic verdict.
type TacticalCard struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	Languages      []string `json:"languages,omitempty"`
	Frameworks     []string `json:"frameworks,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	CWEs           []string `json:"cwes,omitempty"`
	Fingerprints   []string `json:"fingerprints,omitempty"`
	AttackPatterns []string `json:"attack_patterns,omitempty"`
	FalsifyChecks  []string `json:"falsify_checks,omitempty"`
	OracleCriteria []string `json:"oracle_criteria,omitempty"`
	Remediation    string   `json:"remediation,omitempty"`
}

// Advisory 是模型对发现的复核意见。它不改变验证器的裁决。
type Advisory struct {
	Verdict   string `json:"verdict"` // supports, questions, unknown
	Priority  string `json:"priority,omitempty"` // high, medium, low
	Rationale string `json:"rationale"`
	Source    string `json:"source,omitempty"`
}

// SinkCoverage 统计一个汇点类别在一个安全域内的覆盖情况。
type SinkCoverage struct {
	Category   string `json:"category"`
	Surfaces   int    `json:"surfaces"`
	Hypotheses int    `json:"hypotheses"`
	Confirmed  int    `json:"confirmed"`
	Likely     int    `json:"likely"`
	Rejected   int    `json:"rejected"`
	Uncovered  int    `json:"uncovered"`
}

// Coverage 是一个领域目标的覆盖账本。没有覆盖证据的领域不能算干净。
type Coverage struct {
	GoalID     string         `json:"goal_id"`
	Domain     string         `json:"domain"`
	Categories []SinkCoverage `json:"categories"`
	Surfaces   int            `json:"surfaces"`
	Hypotheses int            `json:"hypotheses"`
	Uncovered  int            `json:"uncovered"`
	Complete   bool           `json:"complete"`
	Gaps       []string       `json:"gaps,omitempty"`
}

// Round 记录一轮编排的产出，用于回放。
type Round struct {
	Index     int      `json:"index"`
	Goals     []string `json:"goals,omitempty"`
	New       int      `json:"new"`
	Confirmed int      `json:"confirmed"`
	Likely    int      `json:"likely"`
	Rejected  int      `json:"rejected"`
	Notes     []string `json:"notes,omitempty"`
}

// Approval 是高影响动作前的人工审批门。
type Approval struct {
	ID            string `json:"id"`
	FindingID     string `json:"finding_id"`
	Kind          string `json:"kind"` // signoff, execution
	FindingTitle  string `json:"finding_title,omitempty"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	Location      string `json:"location,omitempty"`
	Context       string `json:"context,omitempty"`
	ActionPreview string `json:"action_preview,omitempty"`
	Status        string `json:"status"` // pending, approved, rejected
	Reason        string `json:"reason"`
	Comment       string `json:"comment,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

// Step 是受治理战役中的一步。Kind 受策略约束，利用类动作会被拒绝。
type Step struct {
	ID            string `json:"id"`
	FindingID     string `json:"finding_id"`
	Phase         string `json:"phase"`
	Title         string `json:"title"`
	Kind          string `json:"kind"`
	Status        string `json:"status"` // pending, done, blocked
	Detail        string `json:"detail,omitempty"`
	NeedsApproval bool   `json:"needs_approval"`
}

// Campaign 把已确认发现编排成可追溯的验证链，而不是自动利用链。
type Campaign struct {
	ID    string `json:"id"`
	Steps []Step `json:"steps"`
}

// Node 与 Edge 构成以目标为中心的记忆图。
type Node struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	GoalID string `json:"goal_id,omitempty"`
	Title  string `json:"title"`
	Ref    string `json:"ref,omitempty"`
	Status string `json:"status,omitempty"`
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"`
}

type MemoryGraph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Event 是可回放的审计事件。
type Event struct {
	ID      string `json:"id"`
	Time    string `json:"time"`
	Agent   string `json:"agent"`
	Stage   string `json:"stage"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// Stats 汇总验证层的过滤效果。
type Stats struct {
	Hypotheses int     `json:"hypotheses"`
	Confirmed  int     `json:"confirmed"`
	Likely     int     `json:"likely"`
	Rejected   int     `json:"rejected"`
	Blocked    int     `json:"blocked"`
	Findings   int     `json:"findings"`
	Rounds     int     `json:"rounds"`
	Uncovered  int     `json:"uncovered"`
	Advised    int     `json:"advised"`
	Precision  float64 `json:"precision"`
	DurationMS int64   `json:"duration_ms"`
}

// Result 是一次审计的完整快照，可直接持久化与回放。
type Result struct {
	Engagement     Engagement   `json:"engagement"`
	Summary        FactSummary  `json:"summary"`
	Goals          []Goal       `json:"goals"`
	Hypotheses     []Hypothesis `json:"hypotheses"`
	Verdicts       []Verdict    `json:"verdicts"`
	Findings       []Finding    `json:"findings"`
	Approvals      []Approval   `json:"approvals"`
	Campaign       *Campaign    `json:"campaign,omitempty"`
	Coverage       []Coverage    `json:"coverage,omitempty"`
	Rounds         []Round       `json:"rounds,omitempty"`
	TacticalCards  []TacticalCard `json:"tactical_cards,omitempty"`
	Memory         MemoryGraph   `json:"memory"`
	Events         []Event      `json:"events"`
	Stats          Stats        `json:"stats"`
	ReportMarkdown string       `json:"report_markdown,omitempty"`
}

// Summary 用于任务列表，避免把事件和记忆整包返回。
type Summary struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Target     string  `json:"target"`
	Status     string  `json:"status"`
	Stage      string  `json:"stage"`
	UpdatedAt  string  `json:"updated_at"`
	Confirmed  int     `json:"confirmed"`
	Likely     int     `json:"likely"`
	Rejected   int     `json:"rejected"`
	Findings   int     `json:"findings"`
	Rounds     int     `json:"rounds"`
	Uncovered  int     `json:"uncovered"`
	Precision  float64 `json:"precision"`
	DurationMS int64   `json:"duration_ms"`
	Score      int     `json:"score"`
	Grade      string  `json:"grade"`
	OwnerID    string  `json:"owner_id,omitempty"`
	Owner      string  `json:"owner,omitempty"`
	Team       string  `json:"team,omitempty"`
}
