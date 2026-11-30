// Package model 定义审计任务、假设、裁决与事件的共享结构。
// LLM 与规则引擎只能产出假设；只有验证器的裁决能升级为发现。
package model

// Options 是一次审计的边界。预算用秒，超时后保留检查点并结束本轮。
type Options struct {
	BudgetSeconds   int  `json:"budget_seconds"`
	IncludeTests    bool `json:"include_tests"`
	EnableGosec     bool `json:"enable_gosec"`
	EnableVulncheck bool `json:"enable_vulncheck"`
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
type Goal struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Title  string `json:"title"`
	Brief  string `json:"brief"`
}

// Hypothesis 是待验证的漏洞假设，本身不是结论。
type Hypothesis struct {
	ID         string `json:"id"`
	GoalID     string `json:"goal_id,omitempty"`
	RuleID     string `json:"rule_id"`
	Domain     string `json:"domain"`
	Kind       string `json:"kind"` // taint, structural, supply, external
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	CWE        string `json:"cwe,omitempty"`
	File       string `json:"file,omitempty"`
	Line       int    `json:"line,omitempty"`
	FuncID     string `json:"func_id,omitempty"`
	FuncName   string `json:"func_name,omitempty"`
	Sink       string `json:"sink,omitempty"`
	ArgIndexes []int  `json:"arg_indexes,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Verdict 是验证器对单条假设的确定性裁决。
type Verdict struct {
	ID           string   `json:"id"`
	HypothesisID string   `json:"hypothesis_id"`
	RuleID       string   `json:"rule_id"`
	FuncName     string   `json:"func_name,omitempty"`
	Status       string   `json:"status"` // confirmed, likely, rejected, blocked
	Reachable    bool     `json:"reachable"`
	Trace        []string `json:"trace"`
}

// Finding 是裁决通过后才允许出现的发现。
type Finding struct {
	ID          string   `json:"id"`
	RuleID      string   `json:"rule_id"`
	Domain      string   `json:"domain"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"` // confirmed, needs-review
	CWE         string   `json:"cwe,omitempty"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Function    string   `json:"function,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation"`
	Narrative   string   `json:"narrative,omitempty"`
	Reachable   bool     `json:"reachable"`
	Trace       []string `json:"trace,omitempty"`
	GoalID      string   `json:"goal_id,omitempty"`
}

// Approval 是高影响动作前的人工审批门。
type Approval struct {
	ID        string `json:"id"`
	FindingID string `json:"finding_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Status    string `json:"status"` // pending, approved, rejected
	Reason    string `json:"reason"`
	Comment   string `json:"comment,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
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
	Memory         MemoryGraph  `json:"memory"`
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
	Precision  float64 `json:"precision"`
	DurationMS int64   `json:"duration_ms"`
	OwnerID    string  `json:"owner_id,omitempty"`
	Owner      string  `json:"owner,omitempty"`
	Team       string  `json:"team,omitempty"`
}
