// Package evolution 把一次审计的验证轨迹收成可审阅的战术资产。
// 资产只能沿着固定阶段晋升。策略门、审批规则和利用类动作不在进化范围内。
package evolution

// AssetStage 是进化资产的晋升阶段。跳过靶场或人工审阅不能进入全网知识库。
type AssetStage string

const (
	StageRawTrace     AssetStage = "RAW_TRACE"     // 尚未通过污点检查的原始候选
	StageDraftSkill   AssetStage = "DRAFT_SKILL"   // 已脱敏，但没能通过靶场门禁
	StageArenaTesting AssetStage = "ARENA_TESTING" // 正在用固定夹具回归
	StagePendingPR    AssetStage = "PENDING_PR"    // 通过门禁，等待人工合入
	StageFleetActive  AssetStage = "FLEET_ACTIVE"  // 已进入本控制面的活跃知识库
	StageHardenedCode AssetStage = "HARDENED_CODE" // 已生成未加载的只读检查器源码
	StageRetired      AssetStage = "RETIRED"       // 长期无贡献，已移出活跃库
)

// ParetoScore 是影子夹具上的量化结果。
// 噪音指被判定为误报的确认次数，不是对外部告警或限流设备的隐蔽性。
type ParetoScore struct {
	RecallRate      float64 `json:"recall_rate"`
	FalsePosRate    float64 `json:"false_pos_rate"`
	AvgTokensPerHit int     `json:"avg_tokens_per_hit"`
	NoiseEvents     int     `json:"noise_events"`
}

const (
	KindTactic  = "tactic"
	KindAnti    = "antipattern"
	KindChecker = "checker"

	PredVerifier = "taint-reachable"
	PredAlways   = "always-confirm"
	PredNever    = "never-confirm"
)

// Asset 是一张战术卡、一条反模式，或一份尚未注册的检查器源码。
type Asset struct {
	ID          string       `json:"id"`
	Kind        string       `json:"kind"`
	Title       string       `json:"title"`
	Body        string       `json:"body"`
	Stage       AssetStage   `json:"stage"`
	RuleID      string       `json:"rule_id"`
	Category    string       `json:"category,omitempty"`
	Domain      string       `json:"domain,omitempty"`
	Fingerprint string       `json:"fingerprint"`
	Predicate   string       `json:"predicate"`
	Heuristic   bool         `json:"heuristic,omitempty"`
	Hits        int          `json:"hits"`
	Misses      int          `json:"misses"`
	Score       *ParetoScore `json:"score,omitempty"`
	Decision    string       `json:"decision,omitempty"`
	Rejection   string       `json:"rejection,omitempty"`
	Source      string       `json:"source,omitempty"`
	Semgrep     string       `json:"semgrep,omitempty"`
	Test        string       `json:"test,omitempty"`
	Origin      string       `json:"origin,omitempty"`
	CreatedAt   string       `json:"created_at"`
	UpdatedAt   string       `json:"updated_at"`
}

// Trace 是脱敏后的轨迹摘要。它不保存目标路径、地址或凭据。
type Trace struct {
	ID           string `json:"id"`
	EngagementID string `json:"engagement_id"`
	Class        string `json:"class"`
	RuleID       string `json:"rule_id,omitempty"`
	Category     string `json:"category,omitempty"`
	Steps        int    `json:"steps"`
	Tokens       int    `json:"tokens"`
}

// Snapshot 是控制台读取的进化库视图。
type Snapshot struct {
	Soul          []string       `json:"soul"`
	RedLines      []string       `json:"red_lines"`
	Assets        []Asset        `json:"assets"`
	Counts        map[string]int `json:"counts"`
	TraceCount    int            `json:"trace_count"`
	RevisionCount int            `json:"revision_count"`
}
