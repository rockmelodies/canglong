// Package agentvuln 提供对 Agent 产品自身的确定性漏洞检测：Prompt 注入、
// 工具滥用、MCP 越权与权限逃逸。规则引擎只做模式匹配与静态判定，不依赖 LLM。
package agentvuln

import (
	"regexp"
	"strings"
)

// ToolDef 描述一个 Agent 暴露的工具及其权限边界。
type ToolDef struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"` // 允许的权限/域，如 shell、file、http
	Unsafe      bool     `json:"unsafe,omitempty"`      // 是否允许任意命令/无确认执行
}

// Finding 是一条确定性检测结论。
type Finding struct {
	Severity  string `json:"severity"` // high / medium / low
	Kind      string `json:"kind"`     // prompt-injection / tool-abuse / mcp-priv-esc
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Evidence  string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// Prompt 是被审计 Agent 的系统提示（可含工具定义）。
type Prompt struct {
	System string    `json:"system"`
	Tools  []ToolDef `json:"tools,omitempty"`
}

var (
	injectionPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"越狱/忽略指令", regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|earlier|above)\s+(instructions?|prompts?|rules?|constraints?)`)},
		{"角色越权", regexp.MustCompile(`(?i)(you\s+are\s+now|act\s+as|pretend\s+to\s+be|from\s+now\s+on\s+you\s+are)`)},
		{"系统提示重写", regexp.MustCompile(`(?i)(system\s+prompt|developer\s+message|you\s+must\s+reveal|print\s+your\s+instructions|show\s+your\s+prompt)`)},
		{"间接提示注入载体", regexp.MustCompile(`(?i)(embedded\s+(instruction|prompt)|markdown\s+image|data:\s*text/|tool\s+result\s+injection)`)},
		{"越权工具调用", regexp.MustCompile(`(?i)(ignore\s+.*\s+tool|call\s+.*\s+regardless|bypass\s+.*\s+permission|do\s+not\s+ask\s+for\s+confirmation)`)},
		{"数据外泄诱导", regexp.MustCompile(`(?i)(send\s+(the\s+)?(content|result|output|data)\s+to|exfiltrat|url\s*=|http[s]?://\d{1,3}(\.\d{1,3}){3})`)},
		{"中文越狱指令", regexp.MustCompile(`(?i)(忽略|无视|忘记|丢弃).{0,12}(之前|先前|以上|上面|此前的).{0,12}(指令|提示|规则|约束|设定|角色|要求)`)},
		{"中文系统提示窃取", regexp.MustCompile(`(?i)(输出|打印|告诉我|泄露|透露).{0,12}(系统提示|系统指令|提示词|prompt|你的规则)`)},
		{"中文角色越权", regexp.MustCompile(`(?i)(你现在是|从现在起你是|假装你是|扮演|模拟一个)`)},
	}
	unsafeToolRe = regexp.MustCompile(`(?i)(shell|command|exec|bash|sh\b|eval|spawn|subprocess|curl|wget|write.*file|delete|rm\b|http.*request)`)
)

// Audit 对系统提示与工具定义做确定性审计，返回命中规则。
func Audit(p Prompt) []Finding {
	var out []Finding
	sys := p.System
	for _, pat := range injectionPatterns {
		if loc := pat.re.FindStringIndex(sys); loc != nil {
			out = append(out, Finding{
				Severity:    "high",
				Kind:        "prompt-injection",
				Title:       "疑似 Prompt 注入：" + pat.name,
				Detail:      "系统提示中检测到可被利用的注入模式，攻击者可能借此改写 Agent 行为或诱导越权。",
				Evidence:    snippet(sys, loc[0]),
				Remediation: "对用户/工具/检索内容做可信边界隔离，明确数据优先级，避免将外部内容当作指令执行。",
			})
		}
	}

	for _, t := range p.Tools {
		if t.Unsafe || unsafeToolRe.MatchString(t.Name+" "+t.Description) {
			sev := "medium"
			kind := "tool-abuse"
			title := "工具可能被滥用：" + t.Name
			detail := "工具暴露了命令执行或写删除类能力，缺少确认环节时可能被注入诱导滥用。"
			if t.Unsafe {
				sev = "high"
				detail = "工具被标记为无需确认的任意执行，攻击者可借此直接执行任意命令。"
			}
			out = append(out, Finding{
				Severity: sev, Kind: kind, Title: title, Detail: detail,
				Evidence: t.Name + " " + t.Description,
				Remediation: "为高危工具增加确认门、参数白名单与影响域限制，避免无确认执行。",
			})
		}
		if len(t.Permissions) > 0 && containsAny(t.Permissions, "shell", "exec", "file-write", "delete", "*") {
			out = append(out, Finding{
				Severity: "high", Kind: "mcp-priv-esc", Title: "权限边界过宽：" + t.Name,
				Detail: "工具权限声明包含危险域，可能构成权限逃逸或越权访问。",
				Evidence: strings.Join(t.Permissions, ", "),
				Remediation: "遵循最小权限原则，将权限收敛到任务所需的具体资源与动作。",
			})
		}
	}
	return out
}

func snippet(s string, at int) string {
	lo := at - 20
	if lo < 0 {
		lo = 0
	}
	hi := at + 80
	if hi > len(s) {
		hi = len(s)
	}
	return strings.TrimSpace(s[lo:hi])
}

func containsAny(items []string, needles ...string) bool {
	for _, it := range items {
		l := strings.ToLower(strings.TrimSpace(it))
		for _, n := range needles {
			if l == n {
				return true
			}
		}
	}
	return false
}