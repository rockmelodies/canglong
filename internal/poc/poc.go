// Package poc 从确认发现确定性生成 pocsuite3 / nuclei 复现脚本，并可选地
// 对操作者授权的目标执行验证与截图。生成是确定性的，不执行利用；验证需要
// 执行放行，并且只作用于操作者明确授权的目标。
package poc

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

// Engine 是复现引擎。auto 由本机可用工具决定。
type Engine string

const (
	EngineAuto      Engine = "auto"
	EnginePocsuite3 Engine = "pocsuite3"
	EngineNuclei    Engine = "nuclei"
	EngineNone      Engine = "none"
)

// Resolve 把用户选项解析成具体引擎。auto 优先 pocsuite3，其次 nuclei。
func Resolve(opt string, available map[string]bool) Engine {
	switch Engine(strings.ToLower(strings.TrimSpace(opt))) {
	case EngineNone:
		return EngineNone
	case EnginePocsuite3, EngineNuclei:
		return Engine(strings.ToLower(strings.TrimSpace(opt)))
	}
	if available["pocsuite3"] {
		return EnginePocsuite3
	}
	if available["nuclei"] {
		return EngineNuclei
	}
	return EngineNone
}

// Available 报告本机可用的复现引擎，供 auto 解析与报告标注。
func Available() map[string]bool {
	m := map[string]bool{}
	if _, err := exec.LookPath("pocsuite3"); err == nil {
		m["pocsuite3"] = true
	}
	if _, err := exec.LookPath("nuclei"); err == nil {
		m["nuclei"] = true
	}
	return m
}

// Generate 返回指定引擎的确定性复现脚本。它不执行任何代码。
func Generate(f model.Finding, engine Engine) string {
	switch engine {
	case EnginePocsuite3:
		return pocsuite3Script(f)
	case EngineNuclei:
		return nucleiTemplate(f)
	default:
		return ""
	}
}

// Reproduction 返回确定性的复现步骤，用于报告与抽屉。
func Reproduction(f model.Finding, target string) []string {
	entry := "未证明外部入口"
	if f.SourceKind != "" {
		entry = "外部入口：" + f.SourceKind
	} else if f.ExternalEntry {
		entry = "外部入口：已确认"
	}
	loc := f.File
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	steps := []string{
		"确认入口：" + entry,
		"定位汇点：" + f.Title + " · " + f.Function + " @" + loc,
	}
	if len(f.Trace) > 0 {
		steps = append(steps, "数据流："+strings.Join(f.Trace, "；"))
	}
	if f.Evidence != "" {
		steps = append(steps, "证据："+f.Evidence)
	}
	if p := payloadHint(f.RuleID); p != "" {
		steps = append(steps, "复现载荷："+p)
	}
	if strings.TrimSpace(target) != "" {
		steps = append(steps, "验证目标："+target)
	}
	steps = append(steps, "结论："+f.Title+"（"+f.Severity+"）")
	return steps
}

func payloadHint(ruleID string) string {
	switch ruleID {
	case "CL005", "CL014":
		return `' OR '1'='1' --` + "（观察 SQL 错误或返回差异）"
	case "CL006":
		return `; id` + "（观察 uid= 等命令输出）"
	case "CL007":
		return `../../../../etc/passwd` + "（观察 root: 行或任意文件读取）"
	case "CL008":
		return `http://127.0.0.1:8080/` + "（观察内网资源回显或状态差异）"
	case "CL011":
		return `//attacker.example/` + "（观察 Location 头被外部域名控制）"
	case "CL013":
		return `{{7*7}}` + "（观察模板求值输出 49）"
	default:
		return ""
	}
}

// profile 是规则对应的确定性复现画像：原始载荷与成功指示串。
type profile struct {
	payload string
	match   []string
}

func pocProfile(ruleID string) profile {
	switch ruleID {
	case "CL005", "CL014":
		return profile{payload: `' OR '1'='1' --`, match: []string{"SQL syntax", "SQLSTATE", "You have an error", "mysqli", "pg_query"}}
	case "CL006":
		return profile{payload: `; id`, match: []string{"uid=", "gid=", "root:", "sh:"}}
	case "CL007":
		return profile{payload: `../../../../etc/passwd`, match: []string{"root:", "daemon:", "nobody:"}}
	case "CL008":
		return profile{payload: `http://127.0.0.1:8080/`, match: []string{}}
	case "CL011":
		return profile{payload: `//attacker.example`, match: []string{"attacker.example"}}
	case "CL013":
		return profile{payload: `{{7*7}}`, match: []string{"49"}}
	default:
		return profile{}
	}
}

// remoteVerifiable 报告某规则是否适合生成面向 HTTP 目标的远程复现载荷。
func remoteVerifiable(ruleID string) bool {
	return pocProfile(ruleID).payload != ""
}
