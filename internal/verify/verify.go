// Package verify 是独立于假设生成的确定性裁决层。
package verify

import (
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

// Verify 重放假设指向的调用或标记，重新检查常量参数、清理函数、污点和入口可达性。
// 启发式规则最多只能得到待复核，外部工具的结论也不会直接升级为确认。
func Verify(p *facts.Program, h model.Hypothesis) model.Verdict {
	v := model.Verdict{
		HypothesisID: h.ID,
		RuleID:       h.RuleID,
		FuncName:     h.FuncName,
	}
	switch h.Kind {
	case "supply":
		v.Status = "confirmed"
		v.Confidence = "high"
		v.Reachable = true
		v.Trace = []string{"govulncheck 的调用图结果是确定性事实，允许升级为发现"}
		return v
	case "external":
		v.Status = "likely"
		v.Confidence = "low"
		v.Trace = []string{"外部静态扫描只构成假设，未经过本系统的污点或结构复核，不能升级为确认"}
		return v
	case "heuristic":
		return heuristic(p, h, v)
	case "structural":
		return structural(p, h, v)
	case "native":
		return native(p, h, v)
	default:
		return taint(p, h, v)
	}
}

func native(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	root := ""
	if p != nil {
		root = p.Root
	}
	ok, confirmed, reason := facts.RecheckNative(root, facts.NativeHit{
		RuleID: h.RuleID, File: h.File, Line: h.Line, Func: h.FuncName, Sink: h.Sink,
	})
	if !ok {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{reason + "，驳回"}
		return v
	}
	v.Reachable = true
	if confirmed {
		v.Status = "confirmed"
		v.Confidence = "high"
		v.Trace = []string{reason + "。这是源码结构复核，不是利用证明"}
		return v
	}
	v.Status = "likely"
	v.Confidence = "medium"
	v.Trace = []string{reason}
	if h.Evidence != "" {
		v.Trace = append(v.Trace, "证据: "+h.Evidence)
	}
	return v
}

func verifyAuthGap(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	fn := p.FuncByID(h.FuncID)
	if fn == nil || !fn.Handler {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{"找不到对应的 HTTP 处理函数，驳回"}
		return v
	}
	v.Reachable = fn.Reachable
	if !fn.Reachable {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{"处理函数从入口不可达，驳回"}
		return v
	}
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.FuncID != fn.ID {
			continue
		}
		text := strings.ToLower(c.Sel + " " + c.Evidence + " " + c.LocalCallee)
		for _, key := range []string{"authorization", "authenticate", "authorize", "session", "jwt", "middleware", "requireauth", "checkauth"} {
			if strings.Contains(text, key) {
				v.Status = "rejected"
				v.Confidence = "high"
				v.Trace = []string{"处理函数里看到了鉴权相关调用，驳回"}
				return v
			}
		}
	}
	v.Status = "likely"
	v.Confidence = "low"
	v.Trace = []string{"敏感处理函数可达，但没有看到鉴权信号。这是启发式结果，不能单独确认"}
	return v
}

func heuristic(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	if h.RuleID == "CL016" {
		return verifyAuthGap(p, h, v)
	}
	call := p.FindCall(h.File, h.Line, h.Sink, h.FuncID)
	if call == nil {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{"未能在同一位置复现该调用，驳回"}
		return v
	}
	args := selected(call, h.ArgIndexes)
	if len(args) == 0 {
		v.Status = "blocked"
		v.Confidence = "low"
		v.Trace = []string{"汇点参数索引越界，无法裁决"}
		return v
	}
	if allConst(args) {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{"汇点参数全部为常量，启发式条件不成立，驳回"}
		return v
	}
	v.Reachable, _ = reachable(p, h.FuncID)
	v.Status = "likely"
	v.Confidence = "low"
	v.Trace = []string{"启发式规则只给出待验证方向：调用点存在且参数非常量，但没有证明它来自外部输入"}
	if hotArgs(args) {
		v.Trace = append(v.Trace, "参数带有外部输入污点，但启发式规则不单独升级为确认")
	}
	if s := firstSanitizer(args); s != "" {
		v.Sanitized = true
		v.Trace = append(v.Trace, "参数经过清理函数 "+s+"，仍需人工确认覆盖是否完整")
	}
	if h.Evidence != "" {
		v.Trace = append(v.Trace, "证据: "+h.Evidence)
	}
	return v
}

func structural(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	if h.Sink == "secret" {
		found := false
		for _, s := range p.Secrets {
			if s.File == h.File && s.Line == h.Line {
				found = true
				break
			}
		}
		if !found {
			v.Status = "rejected"
			v.Confidence = "high"
			v.Trace = []string{"重新检查后未再找到该硬编码字面量，驳回"}
			return v
		}
		ok, _ := reachable(p, h.FuncID)
		v.Reachable = h.FuncID == "" || ok
		if v.Reachable {
			v.Status = "confirmed"
			v.Confidence = "high"
			v.Trace = []string{"字面量仍在源码中，且位于包级作用域或可达函数内"}
		} else {
			v.Status = "likely"
			v.Confidence = "medium"
			v.Trace = []string{"字面量存在，但所在函数从入口不可达，降为待复核"}
		}
		return v
	}
	if h.Sink == "tls-skip" || h.Sink == "perm-world" || h.Sink == "server-timeout" || h.Sink == "cookie-insecure" || h.Sink == "cors-star" {
		if !hasMarker(p, h) {
			v.Status = "rejected"
			v.Confidence = "high"
			v.Trace = []string{"结构标记无法复现，驳回"}
			return v
		}
		return reachVerdict(p, h, v, "结构模式可以复现")
	}
	call := p.FindCall(h.File, h.Line, h.Sink, h.FuncID)
	if call == nil {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Trace = []string{"未能在同一位置复现该调用，驳回"}
		return v
	}
	if h.RuleID == "CL009" && call.PkgPath == "net/http" {
		// 裸调 ListenAndServe 本身没有超时配置的位置可复查。
		return reachVerdict(p, h, v, "调用仍然存在且未使用 http.Server 显式配置超时")
	}
	return reachVerdict(p, h, v, "调用仍然存在")
}

func taint(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	call := p.FindCall(h.File, h.Line, h.Sink, h.FuncID)
	if call == nil {
		v.Status = "blocked"
		v.Confidence = "low"
		v.Trace = []string{"验证器找不到假设指向的调用"}
		return v
	}
	args := selected(call, h.ArgIndexes)
	if len(args) == 0 {
		v.Status = "blocked"
		v.Confidence = "low"
		v.Trace = []string{"汇点参数索引越界，无法裁决"}
		return v
	}
	if allConst(args) || onlyNumeric(args) {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Reachable, _ = reachable(p, h.FuncID)
		if onlyNumeric(args) && !allConst(args) {
			v.Sanitized = true
			v.Trace = []string{"汇点参数只来自数值转换或常量，不能构成字符串注入，驳回"}
		} else {
			v.Trace = []string{"汇点参数全部为常量，数据流条件不可满足，驳回"}
		}
		return v
	}
	ok, fn := reachable(p, h.FuncID)
	v.Reachable = ok

	hot := false
	uncovered := false
	sourceKind := ""
	var sanitizers []string
	for _, a := range args {
		if !(a.Tainted || a.Kind == "source") {
			continue
		}
		hot = true
		if sourceKind == "" {
			sourceKind = a.SourceKind
		}
		if s := sanitizerCovers(h.RuleID, a.Sanitizer); s != "" {
			sanitizers = append(sanitizers, s)
		} else {
			uncovered = true
		}
	}
	v.SourceKind = sourceKind
	v.ExternalEntry = sourceKind == "http" || sourceKind == "cli" || sourceKind == "env" || sourceKind == "rpc" || sourceKind == "message"
	if hot && !uncovered && len(sanitizers) > 0 {
		v.Status = "rejected"
		v.Confidence = "high"
		v.Sanitized = true
		v.Trace = []string{"汇点参数经过 " + strings.Join(unique(sanitizers), "、") + " 清理，数据流条件不满足，驳回"}
		return v
	}

	switch {
	case hot && ok:
		v.Status = "confirmed"
		v.Confidence = "high"
		who := "入口"
		if fn != nil && fn.Handler {
			who = "HTTP 处理函数"
		}
		v.Trace = []string{fmt.Sprintf("参数携带外部输入污点，且函数可从%s到达", who)}
	case hot && !ok:
		v.Status = "likely"
		v.Confidence = "medium"
		v.Trace = []string{"参数带有污点，但函数从 main、init 或 HTTP 入口不可达，降为待复核"}
	default:
		v.Status = "likely"
		v.Confidence = "low"
		v.Trace = []string{"参数不是常量，但没有证明它来自外部输入，保留为待复核"}
	}
	if len(sanitizers) > 0 {
		v.Sanitized = true
		v.Trace = append(v.Trace, "部分参数经过 "+strings.Join(unique(sanitizers), "、")+" 清理，但仍有未清理的污点参数")
	}
	if h.Evidence != "" {
		v.Trace = append(v.Trace, "证据: "+h.Evidence)
	}
	return v
}

func reachVerdict(p *facts.Program, h model.Hypothesis, v model.Verdict, reason string) model.Verdict {
	ok, _ := reachable(p, h.FuncID)
	v.Reachable = h.FuncID == "" || ok
	if v.Reachable {
		v.Status = "confirmed"
		v.Confidence = "high"
		v.Trace = []string{reason + "，所在函数可达"}
	} else {
		v.Status = "likely"
		v.Confidence = "medium"
		v.Trace = []string{reason + "，但所在函数从入口不可达，降为待复核"}
	}
	if h.Evidence != "" {
		v.Trace = append(v.Trace, "证据: "+h.Evidence)
	}
	return v
}

func reachable(p *facts.Program, funcID string) (bool, *facts.Func) {
	fn := p.FuncByID(funcID)
	if fn == nil {
		return false, nil
	}
	return fn.Reachable, fn
}

func hasMarker(p *facts.Program, h model.Hypothesis) bool {
	for _, m := range p.Markers {
		if m.Kind == h.Sink && m.File == h.File && m.Line == h.Line {
			return true
		}
	}
	return false
}

func selected(c *facts.Call, indexes []int) []facts.Arg {
	var out []facts.Arg
	for _, i := range indexes {
		if i >= 0 && i < len(c.Args) {
			out = append(out, c.Args[i])
		}
	}
	return out
}

func allConst(args []facts.Arg) bool {
	if len(args) == 0 {
		return false
	}
	for _, a := range args {
		if !a.Const {
			return false
		}
	}
	return true
}

// onlyNumeric 表示非常量参数都经过 strconv 的数值转换。纯数字不能当作注入字符串。
func onlyNumeric(args []facts.Arg) bool {
	saw := false
	for _, a := range args {
		if a.Const {
			continue
		}
		if a.Sanitizer != "strconv" {
			return false
		}
		saw = true
	}
	return saw
}

func hotArgs(args []facts.Arg) bool {
	for _, a := range args {
		if a.Tainted || a.Kind == "source" {
			return true
		}
	}
	return false
}

func firstSanitizer(args []facts.Arg) string {
	for _, a := range args {
		if a.Sanitizer != "" {
			return a.Sanitizer
		}
	}
	return ""
}

// sanitizerCovers 判断一个清理函数是否覆盖该规则的数据流。清理是有类别的：
// 数值解析挡字符串注入和路径拼接，filepath.Base 挡目录穿越，
// HTML 转义挡输出注入。跨类别的清理不构成安全证明。
func sanitizerCovers(ruleID, sanitizer string) string {
	if sanitizer == "" {
		return ""
	}
	if sanitizer == "strconv" {
		return sanitizer
	}
	switch ruleID {
	case "CL007", "CL012":
		if sanitizer == "filepath.Base" {
			return sanitizer
		}
	case "CL013", "CL015":
		if sanitizer == "html.EscapeString" {
			return sanitizer
		}
	}
	return ""
}

func unique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
