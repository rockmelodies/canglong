// Package verify 是独立于假设生成的确定性裁决层。
package verify

import (
	"fmt"
	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

func Verify(p *facts.Program, h model.Hypothesis) model.Verdict {
	v := model.Verdict{
		HypothesisID: h.ID,
		RuleID:       h.RuleID,
		FuncName:     h.FuncName,
	}
	switch h.Kind {
	case "supply":
		v.Status = "confirmed"
		v.Reachable = true
		v.Trace = []string{"govulncheck 的调用图结果是确定性事实，允许升级为发现"}
		return v
	case "external":
		v.Status = "likely"
		v.Trace = []string{"外部静态扫描只构成假设，未经过本系统的污点或结构复核，不能升级为确认"}
		return v
	case "structural":
		return structural(p, h, v)
	default:
		return taint(p, h, v)
	}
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
			v.Trace = []string{"重新检查后未再找到该硬编码字面量，驳回"}
			return v
		}
		ok, _ := reachable(p, h.FuncID)
		v.Reachable = h.FuncID == "" || ok
		if v.Reachable {
			v.Status = "confirmed"
			v.Trace = []string{"字面量仍在源码中，且位于包级作用域或可达函数内"}
		} else {
			v.Status = "likely"
			v.Trace = []string{"字面量存在，但所在函数从入口不可达，降为待复核"}
		}
		return v
	}
	if h.Sink == "tls-skip" || h.Sink == "perm-world" || h.Sink == "server-timeout" {
		if !hasMarker(p, h) {
			v.Status = "rejected"
			v.Trace = []string{"结构标记无法复现，驳回"}
			return v
		}
		return reachVerdict(p, h, v, "结构模式可以复现")
	}
	call := p.FindCall(h.File, h.Line, h.Sink, h.FuncID)
	if call == nil {
		v.Status = "rejected"
		v.Trace = []string{"未能在同一位置复现该调用，驳回"}
		return v
	}
	return reachVerdict(p, h, v, "调用仍然存在")
}

func taint(p *facts.Program, h model.Hypothesis, v model.Verdict) model.Verdict {
	call := p.FindCall(h.File, h.Line, h.Sink, h.FuncID)
	if call == nil {
		v.Status = "blocked"
		v.Trace = []string{"验证器找不到假设指向的调用"}
		return v
	}
	args := selected(call, h.ArgIndexes)
	if len(args) == 0 {
		v.Status = "blocked"
		v.Trace = []string{"汇点参数索引越界，无法裁决"}
		return v
	}
	if allConst(args) {
		v.Status = "rejected"
		v.Reachable, _ = reachable(p, h.FuncID)
		v.Trace = []string{"汇点参数全部为常量，数据流条件不可满足，驳回"}
		return v
	}
	ok, fn := reachable(p, h.FuncID)
	v.Reachable = ok
	hot := false
	for _, a := range args {
		if a.Tainted || a.Kind == "source" {
			hot = true
			break
		}
	}
	switch {
	case hot && ok:
		v.Status = "confirmed"
		who := "入口"
		if fn != nil && fn.Handler {
			who = "HTTP 处理函数"
		}
		v.Trace = []string{fmt.Sprintf("参数携带外部输入污点，且函数可从%s到达", who)}
	case hot && !ok:
		v.Status = "likely"
		v.Trace = []string{"参数带有污点，但函数从 main、init 或 HTTP 入口不可达，降为待复核"}
	default:
		v.Status = "likely"
		v.Trace = []string{"参数不是常量，但没有证明它来自外部输入，保留为待复核"}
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
		v.Trace = []string{reason + "，所在函数可达"}
	} else {
		v.Status = "likely"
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
	for _, a := range args {
		if !a.Const {
			return false
		}
	}
	return true
}
