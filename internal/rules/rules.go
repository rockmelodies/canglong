// Package rules 把程序事实变成漏洞假设。假设在验证器裁决前不是发现。
package rules

import (
	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

// ForDomain 只扫描一个安全域，供对应执行器并行领取。
func ForDomain(p *facts.Program, domain string) []model.Hypothesis {
	switch domain {
	case "injection":
		return injection(p)
	case "path":
		return path(p)
	case "network":
		return network(p)
	case "crypto":
		return crypto(p)
	case "secret":
		return secrets(p)
	case "exposure":
		return exposure(p)
	default:
		return nil
	}
}

func injection(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		switch {
		case isSQL(p, c):
			if len(c.Args) == 0 {
				continue
			}
			out = append(out, hyp(p, c, "CL005", "injection", "taint", "SQL 查询由动态字符串构成", "critical", "CWE-89", []int{0}))
		case isCmd(c):
			idx := cmdIndexes(c)
			if len(idx) == 0 {
				continue
			}
			out = append(out, hyp(p, c, "CL006", "injection", "taint", "命令执行接收动态参数", "critical", "CWE-78", idx))
		}
	}
	return out
}

func path(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		if isFileSink(c) && nonConst(c, []int{0}) {
			out = append(out, hyp(p, c, "CL007", "path", "taint", "文件路径由非常量构成", "high", "CWE-22", []int{0}))
		}
		if isZipJoin(p, c) {
			out = append(out, hyp(p, c, "CL012", "path", "structural", "压缩条目名进入路径拼接", "high", "CWE-22", nil))
		}
	}
	return out
}

func network(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.PkgPath != "net/http" {
			continue
		}
		switch c.Sel {
		case "Get", "Post", "Head", "PostForm":
			if nonConst(c, []int{0}) {
				out = append(out, hyp(p, c, "CL008", "network", "taint", "出站请求目标由非常量构成", "high", "CWE-918", []int{0}))
			}
		case "NewRequest":
			if nonConst(c, []int{1}) {
				out = append(out, hyp(p, c, "CL008", "network", "taint", "出站请求目标由非常量构成", "high", "CWE-918", []int{1}))
			}
		case "NewRequestWithContext":
			if nonConst(c, []int{2}) {
				out = append(out, hyp(p, c, "CL008", "network", "taint", "出站请求目标由非常量构成", "high", "CWE-918", []int{2}))
			}
		case "Redirect":
			if len(c.Args) > 2 && nonConst(c, []int{2}) {
				out = append(out, hyp(p, c, "CL011", "network", "taint", "重定向目标由非常量构成", "medium", "CWE-601", []int{2}))
			}
		case "ListenAndServe", "ListenAndServeTLS":
			out = append(out, hyp(p, c, "CL009", "network", "structural", "HTTP 服务未设置读超时", "low", "CWE-400", nil))
		}
	}
	for _, m := range p.Markers {
		if m.Kind != "server-timeout" {
			continue
		}
		fn := p.FuncByID(m.FuncID)
		name := ""
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL009", Domain: "network", Kind: "structural", Sink: m.Kind,
			Title: "HTTP 服务未设置读超时", Severity: "low", CWE: "CWE-400",
			File: m.File, Line: m.Line, FuncID: m.FuncID, FuncName: name, Evidence: m.Evidence,
		})
	}
	return out
}

func crypto(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		switch c.PkgPath {
		case "crypto/des", "crypto/rc4":
			out = append(out, hyp(p, c, "CL002", "crypto", "structural", "使用已破损的加密算法", "medium", "CWE-327", nil))
		case "crypto/md5", "crypto/sha1":
			out = append(out, hyp(p, c, "CL002", "crypto", "structural", "使用不应用于安全场景的弱哈希", "low", "CWE-328", nil))
		case "math/rand":
			fn := p.FuncByID(c.FuncID)
			if fn != nil && fn.Sensitive {
				out = append(out, hyp(p, c, "CL004", "crypto", "structural", "安全相关函数使用了 math/rand", "medium", "CWE-338", nil))
			}
		}
	}
	for _, m := range p.Markers {
		if m.Kind != "tls-skip" {
			continue
		}
		fn := p.FuncByID(m.FuncID)
		name := ""
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL003", Domain: "crypto", Kind: "structural", Sink: m.Kind,
			Title: "TLS 关闭了证书校验", Severity: "medium", CWE: "CWE-295",
			File: m.File, Line: m.Line, FuncID: m.FuncID, FuncName: name, Evidence: m.Evidence,
		})
	}
	return out
}

func secrets(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for _, s := range p.Secrets {
		name := s.Name
		fn := p.FuncByID(s.FuncID)
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL001", Domain: "secret", Kind: "structural", Sink: "secret",
			Title: "硬编码的凭据或密钥", Severity: "high", CWE: "CWE-798",
			File: s.File, Line: s.Line, FuncID: s.FuncID, FuncName: name, Evidence: s.Evidence,
		})
	}
	return out
}

func exposure(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for _, m := range p.Markers {
		if m.Kind != "perm-world" {
			continue
		}
		fn := p.FuncByID(m.FuncID)
		name := ""
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL010", Domain: "exposure", Kind: "structural", Sink: m.Kind,
			Title: "文件权限对其他用户可写", Severity: "medium", CWE: "CWE-732",
			File: m.File, Line: m.Line, FuncID: m.FuncID, FuncName: name, Evidence: m.Evidence,
		})
	}
	return out
}

func hyp(p *facts.Program, c *facts.Call, rule, domain, kind, title, sev, cwe string, args []int) model.Hypothesis {
	name := ""
	if fn := p.FuncByID(c.FuncID); fn != nil {
		name = fn.Name
	}
	return model.Hypothesis{
		RuleID: rule, Domain: domain, Kind: kind, Title: title, Severity: sev, CWE: cwe,
		File: c.File, Line: c.Line, FuncID: c.FuncID, FuncName: name,
		Sink: c.Sel, ArgIndexes: args, Evidence: c.Evidence,
	}
}

func isSQL(p *facts.Program, c *facts.Call) bool {
	if !p.Imports(c.File, "database/sql") {
		return false
	}
	switch c.Sel {
	case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext":
		return c.PkgPath == "" || c.PkgPath == "database/sql"
	default:
		return false
	}
}

func isCmd(c *facts.Call) bool {
	if c.PkgPath != "os/exec" {
		return false
	}
	return c.Sel == "Command" || c.Sel == "CommandContext"
}

func cmdIndexes(c *facts.Call) []int {
	start := 0
	if c.Sel == "CommandContext" {
		start = 1
	}
	var idx []int
	for i := start; i < len(c.Args); i++ {
		idx = append(idx, i)
	}
	return idx
}

func isFileSink(c *facts.Call) bool {
	if c.PkgPath != "os" && c.PkgPath != "io/ioutil" {
		return false
	}
	switch c.Sel {
	case "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Remove", "RemoveAll", "Rename":
		return len(c.Args) > 0
	default:
		return false
	}
}

func isZipJoin(p *facts.Program, c *facts.Call) bool {
	if c.PkgPath != "path/filepath" || (c.Sel != "Join" && c.Sel != "JoinLocal") {
		return false
	}
	if !p.Imports(c.File, "archive/zip") {
		return false
	}
	for _, a := range c.Args {
		if containsName(a.Text) {
			return true
		}
	}
	return false
}

func containsName(s string) bool {
	return len(s) >= 5 && (indexOf(s, ".Name") >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func nonConst(c *facts.Call, indexes []int) bool {
	for _, i := range indexes {
		if i < 0 || i >= len(c.Args) {
			continue
		}
		if !c.Args[i].Const {
			return true
		}
	}
	return false
}

// Remediation 给出修复方向，不包含攻击步骤。
func Remediation(ruleID string) string {
	switch ruleID {
	case "CL001":
		return "把密钥移出源码，改为环境变量或密钥管理服务注入，并轮换已经入库的值。"
	case "CL002":
		return "完整性校验改用 SHA-256。口令存储使用专门的口令哈希。不要用 DES 或 RC4。"
	case "CL003":
		return "删除 InsecureSkipVerify，使用系统信任链或显式固定的证书。"
	case "CL004":
		return "令牌、口令和会话标识改用 crypto/rand。math/rand 只适用于与安全无关的抽样。"
	case "CL005":
		return "使用占位符参数的预编译语句，不要把外部输入拼进 SQL 文本。"
	case "CL006":
		return "不要把外部输入传给 shell。使用参数数组调用固定的可执行文件，并限制允许的子命令。"
	case "CL007":
		return "把路径限制在预期根目录内：清理路径后检查它仍以根目录为前缀，拒绝绝对路径和 ..。"
	case "CL008":
		return "对出站地址做允许列表，拒绝内网、环回和云元数据地址，并为客户端设置超时。"
	case "CL009":
		return "使用 http.Server 并设置 ReadHeaderTimeout、ReadTimeout 和 WriteTimeout，不要裸调 ListenAndServe。"
	case "CL010":
		return "把权限收紧到 0600 或 0640。不要使用 0666、0777 或 os.ModePerm。"
	case "CL011":
		return "重定向目标只允许相对路径或预先登记的主机，拒绝由请求参数直接指定。"
	case "CL012":
		return "解压前清理条目名并确认目标路径仍在目的目录内，拒绝包含 .. 的条目。"
	case "CL020":
		return "升级到 govulncheck 给出的已修复版本，并确认受影响符号确实出现在可达调用图中。"
	default:
		return "对照证据复核数据流。在验证通过前，不要把它当作已确认漏洞。"
	}
}
