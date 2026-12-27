// Package rules 把程序事实变成漏洞假设。假设在验证器裁决前不是发现。
// 第一轮只跑高信号规则；第二轮起再展开 ORM、模板等启发式规则。
package rules

import (
	"strings"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/model"
)

// ForDomain 返回一个域的全部假设，包含启发式规则。
func ForDomain(p *facts.Program, domain string) []model.Hypothesis {
	return ForDomainRound(p, domain, 2)
}

// ForDomainRound 按编排轮次返回假设。轮次只影响规则范围，不影响裁决：
// 任何假设仍要经过验证器的常量、污点、清理函数和入口可达性复核。
func ForDomainRound(p *facts.Program, domain string, round int) []model.Hypothesis {
	switch domain {
	case "injection":
		return injection(p, round)
	case "path":
		return path(p)
	case "network":
		return network(p)
	case "crypto":
		return crypto(p)
	case "secret":
		out := secrets(p)
		if round >= 2 {
			out = append(out, logLeaks(p)...)
		}
		return out
	case "exposure":
		return exposure(p)
	default:
		return nil
	}
}

// Category 把规则映射到覆盖账本里的汇点类别。少数规则会在生成假设时
// 用调用点的更精确类别覆盖这个默认值。
func Category(ruleID string) string {
	switch ruleID {
	case "CL001":
		return "secret"
	case "CL002":
		return "hash"
	case "CL003":
		return "tls"
	case "CL004":
		return "random"
	case "CL005":
		return "sql"
	case "CL006":
		return "command"
	case "CL007":
		return "file"
	case "CL008":
		return "http-client"
	case "CL009":
		return "server"
	case "CL010":
		return "perm"
	case "CL011":
		return "redirect"
	case "CL012":
		return "archive"
	case "CL013":
		return "template"
	case "CL014":
		return "orm"
	case "CL015":
		return "xss"
	case "CL016":
		return "auth"
	case "CL017":
		return "deserialization"
	case "CL018":
		return "log-leak"
	case "CL019":
		return "cookie"
	case "CL020":
		return "module"
	case "CL021":
		return "cors"
	case "CL030", "CL031":
		return "bounds"
	case "CL032":
		return "command"
	case "CL033":
		return "format"
	case "CL040", "CL041", "CL060", "CL061":
		return "copy-user"
	case "CL042", "CL047":
		return "alloc"
	case "CL043", "CL050", "CL051":
		return "ioctl"
	case "CL044", "CL045":
		return "lifetime"
	case "CL046":
		return "copy-user"
	case "CL062":
		return "deserialization"
	case "CL070":
		return "ipc"
	case "CL071", "CL074", "CL082", "CL083", "CL084":
		return "storage"
	case "CL072", "CL080":
		return "network"
	case "CL073", "CL076", "CL085":
		return "webview"
	case "CL075":
		return "injection"
	case "CL077":
		return "command"
	case "CL081":
		return "exposure"
	case "CL090", "CL100", "CL111", "CL120":
		return "command"
	case "CL091", "CL104", "CL113", "CL123":
		return "sql"
	case "CL092", "CL101", "CL102", "CL112":
		return "deserialization"
	case "CL093":
		return "xxe"
	case "CL103", "CL110", "CL121":
		return "eval"
	case "CL114":
		return "file"
	case "CL122":
		return "xss"
	default:
		return ""
	}
}

func injection(p *facts.Program, round int) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		switch c.Category {
		case "sql":
			if len(c.Args) == 0 {
				continue
			}
			out = append(out, hyp(p, c, "CL005", "injection", "taint", "SQL 查询由动态字符串构成", "critical", "CWE-89", []int{0}))
		case "command":
			idx := cmdIndexes(c)
			if len(idx) == 0 {
				continue
			}
			out = append(out, hyp(p, c, "CL006", "injection", "taint", "命令执行接收动态参数", "critical", "CWE-78", idx))
		case "orm":
			if round < 2 || !nonConst(c, []int{0}) {
				continue
			}
			out = append(out, hyp(p, c, "CL014", "injection", "heuristic", "ORM 原始查询接收动态字符串", "medium", "CWE-89", []int{0}))
		case "xss":
			idx := xssIndexes(c)
			if !nonConst(c, idx) {
				continue
			}
			out = append(out, hyp(p, c, "CL015", "injection", "taint", "响应输出包含未转义的外部数据", "high", "CWE-79", idx))
		case "template":
			if round < 2 {
				continue
			}
			idx := templateIndexes(c)
			if !nonConst(c, idx) {
				continue
			}
			sev := "medium"
			if c.Sel == "Parse" || c.Sel == "ParseFiles" {
				sev = "high"
			}
			out = append(out, hyp(p, c, "CL013", "injection", "taint", "模板内容或输出数据来自外部输入", sev, "CWE-1336", idx))
		case "deserialization":
			if c.Sel == "Decode" {
				continue
			}
			kind := "taint"
			idx := deserIndexes(c)
			title := "不可信数据进入反序列化"
			if c.PkgPath == "encoding/xml" {
				kind = "heuristic"
				title = "XML 解码可能处理不可信数据"
			}
			if kind == "taint" && !nonConst(c, idx) {
				continue
			}
			out = append(out, hyp(p, c, "CL017", "injection", kind, title, "high", "CWE-502", idx))
		}
	}
	return out
}

func path(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		switch c.Category {
		case "file":
			idx := []int{0}
			switch c.Sel {
			case "Rename", "Symlink", "Link", "Chown":
				idx = []int{0, 1}
			}
			if nonConst(c, idx) {
				out = append(out, hyp(p, c, "CL007", "path", "taint", "文件路径由非常量构成", "high", "CWE-22", idx))
			}
		case "archive":
			out = append(out, hyp(p, c, "CL012", "path", "structural", "压缩条目名进入路径拼接", "high", "CWE-22", nil))
		}
	}
	return out
}

func network(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		switch c.Category {
		case "http-client":
			idx := networkArgIndexes(c)
			if nonConst(c, idx) {
				out = append(out, hyp(p, c, "CL008", "network", "taint", "出站请求目标由非常量构成", "high", "CWE-918", idx))
			}
		case "redirect":
			if len(c.Args) > 2 && nonConst(c, []int{2}) {
				out = append(out, hyp(p, c, "CL011", "network", "taint", "重定向目标由非常量构成", "medium", "CWE-601", []int{2}))
			}
		case "server":
			out = append(out, hyp(p, c, "CL009", "network", "structural", "HTTP 服务未设置读超时", "low", "CWE-400", nil))
		}
	}
	for _, m := range p.Markers {
		if m.Kind == "cors-star" {
			fn := p.FuncByID(m.FuncID)
			name := ""
			if fn != nil {
				name = fn.Name
			}
			out = append(out, model.Hypothesis{
				RuleID: "CL021", Domain: "network", Kind: "structural", Source: "rule", Status: "open",
				Category: "cors", Sink: m.Kind,
				Title: "CORS 允许任意来源", Severity: "medium", CWE: "CWE-942",
				File: m.File, Line: m.Line, FuncID: m.FuncID, FuncName: name, Evidence: m.Evidence,
			})
			continue
		}
		if m.Kind != "server-timeout" {
			continue
		}
		fn := p.FuncByID(m.FuncID)
		name := ""
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL009", Domain: "network", Kind: "structural", Source: "rule", Status: "open",
			Category: "server", Sink: m.Kind,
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
		switch c.Category {
		case "cipher":
			h := hyp(p, c, "CL002", "crypto", "structural", "使用已破损的加密算法", "medium", "CWE-327", nil)
			h.Category = "cipher"
			out = append(out, h)
		case "hash":
			h := hyp(p, c, "CL002", "crypto", "structural", "使用不应用于安全场景的弱哈希", "low", "CWE-328", nil)
			h.Category = "hash"
			out = append(out, h)
		case "random":
			out = append(out, hyp(p, c, "CL004", "crypto", "structural", "安全相关函数使用了 math/rand", "medium", "CWE-338", nil))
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
			RuleID: "CL003", Domain: "crypto", Kind: "structural", Source: "rule", Status: "open",
			Category: "tls", Sink: m.Kind,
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
			RuleID: "CL001", Domain: "secret", Kind: "structural", Source: "rule", Status: "open",
			Category: "secret", Sink: "secret",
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
			RuleID: "CL010", Domain: "exposure", Kind: "structural", Source: "rule", Status: "open",
			Category: "perm", Sink: m.Kind,
			Title: "文件权限对其他用户可写", Severity: "medium", CWE: "CWE-732",
			File: m.File, Line: m.Line, FuncID: m.FuncID, FuncName: name, Evidence: m.Evidence,
		})
	}
	out = append(out, authGaps(p)...)
	for _, m := range p.Markers {
		if m.Kind != "cookie-insecure" {
			continue
		}
		fn := p.FuncByID(m.FuncID)
		name := ""
		if fn != nil {
			name = fn.Name
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL019", Domain: "exposure", Kind: "structural", Source: "rule", Status: "open",
			Category: "cookie", Sink: m.Kind,
			Title: "Cookie 缺少 HttpOnly 或 Secure", Severity: "medium", CWE: "CWE-614",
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
		RuleID: rule, Domain: domain, Kind: kind, Source: "rule", Status: "open",
		Category: Category(rule),
		Title:    title, Severity: sev, CWE: cwe,
		File: c.File, Line: c.Line, FuncID: c.FuncID, FuncName: name,
		Sink: c.Sel, ArgIndexes: args, Evidence: c.Evidence,
	}
}

// cmdIndexes 返回命令参数里需要检查的索引。CommandContext 的第一个参数是
// context，跳过程序名；syscall.Exec 的路径和参数都要检查。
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

// templateIndexes 返回模板文本或输出数据的索引。html/template 的 Execute
// 会按上下文自动转义数据，不再把数据参数当作注入点。
func templateIndexes(c *facts.Call) []int {
	switch c.Sel {
	case "Parse", "ParseFiles":
		return []int{0}
	case "Execute":
		if c.PkgPath == "html/template" {
			return nil
		}
		return []int{1}
	case "ExecuteTemplate":
		if c.PkgPath == "html/template" {
			return nil
		}
		return []int{2}
	default:
		return nil
	}
}

// networkArgIndexes 返回出站目标参数。net.Dial 的第一参数是网络类型，
// 第二个才是地址；其余客户端方法的地址在第一个参数。
func networkArgIndexes(c *facts.Call) []int {
	if c.PkgPath == "net" {
		return []int{1}
	}
	switch c.Sel {
	case "NewRequest":
		return []int{1}
	case "NewRequestWithContext":
		return []int{2}
	default:
		return []int{0}
	}
}

func xssIndexes(c *facts.Call) []int {
	switch c.Sel {
	case "WriteString":
		if c.PkgPath == "io" {
			return []int{1}
		}
		return []int{0}
	case "Fprintf", "Fprint", "Fprintln":
		var idx []int
		for i := 1; i < len(c.Args); i++ {
			idx = append(idx, i)
		}
		return idx
	default:
		return []int{0}
	}
}

// authGaps 标出可达的 HTTP 处理函数：它做了敏感操作，但函数内看不到鉴权信号。
// 这是启发式，验证器最多给出待复核。
func authGaps(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		if !fn.Handler || !fn.Reachable || handlerHasAuth(p, fn.ID) || !handlerSensitive(p, fn.ID) {
			continue
		}
		out = append(out, model.Hypothesis{
			RuleID: "CL016", Domain: "exposure", Kind: "heuristic", Source: "rule", Status: "open",
			Category: "auth", Sink: "auth-missing",
			Title: "敏感处理函数未看到鉴权检查", Severity: "medium", CWE: "CWE-862",
			File: fn.File, Line: fn.Line, FuncID: fn.ID, FuncName: fn.Name,
			Evidence: "处理函数可达，且包含数据库、命令或文件操作，但没有看到会话、令牌或鉴权调用",
		})
	}
	return out
}

func handlerSensitive(p *facts.Program, funcID string) bool {
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.FuncID != funcID {
			continue
		}
		switch c.Category {
		case "sql", "orm", "command", "file", "archive":
			return true
		}
	}
	return false
}

func handlerHasAuth(p *facts.Program, funcID string) bool {
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.FuncID != funcID {
			continue
		}
		text := strings.ToLower(c.Sel + " " + c.Evidence + " " + c.LocalCallee)
		for _, key := range []string{"authorization", "authenticate", "authorize", "session", "jwt", "middleware", "requireauth", "checkauth"} {
			if strings.Contains(text, key) {
				return true
			}
		}
	}
	return false
}

func logLeaks(p *facts.Program) []model.Hypothesis {
	var out []model.Hypothesis
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.Category != "log-leak" || !logHasSecret(c) {
			continue
		}
		out = append(out, hyp(p, c, "CL018", "secret", "heuristic", "日志参数疑似包含凭据或令牌", "medium", "CWE-532", logIndexes(c)))
	}
	return out
}

func deserIndexes(c *facts.Call) []int {
	if c.Sel == "NewDecoder" || c.Sel == "Unmarshal" {
		return []int{0}
	}
	return nil
}

func logIndexes(c *facts.Call) []int {
	var idx []int
	for i := range c.Args {
		idx = append(idx, i)
	}
	return idx
}

func logHasSecret(c *facts.Call) bool {
	for _, a := range c.Args {
		if secretWord(a.Text) {
			return true
		}
		for _, id := range a.Idents {
			if secretWord(id) {
				return true
			}
		}
	}
	return false
}

func secretWord(s string) bool {
	l := strings.ToLower(s)
	for _, key := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "credential", "private_key"} {
		if strings.Contains(l, key) {
			return true
		}
	}
	return false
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
	case "CL013":
		return "模板文本不能由外部输入决定。输出数据使用 html/template 的上下文自动转义，不要用 text/template 渲染不可信内容。"
	case "CL014":
		return "ORM 的 Raw/Where 等接口同样要使用参数占位，不要拼接外部输入。启发式命中需要人工确认实际数据流。"
	case "CL015":
		return "输出到页面之前按上下文转义。HTML 文本使用 html.EscapeString 或 html/template，不要把请求参数直接写入响应。"
	case "CL016":
		return "在处理函数或统一中间件里校验会话或令牌，未通过时直接拒绝。不要只依赖前端隐藏入口。"
	case "CL017":
		return "不要对不可信输入使用 gob 或 YAML 反序列化。改用带类型约束的 JSON，并限制输入大小。"
	case "CL018":
		return "日志里不要输出密码、令牌或密钥。需要关联请求时只记录不可逆的标识。"
	case "CL019":
		return "会话 Cookie 同时设置 HttpOnly 和 Secure，并按场景补上 SameSite。"
	case "CL021":
		return "CORS 只允许明确登记的来源，不要把 Access-Control-Allow-Origin 设为 *。"
	case "CL020":
		return "升级到 govulncheck 给出的已修复版本，并确认受影响符号确实出现在可达调用图中。"
	case "CL030":
		return "不要使用 gets。改为带长度限制的读取，并在写入前检查目标缓冲区大小。"
	case "CL031":
		return "改用带目标长度的拷贝函数，例如 strncpy、strlcpy 或 snprintf，并保证结尾写入 NUL。"
	case "CL032":
		return "不要把外部输入拼进 shell 命令。使用参数数组调用固定程序，并限制允许的子命令。"
	case "CL033":
		return "格式化字符串必须是常量。外部输入只能作为普通参数传入，不能当作格式串。"
	case "CL040", "CL041", "CL060", "CL061":
		return "从用户态拷贝前检查长度不超过目标缓冲区，并处理拷贝失败。优先使用带上限的封装。"
	case "CL042":
		return "分配前限制大小上限，检查乘法溢出，失败路径释放已获得的资源。"
	case "CL043":
		return "特权 ioctl 在处理前检查 capability 或等价权限，未授权直接拒绝。"
	case "CL050", "CL051":
		return "METHOD_NEITHER 必须先 ProbeForRead/ProbeForWrite，并在结构化异常处理中访问用户缓冲区。"
	case "CL062":
		return "不要对不可信输入做 IOKit XML 反序列化。限制来源、大小和允许的对象类型。"
	case "CL044":
		return "释放后立即把指针置空，后续路径不要再解引用。需要继续使用时重新分配。"
	case "CL045":
		return "释放后把指针置空，避免同一块内存进入释放路径两次。"
	case "CL046":
		return "检查 copy_from_user 或 copyin 的返回值，失败时停止使用目标缓冲区。"
	case "CL047":
		return "分配大小的乘法改用 array_size、struct_size 或显式溢出检查，并限制上限。"
	case "CL070":
		return "导出组件设置签名级或应用内权限，不需要对外暴露的组件把 exported 设为 false。"
	case "CL071":
		return "关闭 allowBackup，或用备份规则排除凭据和隐私数据。"
	case "CL072":
		return "发布包关闭 debuggable 和明文流量，网络只走 TLS。"
	case "CL073", "CL076", "CL085":
		return "不要向不可信页面暴露原生接口。必须启用脚本时限制来源并关闭不需要的桥接。"
	case "CL074":
		return "使用 MODE_PRIVATE，敏感数据放入加密存储或系统密钥库。"
	case "CL075":
		return "Android 查询使用占位符参数，不要拼接外部输入。"
	case "CL077":
		return "不要把外部输入传给 Runtime.exec 或 shell。使用固定命令和参数数组。"
	case "CL080":
		return "保持 App Transport Security 默认限制，只为明确域名配置例外。"
	case "CL081":
		return "发布包关闭 get-task-allow，避免调试器附着。"
	case "CL082", "CL084":
		return "令牌和口令放入 Keychain，并使用设备解锁后才可访问的属性。"
	case "CL083":
		return "不要把口令或令牌写入系统粘贴板。"
	case "CL090", "CL100", "CL111", "CL120":
		return "不要把外部输入传给 shell。使用参数数组调用固定程序，并限制允许的子命令。"
	case "CL091", "CL104", "CL113", "CL123":
		return "使用占位符或预编译语句，不要把外部输入拼进 SQL 文本。"
	case "CL092", "CL101", "CL102", "CL112":
		return "不要对不可信输入做原生反序列化。改用带类型约束的数据格式，并限制输入大小。"
	case "CL093":
		return "关闭 XML 外部实体和 DTD，只解析受信任的文档。"
	case "CL103", "CL110", "CL121":
		return "不要对外部输入使用 eval、exec 或 assert。改为明确的解析或命令分发。"
	case "CL114":
		return "包含路径只允许预先登记的文件名，拒绝目录穿越和外部路径。"
	case "CL122":
		return "不要把外部输入写入 innerHTML。使用 textContent 或按上下文转义。"
	default:
		return "对照证据复核数据流。在验证通过前，不要把它当作已确认漏洞。"
	}
}
