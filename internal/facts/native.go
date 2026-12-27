package facts

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const maxNativeFiles = 20000

// NativeHit 是 C/C++ 与操作系统内核扫描给出的假设。验证器会重读源码行，
// 只有高信号结构模式才允许确认。
type NativeHit struct {
	RuleID   string
	Domain   string
	Category string
	Kind     string
	Title    string
	Severity string
	CWE      string
	File     string
	Line     int
	Func     string
	Sink     string
	Evidence string
}

// NativeReport 汇总一次系统/内核源码扫描。
type NativeReport struct {
	OS    []string
	Files int
	Hits  []NativeHit
	Notes []string
}

var (
	funcStart = regexp.MustCompile(`(?:^|[\s\*])([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{?\s*$`)
	identArg  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// ScanNative 扫描 C/C++ 源码中的用户态与内核危险模式。它不生成利用步骤。
func ScanNative(ctx context.Context, root string, opt Options) (*NativeReport, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	rep := &NativeReport{}
	profile, _ := Sniff(root)
	rep.OS = append([]string(nil), profile.NativeOS...)
	scanFile := func(path string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		relPath := path
		if info.IsDir() {
			relPath = rel(root, path)
		} else {
			relPath = filepath.Base(path)
		}
		if !pathSelected(relPath, opt.Paths) || ignoredPath(relPath, opt.Ignore) {
			return nil
		}
		if st, err := os.Stat(path); err == nil && st.Size() > 1<<20 {
			rep.Notes = append(rep.Notes, "跳过大文件 "+relPath)
			return nil
		}
		hits, osHints, err := scanCFile(path, relPath)
		if err != nil {
			rep.Notes = append(rep.Notes, relPath+": "+err.Error())
			return nil
		}
		rep.Files++
		rep.Hits = append(rep.Hits, hits...)
		for _, osName := range osHints {
			rep.OS = appendUnique(rep.OS, osName)
		}
		return nil
	}
	if !info.IsDir() {
		if isCSource(filepath.Base(root)) {
			if err := scanFile(root); err != nil {
				return rep, err
			}
		}
		return rep, nil
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || ctx.Err() != nil {
			return ctx.Err()
		}
		name := d.Name()
		relPath := rel(root, path)
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || skipDir(name) || skipNativeDir(name)) {
				return filepath.SkipDir
			}
			if ignoredPath(relPath, opt.Ignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !isCSource(name) {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(name), ".h") && !headerWorthScan(path) {
			return nil
		}
		if rep.Files >= maxNativeFiles {
			rep.Notes = append(rep.Notes, "已达到 20000 个 C/C++ 文件上限")
			return fs.SkipAll
		}
		return scanFile(path)
	})
	return rep, err
}

func headerWorthScan(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return false
	}
	text := string(b)
	return strings.Contains(text, "static inline") || strings.Contains(text, "copy_from_user") || strings.Contains(text, "copyin(")
}

func scanCFile(path, relPath string) ([]NativeHit, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var (
		hits     []NativeHit
		osHints  []string
		fn       string
		fnLine   int
		body     strings.Builder
		depth    int
		lineNo   int
		inBlock  bool
		seenFunc = map[string]bool{}
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	flush := func() {
		if fn == "" {
			return
		}
		key := fn + ":" + itoa(fnLine)
		if !seenFunc[key] {
			seenFunc[key] = true
			full := body.String()
			if userCopyChecked("", full) {
				hits = dropFuncRules(hits, relPath, fn, "CL040", "CL041", "CL060", "CL061")
			}
			if strings.Contains(full, "ProbeForRead") || strings.Contains(full, "ProbeForWrite") {
				hits = dropFuncRules(hits, relPath, fn, "CL050", "CL051")
			}
			hits = append(hits, analyzeCFunc(relPath, fn, fnLine, full, osHints)...)
		}
		fn = ""
		fnLine = 0
		body.Reset()
		depth = 0
	}
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line, block := stripCComments(raw, inBlock)
		inBlock = block
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		osHints = appendOSHints(osHints, trim)
		if depth == 0 {
			if name := detectCFunc(trim); name != "" {
				fn = name
				fnLine = lineNo
				body.Reset()
			}
		}
		if fn != "" {
			body.WriteString(trim)
			body.WriteByte('\n')
			hits = append(hits, scanCLine(relPath, fn, lineNo, trim, body.String(), osHints)...)
			depth += strings.Count(line, "{") - strings.Count(line, "}")
			if depth <= 0 && strings.Contains(line, "}") {
				flush()
			}
			continue
		}
		hits = append(hits, scanCLine(relPath, "", lineNo, trim, trim, osHints)...)
	}
	flush()
	return hits, osHints, sc.Err()
}

func detectCFunc(line string) string {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "if") || strings.HasPrefix(line, "for") || strings.HasPrefix(line, "while") || strings.HasPrefix(line, "switch") {
		return ""
	}
	m := funcStart.FindStringSubmatch(line)
	if len(m) < 2 {
		return ""
	}
	switch m[1] {
	case "if", "for", "while", "switch", "return", "sizeof", "typeof":
		return ""
	}
	return m[1]
}

func scanCLine(file, fn string, line int, text, body string, osHints []string) []NativeHit {
	var hits []NativeHit
	add := func(rule, domain, category, kind, title, sev, cwe, sink string) {
		hits = append(hits, NativeHit{
			RuleID: rule, Domain: domain, Category: category, Kind: kind,
			Title: title, Severity: sev, CWE: cwe, File: file, Line: line,
			Func: fn, Sink: sink, Evidence: trim(text, 160),
		})
	}
	lowerOS := strings.Join(osHints, ",")
	linux := strings.Contains(lowerOS, "linux-kernel")
	windows := strings.Contains(lowerOS, "windows")
	xnu := strings.Contains(lowerOS, "xnu")
	bsd := strings.Contains(lowerOS, "freebsd")

	if callHas(text, "gets") {
		add("CL030", "native", "bounds", "structural", "gets 不检查目标缓冲区长度", "high", "CWE-242", "gets")
	}
	if ignoredCopyReturn(text) {
		add("CL046", "kernel", "copy-user", "structural", "copy_from_user 的返回值未被检查", "high", "CWE-252", firstCall(text, "copy_from_user", "__copy_from_user", "copyin"))
	}
	if sink := unboundedCopy(text); sink != "" {
		add("CL031", "native", "bounds", "structural", "无界字符串拷贝或格式化", "high", "CWE-120", sink)
	}
	if sink := dynamicExec(text); sink != "" {
		add("CL032", "native", "command", "heuristic", "命令执行参数可能来自动态输入", "high", "CWE-78", sink)
	}
	if sink := formatString(text); sink != "" {
		add("CL033", "native", "format", "heuristic", "格式化字符串可能由外部输入决定", "high", "CWE-134", sink)
	}
	if linux || (!windows && !xnu && !bsd && (strings.Contains(text, "copy_from_user") || strings.Contains(text, "copy_to_user"))) {
		if callHas(text, "copy_from_user") || callHas(text, "__copy_from_user") {
			if !userCopyChecked(text, body) {
				add("CL040", "kernel", "copy-user", "structural", "copy_from_user 的长度未见边界检查", "critical", "CWE-120", "copy_from_user")
			}
		}
		if callHas(text, "copy_to_user") || callHas(text, "__copy_to_user") {
			if !userCopyChecked(text, body) {
				add("CL041", "kernel", "copy-user", "heuristic", "copy_to_user 的长度未见边界检查", "high", "CWE-200", "copy_to_user")
			}
		}
		if (callHas(text, "kmalloc") || callHas(text, "kzalloc") || callHas(text, "kvmalloc") || callHas(text, "vmalloc")) && allocSizeDynamic(text) && !strings.Contains(body, "min(") && !strings.Contains(body, "array_size") {
			add("CL042", "kernel", "alloc", "heuristic", "内核分配大小可能来自动态输入", "high", "CWE-789", firstCall(text, "kmalloc", "kzalloc", "kvmalloc", "vmalloc"))
		}
		if ioctlFunc(fn) && !hasPrivCheck(body) {
			// 每个 ioctl 函数只在第一次进入时由 analyzeCFunc 记账，这里不重复按行报。
		}
	}
	if windows {
		if strings.Contains(text, "METHOD_NEITHER") && !strings.Contains(body, "ProbeForRead") && !strings.Contains(body, "ProbeForWrite") {
			add("CL050", "kernel", "ioctl", "structural", "METHOD_NEITHER 未见 ProbeForRead/ProbeForWrite", "critical", "CWE-822", "METHOD_NEITHER")
		}
		if strings.Contains(text, "Type3InputBuffer") || strings.Contains(text, "UserBuffer") {
			if !strings.Contains(body, "ProbeForRead") && !strings.Contains(body, "ProbeForWrite") {
				add("CL051", "kernel", "ioctl", "heuristic", "直接使用用户缓冲区指针且未见探测", "high", "CWE-822", "UserBuffer")
			}
		}
	}
	if xnu || bsd || callHas(text, "copyin") || callHas(text, "copyout") {
		if callHas(text, "copyin") && !userCopyChecked(text, body) {
			add("CL060", "kernel", "copy-user", "structural", "copyin 的长度未见边界检查", "critical", "CWE-120", "copyin")
		}
		if callHas(text, "copyout") && !userCopyChecked(text, body) {
			add("CL061", "kernel", "copy-user", "heuristic", "copyout 的长度未见边界检查", "high", "CWE-200", "copyout")
		}
		if strings.Contains(text, "OSUnserializeXML") {
			add("CL062", "kernel", "deserialization", "heuristic", "IOKit 反序列化可能处理不可信 XML", "high", "CWE-502", "OSUnserializeXML")
		}
	}
	return hits
}

func analyzeCFunc(file, fn string, line int, body string, osHints []string) []NativeHit {
	var hits []NativeHit
	linux := containsOS(osHints, "linux-kernel") || strings.Contains(body, "copy_from_user") || ioctlFunc(fn)
	if linux && ioctlFunc(fn) && !hasPrivCheck(body) {
		hits = append(hits, NativeHit{
			RuleID: "CL043", Domain: "kernel", Category: "ioctl", Kind: "heuristic",
			Title: "ioctl 处理函数未见 capability 检查", Severity: "medium", CWE: "CWE-862",
			File: file, Line: line, Func: fn, Sink: fn, Evidence: fn,
		})
	}
	if containsOS(osHints, "windows") && (strings.Contains(fn, "DeviceControl") || strings.Contains(body, "IRP_MJ_DEVICE_CONTROL")) && strings.Contains(body, "METHOD_NEITHER") && !strings.Contains(body, "ProbeForRead") {
		hits = append(hits, NativeHit{
			RuleID: "CL050", Domain: "kernel", Category: "ioctl", Kind: "structural",
			Title: "METHOD_NEITHER 未见 ProbeForRead/ProbeForWrite", Severity: "critical", CWE: "CWE-822",
			File: file, Line: line, Func: fn, Sink: "METHOD_NEITHER", Evidence: fn,
		})
	}
	hits = append(hits, lifetimeHits(file, fn, line, body)...)
	hits = append(hits, overflowAllocHits(file, fn, line, body)...)
	return hits
}

func ignoredCopyReturn(text string) bool {
	sink := firstCall(text, "copy_from_user", "__copy_from_user", "copyin")
	if sink == "" {
		return false
	}
	trim := strings.TrimSpace(text)
	if strings.HasPrefix(trim, "if") || strings.HasPrefix(trim, "return") || strings.Contains(trim, "=") || strings.Contains(trim, "unlikely") {
		return false
	}
	return strings.HasPrefix(trim, sink) || strings.Contains(trim, sink+"(")
}

func lifetimeHits(file, fn string, start int, body string) []NativeHit {
	var hits []NativeHit
	freed := map[string]int{}
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		for _, sink := range []string{"kfree", "vfree", "kvfree", "kfree_sensitive"} {
			if !callHas(line, sink) {
				continue
			}
			args := callArgs(line, sink)
			if len(args) == 0 {
				continue
			}
			name := strings.TrimSpace(strings.TrimPrefix(args[0], "&"))
			if !identArg.MatchString(name) {
				continue
			}
			if _, ok := freed[name]; ok {
				hits = append(hits, NativeHit{
					RuleID: "CL045", Domain: "kernel", Category: "lifetime", Kind: "heuristic",
					Title: "同一指针被释放两次", Severity: "high", CWE: "CWE-415",
					File: file, Line: start + i, Func: fn, Sink: sink, Evidence: trim(line, 160),
				})
			}
			freed[name] = 1
		}
		for name := range freed {
			if strings.Contains(line, name+" =") || strings.Contains(line, name+"=") {
				delete(freed, name)
				continue
			}
			if freed[name] == 0 {
				continue
			}
			if strings.Contains(line, name+"->") || strings.Contains(line, "*"+name) || strings.Contains(line, name+"[") {
				hits = append(hits, NativeHit{
					RuleID: "CL044", Domain: "kernel", Category: "lifetime", Kind: "heuristic",
					Title: "释放后继续使用指针", Severity: "high", CWE: "CWE-416",
					File: file, Line: start + i, Func: fn, Sink: name, Evidence: trim(line, 160),
				})
				freed[name] = 2
			}
		}
	}
	return hits
}

func overflowAllocHits(file, fn string, start int, body string) []NativeHit {
	var hits []NativeHit
	if strings.Contains(body, "array_size") || strings.Contains(body, "struct_size") || strings.Contains(body, "check_mul_overflow") || strings.Contains(body, "size_mul") {
		return nil
	}
	for i, line := range strings.Split(body, "\n") {
		sink := firstCall(line, "kmalloc", "kzalloc", "kvmalloc", "vmalloc", "kmalloc_array")
		if sink == "" {
			continue
		}
		args := callArgs(line, sink)
		if len(args) == 0 {
			continue
		}
		size := args[0]
		if strings.Contains(size, "*") && !strings.Contains(size, "sizeof") {
			hits = append(hits, NativeHit{
				RuleID: "CL047", Domain: "kernel", Category: "alloc", Kind: "heuristic",
				Title: "分配大小含乘法且未见溢出检查", Severity: "high", CWE: "CWE-190",
				File: file, Line: start + i, Func: fn, Sink: sink, Evidence: trim(line, 160),
			})
		}
	}
	return hits
}

func unboundedCopy(text string) string {
	for _, sink := range []string{"strcpy", "strcat", "sprintf", "vsprintf", "wcscpy", "wcscat"} {
		if !callHas(text, sink) {
			continue
		}
		args := callArgs(text, sink)
		if sink == "sprintf" || sink == "vsprintf" {
			if len(args) >= 2 && !isStringLit(args[1]) {
				return sink
			}
			continue
		}
		if len(args) >= 2 && !isStringLit(args[1]) {
			return sink
		}
	}
	if callHas(text, "scanf") || callHas(text, "sscanf") {
		if strings.Contains(text, "%s") && !strings.Contains(text, "%") {
			return "scanf"
		}
		if strings.Contains(text, "%s") && !regexp.MustCompile(`%[0-9]+s`).MatchString(text) {
			return "scanf"
		}
	}
	return ""
}

func dynamicExec(text string) string {
	for _, sink := range []string{"system", "popen", "execl", "execlp", "execle", "WinExec", "ShellExecute"} {
		if !callHas(text, sink) {
			continue
		}
		args := callArgs(text, sink)
		if len(args) == 0 {
			continue
		}
		if !isStringLit(args[0]) {
			return sink
		}
	}
	return ""
}

func formatString(text string) string {
	for _, sink := range []string{"printf", "fprintf", "sprintf", "syslog", "printk", "vprintk"} {
		if !callHas(text, sink) {
			continue
		}
		args := callArgs(text, sink)
		idx := 0
		if sink == "fprintf" || sink == "sprintf" {
			idx = 1
		}
		if sink == "syslog" {
			idx = 1
		}
		if idx < len(args) && !isStringLit(args[idx]) {
			return sink
		}
	}
	return ""
}

func userCopyChecked(line, body string) bool {
	args := callArgs(line, firstCall(line, "copy_from_user", "__copy_from_user", "copy_to_user", "__copy_to_user", "copyin", "copyout"))
	if len(args) >= 3 {
		size := strings.TrimSpace(args[2])
		if isNumber(size) || strings.HasPrefix(size, "sizeof") {
			return true
		}
	}
	return strings.Contains(body, "access_ok") || strings.Contains(body, "min(") || strings.Contains(body, "min_t(") ||
		strings.Contains(body, "sizeof") && (strings.Contains(body, ">") || strings.Contains(body, "<"))
}

func allocSizeDynamic(text string) bool {
	sink := firstCall(text, "kmalloc", "kzalloc", "kvmalloc", "vmalloc")
	args := callArgs(text, sink)
	if len(args) == 0 {
		return false
	}
	size := strings.TrimSpace(args[0])
	return size != "" && !isNumber(size) && !strings.HasPrefix(size, "sizeof")
}

func ioctlFunc(name string) bool {
	l := strings.ToLower(name)
	return strings.Contains(l, "ioctl") || strings.Contains(l, "unlocked_ioctl") || strings.Contains(l, "compat_ioctl")
}

func hasPrivCheck(body string) bool {
	for _, key := range []string{"capable(", "ns_capable(", "capable_wrt", "perfmon_capable", "bpf_capable", "checkpoint_restore_ns_capable"} {
		if strings.Contains(body, key) {
			return true
		}
	}
	return false
}

func callHas(text, name string) bool {
	return regexp.MustCompile(`\b` + name + `\s*\(`).MatchString(text)
}

func firstCall(text string, names ...string) string {
	for _, name := range names {
		if callHas(text, name) {
			return name
		}
	}
	return ""
}

func callArgs(text, name string) []string {
	if name == "" {
		return nil
	}
	i := strings.Index(text, name)
	if i < 0 {
		return nil
	}
	rest := text[i+len(name):]
	start := strings.Index(rest, "(")
	if start < 0 {
		return nil
	}
	rest = rest[start+1:]
	depth := 1
	end := -1
	for i, r := range rest {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return nil
	}
	return splitArgs(rest[:end])
}

func splitArgs(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range s {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if strings.TrimSpace(s[start:]) != "" || len(out) > 0 {
		out = append(out, strings.TrimSpace(s[start:]))
	}
	return out
}

func isStringLit(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "\"") || strings.HasPrefix(s, "L\"")
}

func isNumber(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	s = strings.TrimRight(s, "uUlL")
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func stripCComments(line string, inBlock bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if inBlock {
			if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '/' {
			break
		}
		b.WriteByte(line[i])
	}
	return b.String(), inBlock
}

func appendOSHints(in []string, line string) []string {
	switch {
	case strings.Contains(line, "linux/") || strings.Contains(line, "MODULE_LICENSE") || strings.Contains(line, "copy_from_user") || strings.Contains(line, "<linux"):
		in = appendUnique(in, "linux-kernel")
	case strings.Contains(line, "ntddk.h") || strings.Contains(line, "wdm.h") || strings.Contains(line, "DriverEntry") || strings.Contains(line, "METHOD_NEITHER"):
		in = appendUnique(in, "windows")
	case strings.Contains(line, "mach/") || strings.Contains(line, "IOUserClient") || strings.Contains(line, "OSUnserializeXML"):
		in = appendUnique(in, "xnu")
	case strings.Contains(line, "sys/systm.h") || strings.Contains(line, "priv_check"):
		in = appendUnique(in, "freebsd")
	}
	return in
}

func containsOS(list []string, name string) bool {
	for _, have := range list {
		if have == name {
			return true
		}
	}
	return false
}

func dropFuncRules(hits []NativeHit, file, fn string, rules ...string) []NativeHit {
	drop := map[string]bool{}
	for _, rule := range rules {
		drop[rule] = true
	}
	out := hits[:0]
	for _, hit := range hits {
		if hit.File == file && hit.Func == fn && drop[hit.RuleID] {
			continue
		}
		out = append(out, hit)
	}
	return out
}

func appendUnique(in []string, name string) []string {
	if containsOS(in, name) {
		return in
	}
	return append(in, name)
}

// RecheckNative 重读源码，确认假设指向的危险模式仍然存在。
func RecheckNative(root string, hit NativeHit) (ok bool, confirmed bool, reason string) {
	path := hit.File
	if root != "" && !filepath.IsAbs(path) {
		path = filepath.Join(root, filepath.FromSlash(hit.File))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, false, "无法重读源码"
	}
	text := string(b)
	if hit.Sink != "" && !strings.Contains(text, hit.Sink) && hit.RuleID != "CL043" && hit.RuleID != "CL044" {
		return false, false, "源码中已找不到该汇点"
	}
	if hit.RuleID == "CL043" && !strings.Contains(strings.ToLower(text), "ioctl") {
		return false, false, "源码中已找不到 ioctl 处理函数"
	}
	if hit.RuleID == "CL044" && hit.Sink != "" && !strings.Contains(text, hit.Sink) {
		return false, false, "源码中已找不到该指针"
	}
	switch hit.RuleID {
	case "CL030", "CL031", "CL040", "CL046", "CL050", "CL060",
		"CL070", "CL071", "CL072", "CL074", "CL080", "CL081", "CL084",
		"CL092", "CL100", "CL101", "CL102", "CL110", "CL112":
		return true, true, "结构模式可以复现"
	default:
		return true, false, "模式仍在，但缺少完整数据流证明"
	}
}
