package facts

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const maxScriptFiles = 8000

// ScanScript 扫描 Java、Kotlin、Python、PHP 与 JS/TS 中的高信号危险模式。
// 它不依赖 semgrep，也不生成利用步骤。
func ScanScript(ctx context.Context, root string, opt Options) (*NativeReport, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	rep := &NativeReport{}
	scanFile := func(path string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		relPath := filepath.Base(path)
		if info.IsDir() {
			relPath = rel(root, path)
		}
		if !pathSelected(relPath, opt.Paths) || ignoredPath(relPath, opt.Ignore) {
			return nil
		}
		if st, err := os.Stat(path); err == nil && st.Size() > 1<<20 {
			rep.Notes = append(rep.Notes, "跳过大文件 "+relPath)
			return nil
		}
		hits, err := scanScriptFile(path, relPath)
		if err != nil {
			rep.Notes = append(rep.Notes, relPath+": "+err.Error())
			return nil
		}
		rep.Files++
		rep.Hits = append(rep.Hits, hits...)
		return nil
	}
	if !info.IsDir() {
		if isScriptSource(filepath.Base(root)) {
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
			if path != root && (strings.HasPrefix(name, ".") || skipDir(name) || skipMobileDir(name)) {
				return filepath.SkipDir
			}
			if ignoredPath(relPath, opt.Ignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !isScriptSource(name) {
			return nil
		}
		if rep.Files >= maxScriptFiles {
			rep.Notes = append(rep.Notes, "已达到 8000 个脚本源码文件上限")
			return fs.SkipAll
		}
		return scanFile(path)
	})
	return rep, err
}

func isScriptSource(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".java", ".kt", ".kts", ".py", ".php", ".js", ".jsx", ".ts", ".tsx"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func scanScriptFile(path, relPath string) ([]NativeHit, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var hits []NativeHit
	lineNo := 0
	name := strings.ToLower(filepath.Base(path))
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		lineNo++
		trim := strings.TrimSpace(sc.Text())
		if trim == "" || strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "*") {
			continue
		}
		hits = append(hits, scanScriptLine(relPath, lineNo, trim, name)...)
	}
	return hits, sc.Err()
}

func scanScriptLine(file string, line int, text, name string) []NativeHit {
	var hits []NativeHit
	add := func(rule, category, kind, title, sev, cwe, sink string) {
		hits = append(hits, NativeHit{
			RuleID: rule, Domain: "script", Category: category, Kind: kind,
			Title: title, Severity: sev, CWE: cwe, File: file, Line: line,
			Sink: sink, Evidence: trim(text, 160),
		})
	}
	switch {
	case strings.HasSuffix(name, ".java") || strings.HasSuffix(name, ".kt") || strings.HasSuffix(name, ".kts"):
		if strings.Contains(text, "Runtime.getRuntime().exec") || strings.Contains(text, "new ProcessBuilder") {
			kind := "heuristic"
			if !strings.Contains(text, "\"") {
				kind = "heuristic"
			}
			add("CL090", "command", kind, "Java 命令执行接收动态参数", "high", "CWE-78", firstPresent(text, "exec", "ProcessBuilder"))
		}
		if (strings.Contains(text, "executeQuery(") || strings.Contains(text, "executeUpdate(") || strings.Contains(text, "prepareStatement(")) && (strings.Contains(text, "+") || strings.Contains(text, "${")) {
			add("CL091", "sql", "heuristic", "Java SQL 查询由动态字符串构成", "high", "CWE-89", firstPresent(text, "executeQuery", "executeUpdate", "prepareStatement"))
		}
		if strings.Contains(text, "ObjectInputStream") {
			add("CL092", "deserialization", "structural", "Java ObjectInputStream 读取不可信数据", "high", "CWE-502", "ObjectInputStream")
		}
		if strings.Contains(text, "DocumentBuilderFactory") || strings.Contains(text, "SAXParserFactory") {
			add("CL093", "xxe", "heuristic", "XML 解析器可能处理外部实体", "medium", "CWE-611", firstPresent(text, "DocumentBuilderFactory", "SAXParserFactory"))
		}
	case strings.HasSuffix(name, ".py"):
		if strings.Contains(text, "os.system(") || (strings.Contains(text, "subprocess.") && strings.Contains(text, "shell=True")) {
			add("CL100", "command", "structural", "Python 通过 shell 执行命令", "high", "CWE-78", firstPresent(text, "os.system", "subprocess."))
		}
		if strings.Contains(text, "pickle.load") {
			add("CL101", "deserialization", "structural", "Python pickle 反序列化可能处理不可信数据", "high", "CWE-502", "pickle.load")
		}
		if strings.Contains(text, "yaml.load(") && !strings.Contains(text, "SafeLoader") && !strings.Contains(text, "safe_load") {
			add("CL102", "deserialization", "structural", "Python yaml.load 可能处理不可信数据", "high", "CWE-502", "yaml.load")
		}
		if (strings.Contains(text, "eval(") || strings.Contains(text, "exec(")) && !strings.Contains(text, "eval(\"") && !strings.Contains(text, "exec(\"") {
			add("CL103", "eval", "heuristic", "Python eval/exec 可能执行动态代码", "high", "CWE-95", firstPresent(text, "eval", "exec"))
		}
		if (strings.Contains(text, ".execute(") || strings.Contains(text, ".executemany(")) && (strings.Contains(text, "+") || strings.Contains(text, "%") || strings.Contains(text, "f\"") || strings.Contains(text, "f'")) {
			add("CL104", "sql", "heuristic", "Python SQL 查询由动态字符串构成", "high", "CWE-89", "execute")
		}
	case strings.HasSuffix(name, ".php"):
		if phpDangerousCall(text, "eval") || phpDangerousCall(text, "assert") {
			add("CL110", "eval", "structural", "PHP eval/assert 可能执行动态代码", "high", "CWE-95", firstPresent(text, "eval", "assert"))
		}
		if phpDangerousCall(text, "system") || phpDangerousCall(text, "exec") || phpDangerousCall(text, "shell_exec") || phpDangerousCall(text, "passthru") || phpDangerousCall(text, "popen") {
			add("CL111", "command", "heuristic", "PHP 命令执行函数接收动态参数", "high", "CWE-78", firstPresent(text, "system", "exec", "shell_exec", "passthru", "popen"))
		}
		if phpDangerousCall(text, "unserialize") {
			add("CL112", "deserialization", "structural", "PHP unserialize 可能处理不可信数据", "high", "CWE-502", "unserialize")
		}
		if (strings.Contains(text, "mysqli_query(") || strings.Contains(text, "->query(")) && (strings.Contains(text, ".") || strings.Contains(text, "$")) && !strings.Contains(text, "prepare") {
			add("CL113", "sql", "heuristic", "PHP SQL 查询由动态字符串构成", "high", "CWE-89", "query")
		}
		if phpInclude(text) && strings.Contains(text, "$") {
			add("CL114", "file", "heuristic", "PHP 动态包含可能指向外部路径", "high", "CWE-98", firstPresent(text, "include", "require"))
		}
	default:
		if strings.Contains(text, "child_process") && (strings.Contains(text, ".exec(") || strings.Contains(text, "execSync(")) {
			add("CL120", "command", "heuristic", "Node.js child_process 接收动态命令", "high", "CWE-78", "exec")
		}
		if strings.Contains(text, "eval(") && !strings.Contains(text, "eval(\"") && !strings.Contains(text, "eval('") {
			add("CL121", "eval", "heuristic", "JavaScript eval 可能执行动态代码", "high", "CWE-95", "eval")
		}
		if strings.Contains(text, ".innerHTML") && strings.Contains(text, "=") {
			add("CL122", "xss", "heuristic", "innerHTML 写入可能引入 XSS", "medium", "CWE-79", "innerHTML")
		}
		if (strings.Contains(text, ".query(") || strings.Contains(text, ".execute(")) && (strings.Contains(text, "+") || strings.Contains(text, "${")) {
			add("CL123", "sql", "heuristic", "JavaScript SQL 查询由动态字符串构成", "high", "CWE-89", firstPresent(text, "query", "execute"))
		}
	}
	return hits
}

func phpDangerousCall(text, name string) bool {
	return strings.Contains(text, name+"(") || strings.Contains(text, name+" (")
}

func phpInclude(text string) bool {
	for _, name := range []string{"include_once", "require_once", "include", "require"} {
		if strings.Contains(text, name+"(") || strings.Contains(text, name+" ") {
			return true
		}
	}
	return false
}
