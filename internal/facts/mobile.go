package facts

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const maxMobileFiles = 8000

// ScanMobile 扫描 Android 与 iOS 工程中的高信号配置和源码模式。
// 它只产出审计假设，不生成利用步骤。
func ScanMobile(ctx context.Context, root string, opt Options) (*NativeReport, error) {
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
		hits, osHints, err := scanMobileFile(path, relPath)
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
		name := filepath.Base(root)
		if isMobileSource(name) || strings.HasSuffix(strings.ToLower(name), ".java") {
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
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		lower := strings.ToLower(name)
		if !isMobileSource(name) && !strings.HasSuffix(lower, ".java") && lower != "network_security_config.xml" {
			return nil
		}
		if strings.HasSuffix(lower, ".java") && !looksAndroidPath(relPath) && profileHasAndroid(profile) == false {
			return nil
		}
		if rep.Files >= maxMobileFiles {
			rep.Notes = append(rep.Notes, "已达到 8000 个移动端文件上限")
			return fs.SkipAll
		}
		return scanFile(path)
	})
	return rep, err
}

func profileHasAndroid(p Profile) bool {
	return p.Has("android") || containsOS(p.NativeOS, "android")
}

func looksAndroidPath(relPath string) bool {
	slash := strings.ToLower(filepath.ToSlash(relPath))
	return strings.Contains(slash, "/android") || strings.Contains(slash, "androidmanifest") || strings.Contains(slash, "/app/src/")
}

func scanMobileFile(path, relPath string) ([]NativeHit, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var (
		hits    []NativeHit
		osHints []string
		lineNo  int
		body    strings.Builder
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lowerName := strings.ToLower(filepath.Base(path))
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		body.WriteString(line)
		body.WriteByte('\n')
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		osHints = appendMobileOS(osHints, lowerName, trim)
		hits = append(hits, scanMobileLine(relPath, lineNo, trim, lowerName)...)
	}
	text := body.String()
	if lowerName == "androidmanifest.xml" {
		hits = append(hits, scanAndroidManifest(relPath, text)...)
	}
	if lowerName == "info.plist" || strings.HasSuffix(lowerName, ".entitlements") {
		hits = append(hits, scanApplePlist(relPath, lowerName, text)...)
	}
	return hits, osHints, sc.Err()
}

func scanMobileLine(file string, line int, text, name string) []NativeHit {
	var hits []NativeHit
	add := func(rule, category, kind, title, sev, cwe, sink string) {
		hits = append(hits, NativeHit{
			RuleID: rule, Domain: "mobile", Category: category, Kind: kind,
			Title: title, Severity: sev, CWE: cwe, File: file, Line: line,
			Sink: sink, Evidence: trim(text, 160),
		})
	}
	androidSrc := strings.HasSuffix(name, ".java") || strings.HasSuffix(name, ".kt")
	appleSrc := strings.HasSuffix(name, ".swift") || strings.HasSuffix(name, ".m") || strings.HasSuffix(name, ".mm")
	if androidSrc {
		if strings.Contains(text, "MODE_WORLD_READABLE") || strings.Contains(text, "MODE_WORLD_WRITEABLE") {
			add("CL074", "storage", "structural", "使用全局可读写的应用存储模式", "high", "CWE-276", firstPresent(text, "MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"))
		}
		if strings.Contains(text, "addJavascriptInterface") {
			add("CL073", "webview", "heuristic", "WebView 向页面暴露了 JavaScript 接口", "high", "CWE-749", "addJavascriptInterface")
		}
		if strings.Contains(text, "setJavaScriptEnabled(true)") || strings.Contains(text, "javaScriptEnabled = true") {
			add("CL076", "webview", "heuristic", "WebView 启用了 JavaScript", "medium", "CWE-749", "setJavaScriptEnabled")
		}
		if strings.Contains(text, "rawQuery(") && (strings.Contains(text, "+") || strings.Contains(text, "${")) {
			add("CL075", "injection", "heuristic", "Android 原始查询由动态字符串构成", "high", "CWE-89", "rawQuery")
		}
		if (strings.Contains(text, "Runtime.getRuntime().exec") || strings.Contains(text, "ProcessBuilder(")) && !strings.Contains(text, "\"") {
			add("CL077", "command", "heuristic", "Android 命令执行参数可能来自动态输入", "high", "CWE-78", "exec")
		}
	}
	if appleSrc {
		if strings.Contains(text, "kSecAttrAccessibleAlways") {
			add("CL084", "storage", "structural", "Keychain 项目使用始终可访问属性", "high", "CWE-311", "kSecAttrAccessibleAlways")
		}
		if strings.Contains(text, "UserDefaults") && secretMobileWord(text) {
			add("CL082", "storage", "heuristic", "可能把令牌或口令写入 UserDefaults", "medium", "CWE-922", "UserDefaults")
		}
		if strings.Contains(text, "UIPasteboard") && secretMobileWord(text) {
			add("CL083", "storage", "heuristic", "可能把敏感数据写入系统粘贴板", "medium", "CWE-200", "UIPasteboard")
		}
		if strings.Contains(text, "javaScriptEnabled") || strings.Contains(text, "JSEnabled") {
			add("CL085", "webview", "heuristic", "应用内网页视图启用了脚本", "medium", "CWE-749", "javaScriptEnabled")
		}
	}
	if name == "network_security_config.xml" && strings.Contains(text, "cleartextTrafficPermitted=\"true\"") {
		add("CL072", "network", "structural", "网络安全配置允许明文流量", "medium", "CWE-319", "cleartextTrafficPermitted")
	}
	return hits
}

func scanAndroidManifest(file, text string) []NativeHit {
	var hits []NativeHit
	add := func(rule, category, title, sev, cwe, sink, evidence string, line int) {
		hits = append(hits, NativeHit{
			RuleID: rule, Domain: "mobile", Category: category, Kind: "structural",
			Title: title, Severity: sev, CWE: cwe, File: file, Line: line,
			Sink: sink, Evidence: evidence,
		})
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.Contains(line, "android:allowBackup=\"true\"") {
			add("CL071", "storage", "应用允许备份私有数据", "medium", "CWE-530", "allowBackup", strings.TrimSpace(line), i+1)
		}
		if strings.Contains(line, "android:debuggable=\"true\"") {
			add("CL072", "exposure", "应用以可调试方式发布", "high", "CWE-489", "debuggable", strings.TrimSpace(line), i+1)
		}
		if strings.Contains(line, "android:usesCleartextTraffic=\"true\"") {
			add("CL072", "network", "应用允许明文流量", "medium", "CWE-319", "usesCleartextTraffic", strings.TrimSpace(line), i+1)
		}
		if strings.Contains(line, "android:exported=\"true\"") && !strings.Contains(line, "android:permission=") {
			add("CL070", "ipc", "导出组件未设置权限保护", "high", "CWE-926", "exported", strings.TrimSpace(line), i+1)
		}
	}
	return hits
}

func scanApplePlist(file, name, text string) []NativeHit {
	var hits []NativeHit
	add := func(rule, category, title, sev, cwe, sink string, line int) {
		hits = append(hits, NativeHit{
			RuleID: rule, Domain: "mobile", Category: category, Kind: "structural",
			Title: title, Severity: sev, CWE: cwe, File: file, Line: line,
			Sink: sink, Evidence: sink,
		})
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.Contains(line, "NSAllowsArbitraryLoads") {
			window := line
			if i+1 < len(lines) {
				window += lines[i+1]
			}
			if strings.Contains(window, "<true") {
				add("CL080", "network", "App Transport Security 允许任意加载", "high", "CWE-319", "NSAllowsArbitraryLoads", i+1)
			}
		}
		if nameHasEntitlement(name) && strings.Contains(line, "get-task-allow") {
			window := line
			if i+1 < len(lines) {
				window += lines[i+1]
			}
			if strings.Contains(window, "<true") {
				add("CL081", "exposure", "发布配置仍允许调试器附着", "high", "CWE-489", "get-task-allow", i+1)
			}
		}
	}
	return hits
}

func nameHasEntitlement(name string) bool {
	return strings.HasSuffix(name, ".entitlements")
}

func appendMobileOS(in []string, name, line string) []string {
	switch {
	case name == "androidmanifest.xml" || strings.Contains(line, "android.") || strings.Contains(line, "Landroid/"):
		in = appendUnique(in, "android")
	case name == "info.plist" || strings.HasSuffix(name, ".entitlements") || strings.Contains(line, "UIKit") || strings.Contains(line, "SwiftUI"):
		in = appendUnique(in, "ios")
	}
	return in
}

func secretMobileWord(s string) bool {
	l := strings.ToLower(s)
	for _, key := range []string{"password", "passwd", "token", "secret", "apikey", "api_key", "credential"} {
		if strings.Contains(l, key) {
			return true
		}
	}
	return false
}

func firstPresent(text string, keys ...string) string {
	for _, key := range keys {
		if strings.Contains(text, key) {
			return key
		}
	}
	return ""
}
