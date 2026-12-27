package facts

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Profile 是审计开始前的语言与构建文件嗅探结果。
type Profile struct {
	Languages   []string
	GoFiles     int
	JavaFiles   int
	PyFiles     int
	PHPFiles    int
	JSFiles     int
	CFiles      int
	KotlinFiles int
	SwiftFiles  int
	ObjCFiles   int
	MobileFiles int
	NativeOS    []string
}

// Sniff 统计目录里能识别的源码。它不解析语法，只用来避免把空结果标成完成。
func Sniff(root string) (Profile, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Profile{}, err
	}
	var profile Profile
	if !info.IsDir() {
		profile.add(filepath.Base(root), root)
		return profile, nil
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || skipDir(name) || skipNativeDir(name)) {
				return filepath.SkipDir
			}
			profile.noteOSDir(name)
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		profile.add(name, path)
		return nil
	})
	return profile, err
}

func (p *Profile) add(name, path string) {
	switch {
	case name == "go.mod" || strings.HasSuffix(name, ".go"):
		p.note("go")
		if strings.HasSuffix(name, ".go") {
			p.GoFiles++
		}
	case name == "pom.xml" || name == "build.gradle" || name == "build.gradle.kts" || strings.HasSuffix(name, ".java") || strings.HasSuffix(name, ".kt") || strings.HasSuffix(name, ".kts"):
		if strings.HasSuffix(name, ".kt") || strings.HasSuffix(name, ".kts") {
			p.note("kotlin")
			p.KotlinFiles++
		} else {
			p.note("java")
			if strings.HasSuffix(name, ".java") {
				p.JavaFiles++
			}
		}
	case name == "requirements.txt" || name == "pyproject.toml" || name == "setup.py" || strings.HasSuffix(name, ".py"):
		p.note("python")
		if strings.HasSuffix(name, ".py") {
			p.PyFiles++
		}
	case name == "composer.json" || strings.HasSuffix(name, ".php"):
		p.note("php")
		if strings.HasSuffix(name, ".php") {
			p.PHPFiles++
		}
	case name == "package.json" || strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".jsx") || strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".tsx"):
		p.note("javascript")
		if strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".jsx") || strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".tsx") {
			p.JSFiles++
		}
	}
	if isCSource(name) || isCBuild(name) {
		p.note("c")
		if isCSource(name) {
			p.CFiles++
		}
	}
	if isMobileSource(name) {
		p.MobileFiles++
		switch {
		case strings.HasSuffix(strings.ToLower(name), ".swift"):
			p.note("swift")
			p.SwiftFiles++
		case strings.HasSuffix(strings.ToLower(name), ".m") || strings.HasSuffix(strings.ToLower(name), ".mm"):
			p.note("objc")
			p.ObjCFiles++
		}
	}
	p.noteOSFile(name, path)
}

func (p *Profile) note(lang string) {
	for _, have := range p.Languages {
		if have == lang {
			return
		}
	}
	p.Languages = append(p.Languages, lang)
}

func (p *Profile) noteOS(name string) {
	for _, have := range p.NativeOS {
		if have == name {
			return
		}
	}
	p.NativeOS = append(p.NativeOS, name)
}

func (p *Profile) noteOSDir(name string) {
	switch strings.ToLower(name) {
	case "drivers", "kernel", "mm", "fs", "net", "arch":
		p.noteOS("linux-kernel")
	}
}

func (p *Profile) noteOSFile(name, path string) {
	lower := strings.ToLower(name)
	slash := filepath.ToSlash(strings.ToLower(path))
	switch {
	case lower == "kconfig" || lower == "maintainers" || strings.Contains(slash, "/include/linux/") || strings.HasSuffix(lower, "_defconfig"):
		p.noteOS("linux-kernel")
	case strings.HasSuffix(lower, ".inf") || strings.HasSuffix(lower, ".vcxproj") || lower == "sources" || strings.Contains(slash, "/ntddk"):
		p.noteOS("windows")
	case strings.Contains(slash, "/osfmk/") || strings.Contains(slash, "/iokit/") || strings.Contains(slash, "/bsd/"):
		p.noteOS("xnu")
	case strings.Contains(slash, "/sys/kern/") || strings.Contains(slash, "/sys/sys/"):
		p.noteOS("freebsd")
	}
	switch {
	case lower == "androidmanifest.xml" || strings.Contains(slash, "/androidmanifest.xml"):
		p.noteOS("android")
		p.note("android")
	case lower == "info.plist" || strings.HasSuffix(lower, ".entitlements") || strings.HasSuffix(lower, ".xcodeproj") || strings.HasSuffix(lower, ".xcworkspace"):
		p.noteOS("ios")
		p.note("ios")
	}
}

// Has 报告嗅探结果里是否包含某种语言。
func (p Profile) Has(lang string) bool {
	for _, have := range p.Languages {
		if have == lang {
			return true
		}
	}
	return false
}

// HasNative 报告是否存在可做系统/内核扫描的 C 源码。
func (p Profile) HasNative() bool {
	return p.CFiles > 0 || p.Has("c")
}

// HasMobile 报告是否存在可做 Android / iOS 扫描的工程或源码。
func (p Profile) HasMobile() bool {
	return p.MobileFiles > 0 || p.Has("android") || p.Has("ios") || p.Has("kotlin") || p.Has("swift") || p.Has("objc")
}

// HasScript 报告是否存在可做原生扫描的 Java、Python、PHP 或 JS/TS 源码。
func (p Profile) HasScript() bool {
	return p.JavaFiles > 0 || p.PyFiles > 0 || p.PHPFiles > 0 || p.JSFiles > 0 || p.KotlinFiles > 0 ||
		p.Has("java") || p.Has("python") || p.Has("php") || p.Has("javascript") || p.Has("kotlin")
}

// Advice 是给操作者的下一步说明，不是审计结论。
func (p Profile) Advice() string {
	if len(p.Languages) == 0 {
		return "目录里没有识别到 Go、Java、Kotlin、Python、PHP、JS/TS、C/C++、Swift 或 Objective-C 源码。"
	}
	if !p.Has("go") && !p.HasNative() && !p.HasMobile() && !p.HasScript() {
		return "当前原生分析覆盖 Go、C/C++、Android、iOS、Java、Python、PHP 与 JS/TS。检测到 " + strings.Join(p.Languages, "、") + "，任务已中止。"
	}
	if p.Has("go") && p.GoFiles == 0 && !p.HasNative() {
		return "发现 go.mod，但没有可解析的 .go 文件。"
	}
	if p.HasNative() && p.CFiles == 0 && !p.Has("go") {
		return "发现 C/C++ 构建文件，但没有可扫描的源码。"
	}
	return "发现源码，但没有解析出可审计单元。请检查语法错误、构建标签，或是否把源码放在了被跳过的目录。"
}

func isCSource(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isCBuild(name string) bool {
	switch name {
	case "Makefile", "makefile", "GNUmakefile", "CMakeLists.txt", "Kconfig", "Kbuild":
		return true
	default:
		return false
	}
}

func skipNativeDir(name string) bool {
	switch name {
	case "Documentation", "LICENSES":
		return true
	default:
		return false
	}
}

func isMobileSource(name string) bool {
	lower := strings.ToLower(name)
	switch {
	case lower == "androidmanifest.xml" || lower == "info.plist" || strings.HasSuffix(lower, ".entitlements"):
		return true
	case strings.HasSuffix(lower, ".kt") || strings.HasSuffix(lower, ".swift") || strings.HasSuffix(lower, ".m") || strings.HasSuffix(lower, ".mm"):
		return true
	default:
		return false
	}
}

func skipMobileDir(name string) bool {
	switch name {
	case "Pods", "DerivedData", ".gradle", "build", "Carthage":
		return true
	default:
		return skipNativeDir(name)
	}
}
