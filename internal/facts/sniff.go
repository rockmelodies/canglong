package facts

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Profile 是审计开始前的语言与构建文件嗅探结果。
type Profile struct {
	Languages []string
	GoFiles   int
	JavaFiles int
	PyFiles   int
	PHPFiles  int
	JSFiles   int
}

// Sniff 统计目录里能识别的源码。它不解析语法，只用来避免把空结果标成完成。
func Sniff(root string) (Profile, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Profile{}, err
	}
	var profile Profile
	if !info.IsDir() {
		profile.add(filepath.Base(root))
		return profile, nil
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || skipDir(name)) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		profile.add(name)
		return nil
	})
	return profile, err
}

func (p *Profile) add(name string) {
	switch {
	case name == "go.mod" || strings.HasSuffix(name, ".go"):
		p.note("go")
		if strings.HasSuffix(name, ".go") {
			p.GoFiles++
		}
	case name == "pom.xml" || name == "build.gradle" || name == "build.gradle.kts" || strings.HasSuffix(name, ".java"):
		p.note("java")
		if strings.HasSuffix(name, ".java") {
			p.JavaFiles++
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
}

func (p *Profile) note(lang string) {
	for _, have := range p.Languages {
		if have == lang {
			return
		}
	}
	p.Languages = append(p.Languages, lang)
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

// Advice 是给操作者的下一步说明，不是审计结论。
func (p Profile) Advice() string {
	if len(p.Languages) == 0 {
		return "目录里没有识别到 Go、Java、Python、PHP 或 JS/TS 源码。"
	}
	if !p.Has("go") {
		return "当前事实层只解析 Go。检测到 " + strings.Join(p.Languages, "、") + "，任务已中止。可等待对应语言的分析器，或改扫 Go 模块。"
	}
	if p.GoFiles == 0 {
		return "发现 go.mod，但没有可解析的 .go 文件。"
	}
	return "发现 Go 文件，但没有解析出函数。请检查语法错误、构建标签，或是否把源码放在了被跳过的目录。"
}
