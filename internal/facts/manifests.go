package facts

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// readManifests 收集非 Go 依赖清单。这里只建立供应链事实，不把清单本身当成漏洞。
func readManifests(prog *Program) {
	if prog.Root == "" {
		return
	}
	_ = filepath.WalkDir(prog.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		relPath := rel(prog.Root, path)
		if d.IsDir() {
			if path != prog.Root && (strings.HasPrefix(name, ".") || skipDir(name)) {
				return filepath.SkipDir
			}
			return nil
		}
		switch name {
		case "package.json":
			parsePackageJSON(prog, path, relPath)
		case "requirements.txt":
			parseRequirements(prog, path)
		case "composer.json":
			parseComposerJSON(prog, path)
		case "pom.xml":
			prog.Requires = append(prog.Requires, "maven:"+relPath)
			prog.Notes = append(prog.Notes, "发现 Maven 清单 "+relPath+"，已知漏洞检查需要对应生态扫描器")
		}
		return nil
	})
}

func parsePackageJSON(prog *Program, path, relPath string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(b, &doc) != nil {
		prog.Notes = append(prog.Notes, relPath+" 无法解析")
		return
	}
	add := func(deps map[string]string) {
		for name, ver := range deps {
			prog.Requires = append(prog.Requires, "npm:"+name+"@"+ver)
		}
	}
	add(doc.Dependencies)
	add(doc.DevDependencies)
}

func parseRequirements(prog *Program, path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		name, ver, _ := strings.Cut(line, "==")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if ver == "" {
			prog.Requires = append(prog.Requires, "pypi:"+name)
			continue
		}
		prog.Requires = append(prog.Requires, "pypi:"+name+"@"+strings.TrimSpace(ver))
	}
}

func parseComposerJSON(prog *Program, path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Require map[string]string `json:"require"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return
	}
	for name, ver := range doc.Require {
		if name == "php" {
			continue
		}
		prog.Requires = append(prog.Requires, "composer:"+name+"@"+ver)
	}
}
