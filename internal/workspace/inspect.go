package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/canglong/canglong/internal/facts"
	"github.com/canglong/canglong/internal/semgrep"
)

const (
	maxTreeNodes = 4000
	maxTreeDepth = 5
)

var noisyDirs = map[string]bool{
	".git": true, ".svn": true, ".hg": true, "vendor": true, "node_modules": true,
	"testdata": true, "dist": true, "bin": true, "third_party": true,
	".venv": true, "venv": true, "__pycache__": true, "target": true, ".idea": true,
	".vscode": true, ".next": true, "coverage": true,
}

var buildFileNames = map[string]bool{
	"go.mod": true, "go.sum": true, "pom.xml": true, "build.gradle": true,
	"build.gradle.kts": true, "settings.gradle": true, "package.json": true,
	"package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true,
	"requirements.txt": true, "pyproject.toml": true, "setup.py": true,
	"composer.json": true, "composer.lock": true, "Dockerfile": true,
	"docker-compose.yml": true, "docker-compose.yaml": true,
	"Makefile": true, "CMakeLists.txt": true, "Kconfig": true, "Kbuild": true,
	"AndroidManifest.xml": true, "Info.plist": true,
}

// Inspect performs the pre-flight language, build and framework detection.
func Inspect(root string) (Inspection, error) {
	info, err := os.Stat(root)
	if err != nil {
		return Inspection{}, err
	}
	if !info.IsDir() {
		profile := Profile{}
		lower := strings.ToLower(root)
		switch {
		case strings.HasSuffix(lower, ".go"):
			profile.Languages = []string{"go"}
			profile.GoFiles = 1
			profile.Supported = true
		case strings.HasSuffix(lower, ".c") || strings.HasSuffix(lower, ".h") || strings.HasSuffix(lower, ".cc") || strings.HasSuffix(lower, ".cpp"):
			profile.Languages = []string{"c"}
			profile.CFiles = 1
			profile.Supported = true
		case strings.HasSuffix(lower, ".kt") || strings.HasSuffix(lower, ".swift") || strings.HasSuffix(lower, ".m") || strings.HasSuffix(lower, ".mm") || strings.HasSuffix(lower, "androidmanifest.xml") || strings.HasSuffix(lower, "info.plist"):
			profile.Languages = []string{"mobile"}
			profile.MobileFiles = 1
			profile.Supported = true
		case strings.HasSuffix(lower, ".java") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".php") || strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".ts"):
			profile.Languages = []string{"script"}
			profile.Supported = true
		default:
			profile.Reason = "当前可分析 Go、C/C++、Android、iOS、Java、Python、PHP 与 JS/TS 源码"
		}
		return Inspection{Profile: profile, Tree: []TreeNode{{Name: filepath.Base(root), Path: filepath.Base(root), Type: "file", Size: info.Size()}}}, nil
	}
	sniffed, err := facts.Sniff(root)
	if err != nil {
		return Inspection{}, err
	}
	profile := Profile{
		Languages: sniffed.Languages, GoFiles: sniffed.GoFiles, JavaFiles: sniffed.JavaFiles,
		PyFiles: sniffed.PyFiles, PHPFiles: sniffed.PHPFiles, JSFiles: sniffed.JSFiles,
		CFiles: sniffed.CFiles, MobileFiles: sniffed.MobileFiles, NativeOS: sniffed.NativeOS,
	}
	profile.Supported = profile.GoFiles > 0 || profile.CFiles > 0 || profile.MobileFiles > 0 || sniffed.HasMobile() || sniffed.HasScript() || (len(profile.Languages) > 0 && semgrep.Available())
	if !profile.Supported {
		profile.Reason = "当前可分析 Go、C/C++、Android、iOS、Java、Python、PHP 与 JS/TS；无法分析 " + strings.Join(profile.Languages, "、")
		if len(profile.Languages) == 0 {
			profile.Reason = "目录里没有识别到可分析的源码"
		}
	}
	collectFiles(root, &profile)
	sort.Strings(profile.BuildFiles)
	profile.Frameworks = detectFrameworks(root, profile.BuildFiles)
	counter := 0
	tree, err := buildTree(root, "", 0, &counter)
	if err != nil {
		return Inspection{}, err
	}
	return Inspection{Profile: profile, Tree: tree, BuildFiles: profile.BuildFiles, Frameworks: profile.Frameworks}, nil
}

// Tree returns a workspace-relative tree rooted at sub (safe against traversal).
func Tree(workspaceRoot, sub string) ([]TreeNode, error) {
	rootAbs, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return nil, err
	}
	start := rootAbs
	if strings.TrimSpace(sub) != "" {
		start, err = filepath.Abs(filepath.Join(rootAbs, filepath.FromSlash(sub)))
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(rootAbs, start)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, errors.New("目录不在工作区内")
		}
	}
	info, err := os.Stat(start)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []TreeNode{{Name: info.Name(), Path: filepath.ToSlash(sub), Type: "file", Size: info.Size()}}, nil
	}
	counter := 0
	return buildTree(start, filepath.ToSlash(strings.Trim(sub, "/")), 0, &counter)
}

func buildTree(dir, prefix string, depth int, counter *int) ([]TreeNode, error) {
	if depth > maxTreeDepth || *counter >= maxTreeNodes {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir() != entries[j].IsDir() {
			return entries[i].IsDir()
		}
		return strings.ToLower(entries[i].Name()) < strings.ToLower(entries[j].Name())
	})
	var out []TreeNode
	for _, entry := range entries {
		if *counter >= maxTreeNodes {
			break
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") && name != ".github" {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		rel := filepath.ToSlash(filepath.Join(prefix, name))
		*counter = *counter + 1
		if entry.IsDir() {
			if noisyDirs[name] {
				continue
			}
			node := TreeNode{Name: name, Path: rel, Type: "dir"}
			children, err := buildTree(filepath.Join(dir, name), rel, depth+1, counter)
			if err != nil {
				return nil, err
			}
			node.Children = children
			out = append(out, node)
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		out = append(out, TreeNode{Name: name, Path: rel, Type: "file", Size: info.Size()})
	}
	return out, nil
}

func collectFiles(root string, profile *Profile) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && noisyDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if buildFileNames[d.Name()] {
			if rel, err := filepath.Rel(root, path); err == nil {
				profile.BuildFiles = append(profile.BuildFiles, filepath.ToSlash(rel))
			}
		}
		return nil
	})
}

func detectFrameworks(root string, buildFiles []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, rel := range buildFiles {
		path := filepath.Join(root, filepath.FromSlash(rel))
		b, err := os.ReadFile(path)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		text := strings.ToLower(string(b))
		switch filepath.Base(rel) {
		case "go.mod":
			if strings.Contains(text, "gin-gonic/gin") {
				add("Gin")
			}
			if strings.Contains(text, "labstack/echo") {
				add("Echo")
			}
			if strings.Contains(text, "gofiber/fiber") {
				add("Fiber")
			}
			if strings.Contains(text, "gorm.io/gorm") {
				add("GORM")
			}
			if strings.Contains(text, "entgo.io/ent") {
				add("Ent")
			}
		case "pom.xml", "build.gradle", "build.gradle.kts":
			if strings.Contains(text, "spring-boot") || strings.Contains(text, "springframework") {
				add("Spring Boot")
			}
		case "requirements.txt", "pyproject.toml", "setup.py":
			if strings.Contains(text, "django") {
				add("Django")
			}
			if strings.Contains(text, "flask") {
				add("Flask")
			}
			if strings.Contains(text, "fastapi") {
				add("FastAPI")
			}
		case "package.json":
			if strings.Contains(text, `"express"`) {
				add("Express")
			}
			if strings.Contains(text, `"next"`) {
				add("Next.js")
			}
			if strings.Contains(text, `"@nestjs/core"`) {
				add("NestJS")
			}
			if strings.Contains(text, `"koa"`) {
				add("Koa")
			}
		case "composer.json":
			if strings.Contains(text, "laravel/framework") {
				add("Laravel")
			}
			if strings.Contains(text, "symfony/") {
				add("Symfony")
			}
		}
	}
	sort.Strings(out)
	return out
}
