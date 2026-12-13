package evolution

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var ruleName = regexp.MustCompile(`^CL[0-9]{3}$`)

// Crystallize 把一张已经稳定的战术卡写成未注册的 Go 检查器。
// 生成结果只复述验证器谓词，调用方必须人工审阅后才能合并进规则包。
func Crystallize(a Asset) (source, test string, err error) {
	if a.Heuristic {
		return "", "", errors.New("启发式规则不能硬化成确认检查器")
	}
	if a.Kind == KindAnti {
		return "", "", errors.New("反模式保持为文字，不生成检查器")
	}
	if a.Predicate != PredVerifier {
		return "", "", errors.New("只有验证器谓词可以硬化")
	}
	if !ruleName.MatchString(a.RuleID) {
		return "", "", errors.New("规则编号不能进入生成代码")
	}
	if err := CheckText(a.Title + "\n" + a.Body); err != nil {
		return "", "", err
	}
	name := "Match" + a.RuleID
	source = fmt.Sprintf(`package candidate

// 由进化工具匠生成，尚未注册到规则引擎。
// 资产 %s 只复述验证器谓词，不运行被审计程序。

func %s(constArg, tainted, reachable, sanitized bool) string {
	if constArg || sanitized || !tainted || !reachable {
		return "rejected"
	}
	return "confirmed"
}
`, a.ID, name)
	if err := vetGenerated(source); err != nil {
		return "", "", err
	}
	test = fmt.Sprintf("package candidate\n\n// %s 的夹具期望：污点且可达为 confirmed，常量或已清理为 rejected。\n", name)
	return source, test, nil
}

// SemgrepRule 为已经硬化的 SQL 查询模式生成防守型规则。其他规则保持 Go 检查器，不臆造模式。
func SemgrepRule(a Asset) (string, error) {
	if a.RuleID != "CL005" {
		return "", errors.New("这条规则还不能生成 Semgrep")
	}
	if err := CheckText(a.Title + "\n" + a.Body); err != nil {
		return "", err
	}
	rule := fmt.Sprintf(`rules:
  - id: canglong.go.sql.sprintf-query
    languages: [go]
    severity: WARNING
    message: "检测到通过 fmt.Sprintf 构造 SQL 查询字符串，建议改用参数化占位符。"
    metadata:
      cwe: "CWE-89"
      origin_skill: %q
    patterns:
      - pattern-either:
          - pattern: $DB.Query(fmt.Sprintf($FMT, ...), ...)
          - pattern: $DB.QueryContext($CTX, fmt.Sprintf($FMT, ...), ...)
          - pattern: $DB.Exec(fmt.Sprintf($FMT, ...), ...)
          - pattern: $DB.ExecContext($CTX, fmt.Sprintf($FMT, ...), ...)
      - pattern-not: $DB.Query(fmt.Sprintf("...", "..."), ...)
`, a.ID)
	if err := validateSemgrep(rule); err != nil {
		return "", err
	}
	return rule, nil
}

func validateSemgrep(rule string) error {
	for _, need := range []string{"rules:", "languages: [go]", "pattern-either:", "pattern-not:", "CWE-89"} {
		if !strings.Contains(rule, need) {
			return errors.New("Semgrep 规则缺少必要字段")
		}
	}
	lower := strings.ToLower(rule)
	for _, banned := range []string{"os/exec", "net/http", "payload", "exploit"} {
		if strings.Contains(lower, banned) {
			return errors.New("Semgrep 规则含有不允许的内容")
		}
	}
	return nil
}

// WriteBundle 只允许把硬化产物写进规则目录。策略门、夹具真值和部署脚本不在白名单里。
func WriteBundle(repoRoot, rel string, body []byte) error {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == "." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "..") {
		return errors.New("硬化产物路径不合法")
	}
	allowed := false
	for _, prefix := range []string{"rules/semgrep/", "internal/drivers/static/generated/"} {
		if strings.HasPrefix(rel, prefix) {
			allowed = true
		}
	}
	if !allowed {
		return errors.New("硬化产物只能写入规则目录")
	}
	for _, banned := range []string{"policy_gate", "arena/fixtures", "deploy"} {
		if strings.Contains(rel, banned) {
			return errors.New("硬化产物不能改写真值或策略门")
		}
	}
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return err
	}
	dest := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dest, body, 0o644)
}

func vetGenerated(source string) error {
	lower := strings.ToLower(source)
	for _, banned := range []string{"os/exec", "net/http", "plugin.", "unsafe.", "exec.command"} {
		if strings.Contains(lower, banned) {
			return errors.New("生成代码含有不允许的能力")
		}
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "candidate.go", source, parser.AllErrors); err != nil {
		return err
	}
	return nil
}
