package poc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

func yamlQuote(s string) string {
	s = strings.ReplaceAll(s, "'", "''")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return "'" + s + "'"
}

func hash8(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func nucleiSeverity(sev string) string {
	switch sev {
	case "critical", "high", "medium", "low":
		return sev
	default:
		return "info"
	}
}

// nucleiTemplate 返回一个标准化的 nuclei YAML 模板。远程规则带验证请求与
// 匹配器；非远程规则退化为目标可达性检查，说明里注明需代码级人工确认。
func nucleiTemplate(f model.Finding) string {
	rule := f.RuleID
	if rule == "" {
		rule = "CL000"
	}
	cwe := f.CWE
	if cwe == "" {
		cwe = "CWE-0"
	}
	title := f.Title
	if title == "" {
		title = rule
	}
	desc := f.Remediation
	if desc == "" {
		desc = title
	}
	tag := f.Domain
	if tag == "" {
		tag = "canglong"
	}
	prof := pocProfile(rule)

	// 远程规则：把载荷 URL 编码后塞进查询参数。编码后为 ASCII 安全，无 YAML 引号冲突。
	var httpBlock string
	if prof.payload != "" {
		enc := url.QueryEscape(prof.payload)
		words := make([]string, len(prof.match))
		for i, m := range prof.match {
			words[i] = yamlQuote(m)
		}
		joined := strings.Join(words, "\n          - ")
		httpBlock = fmt.Sprintf(`http:
  - method: GET
    path:
      - "{{BaseURL}}/?id=%s"
    matchers-condition: or
    matchers:
      - type: word
        part: body
        condition: or
        words:
          - %s`, enc, joined)
	} else {
		httpBlock = `http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: status
        status:
          - 200`
	}

	return fmt.Sprintf(`id: canglong-%s-%s
info:
  name: %s
  author: canglong
  severity: %s
  description: %s
  reference:
    - %s
  classification:
    cwe-id: %s
  tags: canglong,%s
%s
`,
		strings.ToLower(rule),
		hash8(rule+"|"+f.File+"|"+fmt.Sprint(f.Line)),
		yamlQuote(title),
		nucleiSeverity(f.Severity),
		yamlQuote(desc),
		yamlQuote(cwe),
		strings.ToLower(cwe),
		tag,
		httpBlock,
	)
}