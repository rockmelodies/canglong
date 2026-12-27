package poc

import (
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

func pythonQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	return `"` + s + `"`
}

func pyList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = pythonQuote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// pocsuite3Script 返回一个标准化的 pocsuite3 PoC。它只做验证请求，不执行
// 超出载荷范围的利用；非远程规则生成「需人工确认」的代码级脚本。
func pocsuite3Script(f model.Finding) string {
	rule := f.RuleID
	if rule == "" {
		rule = "CL000"
	}
	cwe := f.CWE
	if cwe == "" {
		cwe = "N/A"
	}
	title := f.Title
	if title == "" {
		title = rule
	}
	remediation := f.Remediation
	if remediation == "" {
		remediation = title
	}
	prof := pocProfile(rule)
	return fmt.Sprintf(`#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 苍龙确定性生成的 pocsuite3 复现脚本（标准化模板，仅用于授权目标验证）。
from pocsuite3.api import Output, POCBase, register_poc, requests, VUL_TYPE, POC_CATEGORY, OptDict

class CanglongPOC(POCBase):
    vulID = %s
    version = '1.0'
    author = ['canglong']
    vulDate = '2026-12-15'
    createDate = '2026-12-15'
    updateDate = '2026-12-15'
    references = [%s]
    name = %s
    appPowerLink = ''
    appName = %s
    appVersion = ''
    vulType = VUL_TYPE.CODE_EXECUTION
    category = POC_CATEGORY.EXPLOITS.REMOTE
    samples = []
    install_requires = []
    desc = %s
    pocDesc = %s
    payload = %s
    indicators = %s

    def _options(self):
        return OptDict()

    def _verify(self):
        result = {}
        if not self.payload:
            return self.parse_output({'url': self.url, 'AddInfo': '代码级发现，需人工确认，不自动利用'})
        for param in ['id', 'q', 'query', 'name', 'url', 'redirect', 'path']:
            target = self.url + '?' + param + '=' + self.payload
            try:
                r = requests.get(target, timeout=10)
                text = (r.text or '') + '\n' + '\n'.join(r.headers.values())
            except Exception:
                continue
            for ind in self.indicators:
                if ind in text:
                    return self.parse_output({'url': target, 'AddInfo': 'matched: ' + ind})
        return self.parse_output({'url': self.url, 'AddInfo': 'no indicator matched'})

    def _attack(self):
        return self._verify()

register_poc(CanglongPOC)
`,
		pythonQuote("0"),
		pythonQuote(cwe),
		pythonQuote(title),
		pythonQuote("target"),
		pythonQuote(remediation),
		pythonQuote(fmt.Sprintf("规则 %s · CWE %s · 位置 %s:%d", rule, cwe, f.File, f.Line)),
		pythonQuote(prof.payload),
		pyList(prof.match),
	)
}