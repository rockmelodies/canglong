package poc

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

// suricataSID 为一条发现派生稳定的 Suricata SID（本地规则段，远低于 SID 上限）。
func suricataSID(f model.Finding) int {
	sum := sha256.Sum256([]byte(f.RuleID + "\x00" + f.File + "\x00" + fmt.Sprint(f.Line)))
	return 2000000 + int(sum[0])<<16 + int(sum[1])<<8 + int(sum[2])
}

// suricataContent 转义 Suricata content 里的双引号与反斜杠。
func suricataContent(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, ";", "|3B|")
	return s
}

// Suricata 返回确定性生成的 Suricata 检测规则：对远程可利用发现生成 HTTP 载荷
// 匹配签名，对非远程发现生成一条「需人工确认」的占位说明（不产生误报规则）。
func Suricata(f model.Finding) []string {
	prof := pocProfile(f.RuleID)
	if prof.payload == "" {
		return nil
	}
	rule := ruleOr(f.RuleID)
	sid := suricataSID(f)
	payload := suricataContent(prof.payload)
	cwe := f.CWE
	if cwe == "" {
		cwe = "CWE-0"
	}
	title := f.Title
	if title == "" {
		title = rule
	}
	msg := fmt.Sprintf("Canglong %s %s", rule, title)
	msg = strings.ReplaceAll(msg, "\"", "'")

	sig := fmt.Sprintf(
		`alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"%s"; flow:to_server,established; http.uri; content:"%s"; nocase; metadata:cwe %s,rule %s,engine canglong; classtype:web-application-attack; sid:%d; rev:1;)`,
		msg, payload, cwe, rule, sid,
	)
	out := []string{sig}

	// 有稳定指示串时，追加一条响应方向规则，帮助从回显侧确认命中。
	if len(prof.match) > 0 {
		var contents []string
		for _, m := range prof.match {
			contents = append(contents, `content:"`+suricataContent(m)+`"; nocase;`)
		}
		joined := strings.Join(contents, " ")
		rsig := fmt.Sprintf(
			`alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"%s (response)"; flow:to_client,established; http.response_body; %s metadata:cwe %s,rule %s,engine canglong; classtype:web-application-attack; sid:%d; rev:1;)`,
			msg, joined, cwe, rule, sid+1,
		)
		out = append(out, rsig)
	}
	return out
}