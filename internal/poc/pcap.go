package poc

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/canglong/canglong/internal/model"
)

// Pcap 返回确定性的验证抓包方案：抓包命令 + 预期请求/响应流量描述。它只生成
// 方案，不实际抓包；真实抓包在验证阶段对授权目标执行。非远程规则退化为代码级
// 说明，不构造网络流量。
func Pcap(f model.Finding, target string) string {
	prof := pocProfile(f.RuleID)
	host, port := splitHostPort(target)
	sid := suricataSID(f)

	var b strings.Builder
	fmt.Fprintf(&b, "# 验证抓包方案（确定性生成，仅用于授权目标）\n")
	fmt.Fprintf(&b, "# 规则 %s · CWE %s · %s:%d\n", ruleOr(f.RuleID), f.CWE, f.File, f.Line)

	if prof.payload == "" || host == "" {
		fmt.Fprintf(&b, "# 代码级 / 非远程发现，不构造网络流量。复现步骤见「复现过程」。\n")
		return b.String()
	}

	filter := fmt.Sprintf("host %s and tcp port %s", host, port)
	fmt.Fprintf(&b, "# tcpdump 抓包（验证时运行）\n")
	fmt.Fprintf(&b, "tcpdump -i any -s 0 -w canglong-%d.pcap '%s'\n", sid, filter)
	fmt.Fprintf(&b, "# 或 tshark\n")
	fmt.Fprintf(&b, "tshark -i any -f '%s' -w canglong-%d.pcapng\n", filter, sid)

	fmt.Fprintf(&b, "\n# 预期流量（重放后应能看到）\n")
	param := firstParam(f)
	fmt.Fprintf(&b, "# 1) 请求：GET /?%s=%s HTTP/1.1\\r\\nHost: %s\n", param, url.QueryEscape(prof.payload), host)
	fmt.Fprintf(&b, "# 2) 响应：状态码与正文命中以下指示串之一：\n")
	for _, m := range prof.match {
		fmt.Fprintf(&b, "#      - %s\n", m)
	}
	if len(prof.match) == 0 {
		fmt.Fprintf(&b, "#      - （该规则无固定指示串，需人工比对响应差异）\n")
	}
	return b.String()
}

func splitHostPort(target string) (string, string) {
	raw := strings.TrimSpace(target)
	if raw == "" {
		return "", "80"
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "80"
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}
	return host, port
}

func firstParam(f model.Finding) string {
	switch f.RuleID {
	case "CL008":
		return "url"
	case "CL011":
		return "redirect"
	default:
		return "id"
	}
}

func ruleOr(rule string) string {
	if rule == "" {
		return "CL000"
	}
	return rule
}
