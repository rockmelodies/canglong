package poc

import (
	"strings"
	"testing"

	"github.com/canglong/canglong/internal/model"
)

func finding() model.Finding {
	return model.Finding{
		ID: "f1", RuleID: "CL005", Domain: "injection", Title: "SQL 注入",
		Severity: "high", Status: "confirmed", CWE: "CWE-89",
		File: "main.go", Line: 42, Function: "query", Evidence: "db.Query(sql)",
		Remediation: "参数化查询",
	}
}

func TestSuricataGeneratesRule(t *testing.T) {
	rules := Suricata(finding())
	if len(rules) == 0 {
		t.Fatal("远程 SQL 注入应生成 Suricata 规则")
	}
	first := rules[0]
	if !strings.HasPrefix(first, "alert http ") {
		t.Fatalf("规则应以 alert http 开头，得到：%s", first)
	}
	if !strings.Contains(first, "content:") || !strings.Contains(first, "sid:") {
		t.Fatalf("规则应包含 content 与 sid，得到：%s", first)
	}
}

func TestSuricataDeterministicSID(t *testing.T) {
	a := Suricata(finding())
	b := Suricata(finding())
	if a[0] != b[0] {
		t.Fatal("同一条发现的 SID 应确定稳定")
	}
}

func TestSuricataSkipsNonRemote(t *testing.T) {
	f := finding()
	f.RuleID = "CL001" // 硬编码凭据，无远程载荷
	if got := Suricata(f); len(got) != 0 {
		t.Fatalf("非远程规则不应生成 Suricata 规则，得到 %d 条", len(got))
	}
}

func TestPcapRemote(t *testing.T) {
	got := Pcap(finding(), "http://example.com:8080/app")
	if !strings.Contains(got, "tcpdump") {
		t.Fatal("远程规则应包含 tcpdump 抓包命令")
	}
	if !strings.Contains(got, "example.com") {
		t.Fatal("抓包方案应包含目标主机")
	}
	if !strings.Contains(got, "8080") {
		t.Fatal("抓包方案应包含目标端口")
	}
}

func TestPcapCodeLevel(t *testing.T) {
	f := finding()
	f.RuleID = "CL001"
	got := Pcap(f, "")
	if !strings.Contains(got, "代码级") {
		t.Fatalf("非远程规则应退化为代码级说明，得到：%s", got)
	}
}

func TestResolveAuto(t *testing.T) {
	if got := Resolve("auto", map[string]bool{"pocsuite3": true, "nuclei": true}); got != EnginePocsuite3 {
		t.Fatalf("auto 应优先 pocsuite3，得到 %s", got)
	}
	if got := Resolve("auto", map[string]bool{"nuclei": true}); got != EngineNuclei {
		t.Fatalf("仅有 nuclei 时 auto 应选 nuclei，得到 %s", got)
	}
	if got := Resolve("none", map[string]bool{"pocsuite3": true}); got != EngineNone {
		t.Fatalf("none 应解析为 none，得到 %s", got)
	}
}
