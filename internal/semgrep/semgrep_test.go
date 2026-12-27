package semgrep

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseResults(t *testing.T) {
	root := t.TempDir()
	raw := []byte(`{
	  "results": [
	    {"check_id":"demo.rule","path":"` + filepath.ToSlash(filepath.Join(root, "app.py")) + `","start":{"line":7},
	     "extra":{"message":"动态命令","severity":"ERROR","metadata":{"cwe":["CWE-78: OS Command Injection"]}}},
	    {"check_id":"demo.rule","path":"` + filepath.ToSlash(filepath.Join(root, "app.py")) + `","start":{"line":7},
	     "extra":{"message":"duplicate","severity":"ERROR","metadata":{"cwe":"CWE-78"}}}
	  ]
	}`)
	hits, err := parseResults(raw, root)
	if err != nil || len(hits) != 1 {
		t.Fatalf("hits=%+v err=%v", hits, err)
	}
	if hits[0].File != "app.py" || hits[0].Line != 7 || hits[0].CWE != "CWE-78" || hits[0].Severity != "high" {
		t.Fatalf("hit=%+v", hits[0])
	}
}

func TestDefaultRulesCoverSQLInjection(t *testing.T) {
	raw, err := ruleFiles.ReadFile("rules/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, id := range []string{"canglong.java.sql-concat", "canglong.python.sql-concat", "canglong.php.sql-concat", "canglong.js.sql-concat", "CWE-89"} {
		if !strings.Contains(text, id) {
			t.Fatalf("默认规则缺少 %s", id)
		}
	}
}

func TestAvailableDoesNotPanic(t *testing.T) {
	_ = Available()
	_ = os.Getenv("PATH")
}
