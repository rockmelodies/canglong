package semgrep

import (
	"os"
	"path/filepath"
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

func TestAvailableDoesNotPanic(t *testing.T) {
	_ = Available()
	_ = os.Getenv("PATH")
}
