package facts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScanScriptLanguages(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"App.java": "class App { void f(String q) throws Exception { stmt.executeQuery(\"select \" + q); new ObjectInputStream(in); } }",
		"app.py":   "import os, pickle, yaml\nos.system(cmd)\npickle.loads(data)\nyaml.load(raw)\n",
		"app.php":  "<?php system($cmd); unserialize($blob); include $page;",
		"app.js":   "const cp = require('child_process'); cp.exec(cmd); eval(user); el.innerHTML = html;",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := ScanScript(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CL091", "CL092", "CL100", "CL101", "CL102", "CL111", "CL112", "CL114", "CL120", "CL121", "CL122"} {
		if !hasNativeRule(rep, rule) {
			t.Fatalf("缺少规则 %s: %+v", rule, rep.Hits)
		}
	}
}
