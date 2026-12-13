package bus

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalWorkerSniffAndExtract(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	worker := NewLocalWorker()
	ctx := context.Background()
	out, err := worker.Call(ctx, "facts.sniff", json.RawMessage(`{"path":`+quote(dir)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	var sniff map[string]any
	if err := json.Unmarshal(out, &sniff); err != nil || sniff["go_files"].(float64) != 1 {
		t.Fatalf("sniff=%s err=%v", out, err)
	}
	out, err = worker.Call(ctx, "facts.extract", json.RawMessage(`{"path":`+quote(dir)+`}`))
	if err != nil {
		t.Fatal(err)
	}
	var extract map[string]any
	if err := json.Unmarshal(out, &extract); err != nil || extract["files"].(float64) != 1 {
		t.Fatalf("extract=%s err=%v", out, err)
	}
	reg := NewRegistry()
	reg.Register(worker)
	infos := reg.List(ctx)
	if len(infos) != 1 || infos[0].ID != "local" || len(infos[0].Tools) != 4 {
		t.Fatalf("infos=%+v", infos)
	}
}

func TestSandboxDisabled(t *testing.T) {
	worker := NewSandboxWorker("")
	if worker.Health(context.Background()).Status != "disabled" {
		t.Fatal("sandbox should be disabled without an image")
	}
	if _, err := worker.Call(context.Background(), "audit.run", json.RawMessage(`{}`)); err == nil {
		t.Fatal("disabled sandbox should reject calls")
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
