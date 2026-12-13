package workspace

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeArchivePath(t *testing.T) {
	root := t.TempDir()
	if _, err := safeArchivePath(root, "../evil.txt"); err == nil {
		t.Fatal("parent traversal should be rejected")
	}
	if _, err := safeArchivePath(root, "/etc/passwd"); err != nil {
		// Leading slash is stripped and kept inside the workspace; either a
		// rejection or an in-workspace path is acceptable, never an escape.
		t.Fatalf("leading slash handling: %v", err)
	}
	got, err := safeArchivePath(root, "a/b.txt")
	if err != nil || !strings.HasPrefix(got, filepath.Clean(root)) {
		t.Fatalf("path=%q err=%v", got, err)
	}
}

func TestExtractZipRejectsTraversal(t *testing.T) {
	src := filepath.Join(t.TempDir(), "bad.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	_ = f.Close()
	if err := ExtractArchive(src, t.TempDir()); err == nil {
		t.Fatal("zip slip should be rejected")
	}
}

func TestExtractZipAndInspect(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	write := func(name, body string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	write("go.mod", "module example.com/app\n\nrequire github.com/gin-gonic/gin v1.0.0\n")
	write("main.go", "package main\nfunc main(){}\n")
	_ = zw.Close()
	_ = f.Close()

	dest := t.TempDir()
	if err := ExtractArchive(src, dest); err != nil {
		t.Fatal(err)
	}
	inspection, err := Inspect(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !inspection.Profile.Supported || inspection.Profile.GoFiles != 1 {
		t.Fatalf("profile=%+v", inspection.Profile)
	}
	if len(inspection.Profile.Frameworks) == 0 || inspection.Profile.Frameworks[0] != "Gin" {
		t.Fatalf("frameworks=%v", inspection.Profile.Frameworks)
	}
	if len(inspection.Tree) == 0 {
		t.Fatal("tree is empty")
	}
}

func TestSafePaths(t *testing.T) {
	root := t.TempDir()
	got, err := SafePaths(root, []string{"internal/api", "./cmd//main.go"})
	if err != nil || len(got) != 2 {
		t.Fatalf("paths=%v err=%v", got, err)
	}
	if _, err := SafePaths(root, []string{"../etc"}); err == nil {
		t.Fatal("traversal should be rejected")
	}
}

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "main.go"), []byte("package main\nfunc main(){}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ws, err := m.CreateLocal(LocalInput{Name: "local", Path: local})
	if err != nil {
		t.Fatal(err)
	}
	if ws.Status != StatusReady || ws.Managed {
		t.Fatalf("workspace=%+v", ws)
	}
	if got, ok := m.Get(ws.ID); !ok || got.Name != "local" {
		t.Fatalf("get=%+v ok=%v", got, ok)
	}
	if err := m.Delete(ws.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(local); err != nil {
		t.Fatal("local unmanaged path must not be deleted")
	}
	reopened, err := Open(dir)
	if err != nil || len(reopened.List()) != 0 {
		t.Fatalf("reopen list=%+v err=%v", reopened.List(), err)
	}
}
