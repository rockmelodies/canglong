package binfact

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectSelf(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("无法获取当前可执行文件")
	}
	p, err := Inspect(exe)
	if err != nil {
		t.Fatalf("Inspect(self) = %v", err)
	}
	if p.Format != "elf" && p.Format != "pe" {
		t.Fatalf("format = %q, want elf/pe", p.Format)
	}
	if p.Bits != 32 && p.Bits != 64 {
		t.Fatalf("bits = %d, want 32/64", p.Bits)
	}
	if p.Arch == "" {
		t.Fatal("arch should not be empty")
	}
}

func TestInspectRejectsText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(path, []byte("not a binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(path); err == nil {
		t.Fatal("expected error for a non-binary file")
	}
}

func TestInspectMissingFile(t *testing.T) {
	if _, err := Inspect(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing file")
	}
}