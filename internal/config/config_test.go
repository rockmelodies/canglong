package config

import (
	"path/filepath"
	"testing"
)

func TestLoadCreatesStableMasterKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CANGLONG_DATA", dir)
	t.Setenv("CANGLONG_MASTER_KEY", "")
	t.Setenv("CANGLONG_CONTROL_STORE", "")

	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.MasterKey) != 32 {
		t.Fatalf("master key length=%d", len(cfg.MasterKey))
	}
	if filepath.Dir(cfg.ControlPath) != filepath.Join(dir, "control") {
		t.Fatalf("control path=%s", cfg.ControlPath)
	}
	again, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if string(cfg.MasterKey) != string(again.MasterKey) {
		t.Fatal("master key should be stable across loads")
	}
}
