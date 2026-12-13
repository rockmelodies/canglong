// Package config resolves runtime paths and the control-plane master key.
package config

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/canglong/canglong/internal/secret"
)

// Config is the local control-plane configuration. DataDir is also passed to
// the existing engagement store; ControlPath only holds model/MCP settings.
type Config struct {
	DataDir     string
	ControlPath string
	MasterKey   []byte
}

// Load resolves dataDir (or CANGLONG_DATA), the control store path and the
// master key. The key comes from CANGLONG_MASTER_KEY when set, otherwise from
// <data>/keys/master.key, which is created with 0600 on first start.
func Load(dataDir string) (Config, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv("CANGLONG_DATA"))
	}
	if dataDir == "" {
		dataDir = "data"
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return Config{}, err
	}
	if err := os.MkdirAll(absData, 0o755); err != nil {
		return Config{}, err
	}

	keyPath := filepath.Join(absData, "keys", "master.key")
	var key []byte
	if raw := strings.TrimSpace(os.Getenv("CANGLONG_MASTER_KEY")); raw != "" {
		key, err = secret.ParseKey(raw)
		if err != nil {
			return Config{}, err
		}
	} else {
		key, err = secret.LoadOrCreateMasterKey(keyPath)
		if err != nil {
			return Config{}, err
		}
	}

	controlPath := strings.TrimSpace(os.Getenv("CANGLONG_CONTROL_STORE"))
	if controlPath == "" {
		controlPath = filepath.Join(absData, "control", "control.json")
	}
	if err := os.MkdirAll(filepath.Dir(controlPath), 0o700); err != nil {
		return Config{}, err
	}
	return Config{DataDir: absData, ControlPath: controlPath, MasterKey: key}, nil
}
