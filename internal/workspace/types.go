// Package workspace manages isolated audit workspaces: local paths, Git
// checkouts and safe archive extraction, plus pre-flight inspection.
package workspace

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

const (
	StatusFetching    = "fetching"
	StatusExtracting  = "extracting"
	StatusReady       = "ready"
	StatusUnsupported = "unsupported"
	StatusError       = "error"
)

// Profile is the pre-flight language/build summary.
type Profile struct {
	Languages   []string `json:"languages"`
	GoFiles     int      `json:"go_files"`
	JavaFiles   int      `json:"java_files"`
	PyFiles     int      `json:"python_files"`
	PHPFiles    int      `json:"php_files"`
	JSFiles     int      `json:"js_files"`
	CFiles      int      `json:"c_files"`
	MobileFiles int      `json:"mobile_files"`
	NativeOS    []string `json:"native_os,omitempty"`
	BuildFiles  []string `json:"build_files"`
	Frameworks  []string `json:"frameworks"`
	Supported   bool     `json:"supported"`
	Reason      string   `json:"reason,omitempty"`
}

// Workspace is one isolated audit target.
type Workspace struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SourceType   string   `json:"source_type"` // local, git, upload
	SourceURL    string   `json:"source_url,omitempty"`
	Ref          string   `json:"ref,omitempty"`
	BaseRef      string   `json:"base_ref,omitempty"`
	Commit       string   `json:"commit,omitempty"`
	Path         string   `json:"path"`
	Managed      bool     `json:"managed"`
	Status       string   `json:"status"`
	Progress     int      `json:"progress"`
	Error        string   `json:"error,omitempty"`
	ChangedFiles []string `json:"changed_files,omitempty"`
	Profile      Profile  `json:"profile"`
	CreatedAt    string   `json:"created_at"`
	UpdatedAt    string   `json:"updated_at"`
}

// TreeNode is one directory entry returned to the wizard.
type TreeNode struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Type     string     `json:"type"` // dir, file
	Size     int64      `json:"size,omitempty"`
	Children []TreeNode `json:"children,omitempty"`
}

// GitInput starts an asynchronous clone.
type GitInput struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	Ref          string `json:"ref"`
	BaseRef      string `json:"base_ref"`
	AuthToken    string `json:"auth_token"`
	SSHKey       string `json:"ssh_key"`
	AllowPrivate bool   `json:"allow_private"`
}

// LocalInput inspects an existing local directory.
type LocalInput struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// Inspection is the pre-flight result.
type Inspection struct {
	Profile    Profile    `json:"profile"`
	Tree       []TreeNode `json:"tree"`
	BuildFiles []string   `json:"build_files"`
	Frameworks []string   `json:"frameworks"`
}

// MarshalProfile is a small helper for event payloads.
func MarshalProfile(p Profile) json.RawMessage {
	b, _ := json.Marshal(p)
	return b
}

// SafePaths normalizes workspace-relative selections and rejects traversal.
func SafePaths(root string, paths []string) ([]string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, raw := range paths {
		raw = strings.TrimSpace(filepath.ToSlash(raw))
		if raw == "" || raw == "." {
			continue
		}
		clean := filepath.Clean(filepath.FromSlash(raw))
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, string(filepath.Separator)) || filepath.VolumeName(clean) != "" ||
			clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return nil, errors.New("审计路径不在工作区内")
		}
		target := filepath.Join(rootAbs, clean)
		rel, err := filepath.Rel(rootAbs, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, errors.New("审计路径不在工作区内")
		}
		out = append(out, filepath.ToSlash(clean))
	}
	return out, nil
}
