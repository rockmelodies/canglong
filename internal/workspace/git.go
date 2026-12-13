package workspace

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/policy"
)

const (
	gitTimeout   = 15 * time.Minute
	maxWorkspace = int64(2 << 30)
)

// CreateLocal registers an existing local directory without copying it.
func (m *Manager) CreateLocal(input LocalInput) (Workspace, error) {
	path, err := filepath.Abs(strings.TrimSpace(input.Path))
	if err != nil {
		return Workspace{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return Workspace{}, errors.New("目标路径不存在")
	}
	_ = info
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = filepath.Base(path)
	}
	inspection, err := Inspect(path)
	if err != nil {
		return Workspace{}, err
	}
	status := StatusReady
	if !inspection.Profile.Supported {
		status = StatusUnsupported
	}
	return m.Create(Workspace{
		Name: name, SourceType: "local", Path: path, Managed: false, Status: status,
		Profile: inspection.Profile,
	})
}

// StartGit starts an asynchronous clone and returns the workspace immediately.
func (m *Manager) StartGit(input GitInput) (Workspace, error) {
	if err := policy.CheckGitURL(input.URL, input.AllowPrivate); err != nil {
		return Workspace{}, err
	}
	if !safeGitRef(input.Ref) || !safeGitRef(input.BaseRef) {
		return Workspace{}, errors.New("Git 引用格式不合法")
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = filepath.Base(strings.TrimSuffix(input.URL, "/"))
	}
	ws, err := m.Create(Workspace{
		Name: name, SourceType: "git", SourceURL: strings.TrimSpace(input.URL),
		Ref: strings.TrimSpace(input.Ref), BaseRef: strings.TrimSpace(input.BaseRef),
		Status: StatusFetching, Progress: 0,
	})
	if err != nil {
		return Workspace{}, err
	}
	m.publishWorkspace(ws.ID)
	go m.fetchGit(ws, input)
	return ws, nil
}

func (m *Manager) fetchGit(ws Workspace, input GitInput) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	fail := func(err error) {
		_, _ = m.Update(ws.ID, func(w *Workspace) {
			w.Status = StatusError
			w.Error = truncate(err.Error(), 500)
			w.Progress = 100
		})
		m.publishWorkspace(ws.ID)
	}
	_, _ = m.Update(ws.ID, func(w *Workspace) { w.Progress = 5; w.Status = StatusFetching })
	m.publishWorkspace(ws.ID)

	commit, changed, err := cloneGit(ctx, input, ws.Path)
	if err != nil {
		fail(err)
		return
	}
	_, _ = m.Update(ws.ID, func(w *Workspace) { w.Progress = 65; w.Commit = commit; w.ChangedFiles = changed })
	m.publishWorkspace(ws.ID)

	inspection, err := Inspect(ws.Path)
	if err != nil {
		fail(err)
		return
	}
	status := StatusReady
	if !inspection.Profile.Supported {
		status = StatusUnsupported
	}
	_, _ = m.Update(ws.ID, func(w *Workspace) {
		w.Profile = inspection.Profile
		w.ChangedFiles = changed
		w.Status = status
		w.Progress = 100
		if !inspection.Profile.Supported {
			w.Error = inspection.Profile.Reason
		}
	})
	m.publishWorkspace(ws.ID)
}

func cloneGit(ctx context.Context, input GitInput, dest string) (string, []string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", nil, errors.New("本机未安装 git")
	}
	cfgDir, err := os.MkdirTemp("", "canglong-gitcfg-")
	if err != nil {
		return "", nil, err
	}
	cfgPath := filepath.Join(cfgDir, "config")
	if err := os.WriteFile(cfgPath, nil, 0o600); err != nil {
		_ = os.RemoveAll(cfgDir)
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(cfgDir) }
	env := policy.SafeEnv()
	env = append(env, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+cfgPath)
	if token := strings.TrimSpace(input.AuthToken); token != "" {
		if strings.ContainsAny(token, "\x00\r\n") {
			cleanup()
			return "", nil, errors.New("Token 包含控制字符")
		}
		auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+auth,
		)
	}
	if key := input.SSHKey; strings.TrimSpace(key) != "" {
		dir, err := os.MkdirTemp("", "canglong-git-")
		if err != nil {
			cleanup()
			return "", nil, err
		}
		path := filepath.Join(dir, "id")
		if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
			_ = os.RemoveAll(dir)
			cleanup()
			return "", nil, err
		}
		prev := cleanup
		cleanup = func() { _ = os.RemoveAll(dir); prev() }
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+strconv.Quote(path)+" -o BatchMode=yes -o StrictHostKeyChecking=accept-new")
	}
	defer cleanup()

	baseArgs := []string{
		"-c", "core.hooksPath=",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "protocol.ssh.allow=always",
	}
	cloneArgs := append(append([]string{}, baseArgs...), "clone", "--depth", "1", "--no-tags", input.URL, dest)
	if _, err := runGit(ctx, env, cloneArgs...); err != nil {
		return "", nil, err
	}
	if ref := strings.TrimPrefix(strings.TrimSpace(input.Ref), "origin/"); ref != "" {
		if _, err := runGit(ctx, env, append(append([]string{}, baseArgs...), "-C", dest, "fetch", "--depth", "1", "origin", ref)...); err != nil {
			return "", nil, err
		}
		if _, err := runGit(ctx, env, "-C", dest, "checkout", "--detach", "FETCH_HEAD"); err != nil {
			return "", nil, err
		}
	}
	commitOut, err := runGit(ctx, env, "-C", dest, "rev-parse", "--short", "HEAD")
	if err != nil {
		return "", nil, err
	}
	var changed []string
	if base := strings.TrimPrefix(strings.TrimSpace(input.BaseRef), "origin/"); base != "" {
		if _, err := runGit(ctx, env, append(append([]string{}, baseArgs...), "-C", dest, "fetch", "--depth", "1", "origin", base)...); err != nil {
			return "", nil, err
		}
		out, err := runGit(ctx, env, "-C", dest, "diff", "-z", "--name-only", "FETCH_HEAD..HEAD")
		if err != nil {
			return "", nil, err
		}
		changed = splitChanged(out)
	}
	size, err := dirSize(dest)
	if err != nil {
		return "", nil, err
	}
	if size > maxWorkspace {
		return "", nil, fmt.Errorf("仓库超过 %d MB 配额", maxWorkspace>>20)
	}
	return strings.TrimSpace(commitOut), changed, nil
}

func runGit(ctx context.Context, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
	out := &cappedBuffer{limit: 1 << 20}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", errors.New("Git 操作超时")
	}
	if err != nil {
		return "", fmt.Errorf("git 操作失败: %s", truncate(strings.TrimSpace(out.String()), 500))
	}
	return out.String(), nil
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.limit {
		remain := b.limit - b.buf.Len()
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string { return b.buf.String() }

func safeGitRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return true
	}
	return !strings.HasPrefix(ref, "-") && !strings.ContainsAny(ref, " \t\r\n\x00")
}

func splitChanged(out string) []string {
	var files []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\x00") {
		line = strings.TrimSpace(filepath.ToSlash(line))
		if line == "" || seen[line] || len(files) >= 5000 {
			continue
		}
		seen[line] = true
		files = append(files, line)
	}
	return files
}

func dirSize(root string) (int64, error) {
	var total int64
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

func (m *Manager) publishWorkspace(id string) {
	ws, ok := m.Get(id)
	if !ok {
		return
	}
	b, _ := json.Marshal(ws)
	m.Publish(id, string(b))
}

func truncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
