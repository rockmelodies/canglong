package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type indexState struct {
	Items []Workspace `json:"items"`
}

// Manager persists workspace metadata and owns the workspaces directory.
type Manager struct {
	dataDir  string
	baseDir  string
	indexPath string

	mu    sync.Mutex
	items map[string]*Workspace
	subs  map[string]map[chan string]struct{}
}

// Open loads the workspace index. Interrupted fetches become errors.
func Open(dataDir string) (*Manager, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		dataDir = "data"
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	base := filepath.Join(abs, "workspaces")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dataDir: abs, baseDir: base, indexPath: filepath.Join(base, "index.json"), items: map[string]*Workspace{}, subs: map[string]map[chan string]struct{}{}}
	b, err := os.ReadFile(m.indexPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		var state indexState
		if err := json.Unmarshal(b, &state); err != nil {
			return nil, err
		}
		for i := range state.Items {
			ws := state.Items[i]
			if ws.Status == StatusFetching || ws.Status == StatusExtracting {
				ws.Status = StatusError
				ws.Error = "进程在工作区准备完成前退出"
			}
			m.items[ws.ID] = &ws
		}
	}
	return m, nil
}

func (m *Manager) Create(ws Workspace) (Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ws.ID == "" {
		ws.ID = newID("ws_")
	}
	now := nowString()
	if ws.CreatedAt == "" {
		ws.CreatedAt = now
	}
	ws.UpdatedAt = now
	if ws.Path == "" {
		ws.Path = filepath.Join(m.baseDir, ws.ID)
		ws.Managed = true
	}
	if ws.Managed {
		if err := os.MkdirAll(ws.Path, 0o700); err != nil {
			return Workspace{}, err
		}
	}
	m.items[ws.ID] = &ws
	return ws, m.saveLocked()
}

func (m *Manager) Get(id string) (Workspace, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.items[id]
	if !ok {
		return Workspace{}, false
	}
	return *ws, true
}

func (m *Manager) List() []Workspace {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Workspace, 0, len(m.items))
	for _, ws := range m.items {
		out = append(out, *ws)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out
}

func (m *Manager) Update(id string, fn func(*Workspace)) (Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.items[id]
	if !ok {
		return Workspace{}, errors.New("工作区不存在")
	}
	fn(ws)
	ws.UpdatedAt = nowString()
	return *ws, m.saveLocked()
}

func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.items[id]
	if !ok {
		return errors.New("工作区不存在")
	}
	if ws.Managed {
		if err := removeUnder(m.baseDir, ws.Path); err != nil {
			return err
		}
	}
	delete(m.items, id)
	for ch := range m.subs[id] {
		close(ch)
	}
	delete(m.subs, id)
	return m.saveLocked()
}

// Subscribe receives progress events for one workspace. Cancel must be called.
func (m *Manager) Subscribe(id string) (<-chan string, func()) {
	ch := make(chan string, 16)
	m.mu.Lock()
	if m.subs[id] == nil {
		m.subs[id] = map[chan string]struct{}{}
	}
	m.subs[id][ch] = struct{}{}
	m.mu.Unlock()
	cancel := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, ok := m.subs[id][ch]; ok {
			delete(m.subs[id], ch)
			close(ch)
		}
	}
	return ch, cancel
}

func (m *Manager) Publish(id, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ch := range m.subs[id] {
		select {
		case ch <- message:
		default:
		}
	}
}

func (m *Manager) saveLocked() error {
	state := indexState{Items: make([]Workspace, 0, len(m.items))}
	for _, ws := range m.items {
		state.Items = append(state.Items, *ws)
	}
	sort.Slice(state.Items, func(i, j int) bool { return state.Items[i].UpdatedAt > state.Items[j].UpdatedAt })
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.indexPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.indexPath); err != nil {
		_ = os.Remove(m.indexPath)
		if err := os.Rename(tmp, m.indexPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}

func removeUnder(base, target string) error {
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(baseAbs, targetAbs)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return errors.New("拒绝删除工作区之外的路径")
	}
	return os.RemoveAll(targetAbs)
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func nowString() string { return time.Now().UTC().Format(time.RFC3339) }
