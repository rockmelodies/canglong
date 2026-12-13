package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/report"
)

type Store struct {
	dir   string
	mu    sync.Mutex
	items map[string]*model.Result
}

func Open(dir string) (*Store, error) {
	if dir == "" {
		dir = "data"
	}
	if err := os.MkdirAll(filepath.Join(dir, "engagements"), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "events"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, items: map[string]*model.Result{}}
	matches, _ := filepath.Glob(filepath.Join(dir, "engagements", "*.json"))
	for _, name := range matches {
		b, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		var res model.Result
		if json.Unmarshal(b, &res) != nil || res.Engagement.ID == "" {
			continue
		}
		if res.Engagement.Status == "running" {
			res.Engagement.Status = "failed"
			res.Engagement.Error = "进程在任务完成前退出"
		}
		cp := res
		s.items[res.Engagement.ID] = &cp
	}
	return s, nil
}

func (s *Store) Save(res *model.Result) {
	if res == nil || res.Engagement.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := clone(res)
	if prev, ok := s.items[cp.Engagement.ID]; ok && cp.Engagement.OwnerID == "" {
		cp.Engagement.OwnerID = prev.Engagement.OwnerID
		cp.Engagement.Owner = prev.Engagement.Owner
		cp.Engagement.Team = prev.Engagement.Team
	}
	s.items[cp.Engagement.ID] = cp
	s.write(cp)
}

func (s *Store) Get(id string) (*model.Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, ok := s.items[id]
	if !ok {
		return nil, false
	}
	return clone(res), true
}

func (s *Store) Update(id string, fn func(*model.Result) error) (*model.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, ok := s.items[id]
	if !ok {
		return nil, os.ErrNotExist
	}
	if err := fn(res); err != nil {
		return nil, err
	}
	res.Engagement.UpdatedAt = model.Now()
	s.write(res)
	return clone(res), nil
}

func (s *Store) List() []model.Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Summary, 0, len(s.items))
	for _, res := range s.items {
		score := report.Score(res)
		out = append(out, model.Summary{
			ID: res.Engagement.ID, Name: res.Engagement.Name, Target: res.Engagement.Target,
			Status: res.Engagement.Status, Stage: res.Engagement.Stage, UpdatedAt: res.Engagement.UpdatedAt,
			Confirmed: res.Stats.Confirmed, Likely: res.Stats.Likely, Rejected: res.Stats.Rejected,
			Findings: res.Stats.Findings, Rounds: res.Stats.Rounds, Uncovered: res.Stats.Uncovered,
			Precision: res.Stats.Precision, DurationMS: res.Stats.DurationMS,
			Score: score, Grade: report.Grade(score),
			OwnerID: res.Engagement.OwnerID, Owner: res.Engagement.Owner, Team: res.Engagement.Team,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out
}

type FindingRow struct {
	EngagementID   string        `json:"engagement_id"`
	EngagementName string        `json:"engagement_name"`
	Target         string        `json:"target,omitempty"`
	Team           string        `json:"team,omitempty"`
	OwnerID        string        `json:"owner_id,omitempty"`
	Finding        model.Finding `json:"finding"`
}

func (s *Store) Findings() []FindingRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []FindingRow
	for _, res := range s.items {
		for _, f := range res.Findings {
			out = append(out, FindingRow{
				EngagementID: res.Engagement.ID, EngagementName: res.Engagement.Name, Finding: f,
				Target: res.Engagement.Target, Team: res.Engagement.Team, OwnerID: res.Engagement.OwnerID,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Finding.Severity < out[j].Finding.Severity
	})
	return out
}

type ApprovalRow struct {
	EngagementID   string         `json:"engagement_id"`
	EngagementName string         `json:"engagement_name"`
	Target         string         `json:"target,omitempty"`
	Team           string         `json:"team,omitempty"`
	OwnerID        string         `json:"owner_id,omitempty"`
	Approval       model.Approval `json:"approval"`
}

func (s *Store) Approvals() []ApprovalRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ApprovalRow
	for _, res := range s.items {
		for _, a := range res.Approvals {
			out = append(out, ApprovalRow{
				EngagementID: res.Engagement.ID, EngagementName: res.Engagement.Name, Approval: a,
				Target: res.Engagement.Target, Team: res.Engagement.Team, OwnerID: res.Engagement.OwnerID,
			})
		}
	}
	return out
}

func (s *Store) write(res *model.Result) {
	body, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return
	}
	_ = atomicWrite(filepath.Join(s.dir, "engagements", res.Engagement.ID+".json"), body)
	var lines []byte
	for _, ev := range res.Events {
		row, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		lines = append(lines, row...)
		lines = append(lines, '\n')
	}
	_ = atomicWrite(filepath.Join(s.dir, "events", res.Engagement.ID+".jsonl"), lines)
}

func clone(res *model.Result) *model.Result {
	b, err := json.Marshal(res)
	if err != nil {
		cp := *res
		return &cp
	}
	var out model.Result
	if json.Unmarshal(b, &out) != nil {
		cp := *res
		return &cp
	}
	return &out
}

func atomicWrite(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	_ = os.Remove(path)
	if err := os.Rename(tmp, path); err != nil {
		return os.WriteFile(path, body, 0o644)
	}
	return nil
}
