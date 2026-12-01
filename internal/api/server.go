package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/canglong/canglong/internal/agents"
	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/reason"
	"github.com/canglong/canglong/internal/redteam"
	"github.com/canglong/canglong/internal/store"
	"github.com/canglong/canglong/internal/version"
	"github.com/canglong/canglong/internal/web"
)

type Server struct {
	Store    *store.Store
	Auth     *auth.Directory
	Reasoner reason.Reasoner
	Model    string
	Sample   string
	Triage   bool
	mux      *http.ServeMux
}

func New(st *store.Store, users *auth.Directory, r reason.Reasoner, modelName, sample string, triage bool) *Server {
	s := &Server{Store: st, Auth: users, Reasoner: r, Model: modelName, Sample: sample, Triage: triage, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/health", s.health)
	s.mux.HandleFunc("POST /api/login", s.login)
	s.mux.HandleFunc("POST /api/logout", s.logout)
	s.mux.HandleFunc("GET /api/me", s.me)
	s.mux.HandleFunc("POST /api/me/password", s.changePassword)
	s.mux.HandleFunc("GET /api/roles", s.roles)
	s.mux.HandleFunc("GET /api/users", s.users)
	s.mux.HandleFunc("POST /api/users", s.createUser)
	s.mux.HandleFunc("PATCH /api/users/{id}", s.updateUser)
	s.mux.HandleFunc("GET /api/meta", s.meta)
	s.mux.HandleFunc("GET /api/engagements", s.list)
	s.mux.HandleFunc("POST /api/engagements", s.create)
	s.mux.HandleFunc("GET /api/engagements/{id}", s.get)
	s.mux.HandleFunc("GET /api/engagements/{id}/report", s.report)
	s.mux.HandleFunc("POST /api/engagements/{id}/approvals/{approvalID}", s.decide)
	s.mux.HandleFunc("POST /api/engagements/{id}/steps/{stepID}", s.advance)
	s.mux.HandleFunc("GET /api/findings", s.findings)
	s.mux.HandleFunc("GET /api/approvals", s.approvals)
}

func (s *Server) Listen(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if r.URL.Path != "/api/health" && !(r.Method == http.MethodPost && r.URL.Path == "/api/login") {
			principal, ok := s.Auth.Principal(sessionToken(r))
			if !ok {
				writeErr(w, http.StatusUnauthorized, "需要登录")
				return
			}
			r = r.WithContext(auth.WithPrincipal(r.Context(), principal))
		}
		s.mux.ServeHTTP(w, r)
		return
	}
	serveStatic(w, r)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    version.Name,
		"product": version.Product,
		"version": version.Version,
		"tagline": version.Tagline,
		"llm":     s.Reasoner != nil,
		"model":   s.Model,
		"triage":  s.Triage,
		"sample":  s.Sample,
	})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermEngagementRead, model.Engagement{}, "") {
		return
	}
	out := make([]model.Summary, 0)
	for _, row := range s.Store.List() {
		if s.visible(user, row.Target, row.Team, row.OwnerID, "", auth.PermEngagementRead) {
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name            string `json:"name"`
		Target          string `json:"target"`
		BudgetSeconds   int    `json:"budget_seconds"`
		MaxRounds       int    `json:"max_rounds"`
		IncludeTests    bool   `json:"include_tests"`
		EnableGosec     bool   `json:"enable_gosec"`
		EnableVulncheck *bool  `json:"enable_vulncheck"`
		EnableTriage    *bool  `json:"enable_triage"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	target, err := resolveTarget(body.Target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	budget := body.BudgetSeconds
	if budget <= 0 {
		budget = 180
	}
	if budget > 3600 {
		budget = 3600
	}
	rounds := body.MaxRounds
	if rounds <= 0 {
		rounds = 3
	}
	if rounds > 8 {
		rounds = 8
	}
	vuln := true
	if body.EnableVulncheck != nil {
		vuln = *body.EnableVulncheck
	}
	triage := s.Triage
	if body.EnableTriage != nil {
		triage = *body.EnableTriage
	}
	if triage && s.Reasoner == nil {
		triage = false
	}
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermEngagementCreate, model.Engagement{Target: target}, "") {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = filepath.Base(target)
	}
	id := model.NewID("eng_")
	now := model.Now()
	s.Store.Save(&model.Result{Engagement: model.Engagement{
		ID: id, Name: name, Target: target, Status: "running", Stage: "queued",
		CreatedAt: now, UpdatedAt: now, OwnerID: user.ID, Owner: user.Username, Team: user.Team,
		Options: model.Options{BudgetSeconds: budget, MaxRounds: rounds, IncludeTests: body.IncludeTests, EnableGosec: body.EnableGosec, EnableVulncheck: vuln, EnableTriage: triage},
	}})
	go func() {
		_, err := agents.Run(context.Background(), agents.Request{
			ID: id, Name: name, Target: target,
			Budget:          time.Duration(budget) * time.Second,
			MaxRounds:       rounds,
			IncludeTests:    body.IncludeTests,
			EnableGosec:     body.EnableGosec,
			EnableVulncheck: vuln,
			EnableTriage:    triage,
			Reasoner:        s.Reasoner,
		}, s.Store.Save)
		if err != nil {
			slog.Error("审计失败", "id", id, "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	res, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermEngagementRead, res.Engagement, "") {
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	res, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermReportRead, res.Engagement, "") {
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+res.Engagement.ID+".md\"")
	_, _ = io.WriteString(w, res.ReportMarkdown)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Decision != "approved" && body.Decision != "rejected" {
		writeErr(w, http.StatusBadRequest, "decision 只能是 approved 或 rejected")
		return
	}
	id := r.PathValue("id")
	aid := r.PathValue("approvalID")
	current, ok := s.Store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	severity := ""
	for _, a := range current.Approvals {
		if a.ID == aid {
			severity = a.Severity
		}
	}
	if !s.allow(w, r, auth.PermApprovalDecide, current.Engagement, severity) {
		return
	}
	actor, _ := auth.PrincipalFrom(r.Context())
	res, err := s.Store.Update(id, func(res *model.Result) error {
		var findingID string
		found := false
		for i := range res.Approvals {
			if res.Approvals[i].ID != aid {
				continue
			}
			res.Approvals[i].Status = body.Decision
			res.Approvals[i].Comment = strings.TrimSpace(body.Comment)
			res.Approvals[i].UpdatedAt = model.Now()
			findingID = res.Approvals[i].FindingID
			found = true
		}
		if !found {
			return os.ErrNotExist
		}
		if body.Decision == "rejected" && res.Campaign != nil {
			for i := range res.Campaign.Steps {
				step := &res.Campaign.Steps[i]
				if step.FindingID == findingID && step.Kind == "signoff" {
					step.Status = "blocked"
					step.Detail = "人工驳回"
					if body.Comment != "" {
						step.Detail += "：" + body.Comment
					}
				}
			}
		}
		msg := "已允许记录签收"
		if body.Decision == "rejected" {
			msg = "已驳回签收"
		}
		msg += " · " + actor.Username
		res.Events = append(res.Events, model.Event{
			ID: model.NewID("ev_"), Time: model.Now(), Agent: "approval", Stage: "campaign", Kind: "gate", Message: msg,
		})
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "审批不存在")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) advance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	stepID := r.PathValue("stepID")
	current, ok := s.Store.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermCampaignRun, current.Engagement, "") {
		return
	}
	actor, _ := auth.PrincipalFrom(r.Context())
	res, err := s.Store.Update(id, func(res *model.Result) error {
		if err := redteam.Advance(res, stepID); err != nil {
			return err
		}
		res.Events = append(res.Events, model.Event{
			ID: model.NewID("ev_"), Time: model.Now(), Agent: "campaign", Stage: "campaign", Kind: "step", Message: "完成步骤 " + stepID + " · " + actor.Username,
		})
		return nil
	})
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermEngagementRead, model.Engagement{}, "") {
		return
	}
	rows := s.Store.Findings()
	filtered := make([]store.FindingRow, 0)
	for _, row := range rows {
		if s.visible(user, row.Target, row.Team, row.OwnerID, "", auth.PermEngagementRead) {
			filtered = append(filtered, row)
		}
	}
	rows = filtered
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			if rank[rows[j].Finding.Severity] < rank[rows[i].Finding.Severity] {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) approvals(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermEngagementRead, model.Engagement{}, "") {
		return
	}
	out := make([]store.ApprovalRow, 0)
	for _, row := range s.Store.Approvals() {
		if s.visible(user, row.Target, row.Team, row.OwnerID, "", auth.PermEngagementRead) {
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func resolveTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", errors.New("请填写目标路径")
	}
	if !filepath.IsAbs(target) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		target = filepath.Join(cwd, target)
	}
	if _, err := os.Stat(target); err != nil {
		return "", fmt.Errorf("找不到路径")
	}
	return target, nil
}

func SamplePath() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	p := filepath.Join(cwd, "testdata", "vulnapp")
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return p
	}
	return ""
}

func readJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("请求体不是有效的 JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func serveStatic(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	name = strings.TrimPrefix(filepath.ToSlash(filepath.Clean("/"+name)), "/")
	if name == "" || strings.Contains(name, "..") {
		name = "index.html"
	}
	body, err := fs.ReadFile(web.Files, name)
	if err != nil {
		body, err = fs.ReadFile(web.Files, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(body)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	switch {
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(body)
}
