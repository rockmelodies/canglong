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
	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/cap"
	"github.com/canglong/canglong/internal/evolution"
	"github.com/canglong/canglong/internal/kb"
	"github.com/canglong/canglong/internal/llm"
	"github.com/canglong/canglong/internal/mcp"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/reason"
	"github.com/canglong/canglong/internal/redteam"
	"github.com/canglong/canglong/internal/report"
	"github.com/canglong/canglong/internal/store"
	"github.com/canglong/canglong/internal/version"
	"github.com/canglong/canglong/internal/web"
	"github.com/canglong/canglong/internal/workspace"
)

type Server struct {
	Store     *store.Store
	Auth      *auth.Directory
	Reasoner  reason.Reasoner
	Model     string
	Sample    string
	Triage    bool
	Evo       *evolution.Library
	LLM       *llm.Registry
	Meter     *llm.Meter
	MCP       *mcp.Manager
	Bus       *bus.Registry
	Workspace *workspace.Manager
	KB        *kb.Library
	mux       *http.ServeMux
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
	s.mux.HandleFunc("GET /api/engagements/{id}/report/export", s.exportReport)
	s.mux.HandleFunc("GET /api/engagements/{id}/findings/{findingID}", s.finding)
	s.mux.HandleFunc("GET /api/engagements/{id}/events", s.engagementEvents)
	s.mux.HandleFunc("GET /api/reports", s.reports)
	s.mux.HandleFunc("POST /api/engagements/{id}/approvals/{approvalID}", s.decide)
	s.mux.HandleFunc("POST /api/engagements/{id}/steps/{stepID}", s.advance)
	s.mux.HandleFunc("GET /api/findings", s.findings)
	s.mux.HandleFunc("GET /api/approvals", s.approvals)
	s.mux.HandleFunc("GET /api/evolution", s.evolutionView)
	s.mux.HandleFunc("POST /api/evolution/{id}/accept", s.acceptEvolution)
	s.mux.HandleFunc("POST /api/evolution/{id}/publish", s.publishEvolution)
	s.mux.HandleFunc("POST /api/evolution/rollback", s.rollbackEvolution)

	s.mux.HandleFunc("GET /api/llm/providers", s.llmProviders)
	s.mux.HandleFunc("POST /api/llm/providers", s.createLLMProvider)
	s.mux.HandleFunc("GET /api/llm/providers/{id}", s.llmProvider)
	s.mux.HandleFunc("PATCH /api/llm/providers/{id}", s.updateLLMProvider)
	s.mux.HandleFunc("DELETE /api/llm/providers/{id}", s.deleteLLMProvider)
	s.mux.HandleFunc("POST /api/llm/providers/{id}/test", s.testLLMProvider)
	s.mux.HandleFunc("GET /api/llm/routing", s.llmRouting)
	s.mux.HandleFunc("PUT /api/llm/routing", s.setLLMRouting)
	s.mux.HandleFunc("GET /api/llm/usage", s.llmUsage)

	s.mux.HandleFunc("GET /api/mcp/servers", s.mcpServers)
	s.mux.HandleFunc("POST /api/mcp/servers", s.createMCPServer)
	s.mux.HandleFunc("GET /api/mcp/servers/{id}", s.mcpServer)
	s.mux.HandleFunc("PATCH /api/mcp/servers/{id}", s.updateMCPServer)
	s.mux.HandleFunc("DELETE /api/mcp/servers/{id}", s.deleteMCPServer)
	s.mux.HandleFunc("POST /api/mcp/servers/{id}/test", s.testMCPServer)
	s.mux.HandleFunc("POST /api/mcp/servers/{id}/discover", s.discoverMCPServer)
	s.mux.HandleFunc("GET /api/mcp/servers/{id}/tools", s.mcpTools)
	s.mux.HandleFunc("PUT /api/mcp/servers/{id}/tools", s.setMCPTools)
	s.mux.HandleFunc("GET /api/mcp/servers/{id}/health", s.mcpHealth)
	s.mux.HandleFunc("GET /api/bus/workers", s.busWorkers)
	s.mux.HandleFunc("GET /api/capabilities", s.capabilities)
	s.mux.HandleFunc("POST /api/capabilities/{id}/probe", s.probeCapability)

	s.mux.HandleFunc("GET /api/workspaces", s.workspaces)
	s.mux.HandleFunc("POST /api/workspaces/local", s.createLocalWorkspace)
	s.mux.HandleFunc("POST /api/workspaces/git", s.createGitWorkspace)
	s.mux.HandleFunc("POST /api/workspaces/upload", s.uploadWorkspace)
	s.mux.HandleFunc("GET /api/workspaces/{id}", s.getWorkspace)
	s.mux.HandleFunc("DELETE /api/workspaces/{id}", s.deleteWorkspace)
	s.mux.HandleFunc("GET /api/workspaces/{id}/tree", s.workspaceTree)
	s.mux.HandleFunc("GET /api/workspaces/{id}/events", s.workspaceEvents)

	s.mux.HandleFunc("GET /api/kb/cards", s.kbCards)
	s.mux.HandleFunc("POST /api/kb/cards", s.saveKBCard)
	s.mux.HandleFunc("DELETE /api/kb/cards/{id}", s.deleteKBCard)
	s.mux.HandleFunc("GET /api/kb/match", s.kbMatch)
}

func (s *Server) Listen(ctx context.Context, addr string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		err := <-errCh
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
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
		"name":          version.Name,
		"product":       version.Product,
		"version":       version.Version,
		"tagline":       version.Tagline,
		"llm":           s.hasLLM(r),
		"model":         s.Model,
		"triage":        s.Triage,
		"sample":        s.Sample,
		"llm_providers": s.llmProviderCount(r),
		"mcp_servers":   s.mcpServerCount(r),
		"workspaces":    s.workspaceCount(),
		"kb_cards":      s.kbCount(),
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
		Name               string   `json:"name"`
		Target             string   `json:"target"`
		WorkspaceID        string   `json:"workspace_id"`
		Paths              []string `json:"paths"`
		Ignore             []string `json:"ignore"`
		Domains            []string `json:"domains"`
		CWEs               []string `json:"cwes"`
		TacticalPacks      []string `json:"tactical_packs"`
		Mode               string   `json:"mode"`
		MCPServerIDs       []string `json:"mcp_server_ids"`
		LLMProviderID      string   `json:"llm_provider_id"`
		ChangedOnly        bool     `json:"changed_only"`
		BudgetSeconds      int      `json:"budget_seconds"`
		MaxRounds          int      `json:"max_rounds"`
		IncludeTests       bool     `json:"include_tests"`
		EnableGosec        bool     `json:"enable_gosec"`
		EnableVulncheck    *bool    `json:"enable_vulncheck"`
		EnableTriage       *bool    `json:"enable_triage"`
		VerificationEngine string   `json:"verification_engine"`
		VerifyTarget       string   `json:"verify_target"`
		Capabilities       []string `json:"capabilities"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	target := ""
	workspaceID := strings.TrimSpace(body.WorkspaceID)
	selectedPaths := body.Paths
	defaultName := ""
	var profileLanguages, profileFrameworks []string
	if workspaceID != "" {
		if s.Workspace == nil {
			writeErr(w, http.StatusServiceUnavailable, "工作区未启用")
			return
		}
		ws, ok := s.Workspace.Get(workspaceID)
		if !ok {
			writeErr(w, http.StatusNotFound, "工作区不存在")
			return
		}
		if ws.Status == workspace.StatusUnsupported {
			writeErr(w, http.StatusBadRequest, ws.Profile.Reason)
			return
		}
		if ws.Status != workspace.StatusReady {
			writeErr(w, http.StatusConflict, "工作区尚未准备完成")
			return
		}
		var err error
		selectedPaths, err = workspace.SafePaths(ws.Path, body.Paths)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.ChangedOnly && len(selectedPaths) == 0 && len(ws.ChangedFiles) > 0 {
			changed, changeErr := workspace.SafePaths(ws.Path, ws.ChangedFiles)
			if changeErr != nil {
				writeErr(w, http.StatusBadRequest, changeErr.Error())
				return
			}
			selectedPaths = changed
		}
		target = ws.Path
		defaultName = ws.Name
		profileLanguages = append([]string(nil), ws.Profile.Languages...)
		profileFrameworks = append([]string(nil), ws.Profile.Frameworks...)
	} else {
		var err error
		target, err = resolveTarget(body.Target)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		defaultName = filepath.Base(target)
	}
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermEngagementCreate, model.Engagement{Target: target}, "") {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	modeRounds, modeVuln, modeTriage := 3, true, false
	switch mode {
	case "":
	case "quick":
		modeRounds, modeVuln, modeTriage = 1, false, false
	case "deep":
		modeRounds, modeVuln, modeTriage = 3, true, true
	case "hybrid":
		modeRounds, modeVuln, modeTriage = 3, true, true
	default:
		writeErr(w, http.StatusBadRequest, "审计模式只能是 quick、deep 或 hybrid")
		return
	}
	var cards []model.TacticalCard
	if len(profileLanguages) == 0 && len(profileFrameworks) == 0 {
		if inspection, inspectErr := workspace.Inspect(target); inspectErr == nil {
			if !inspection.Profile.Supported {
				writeErr(w, http.StatusBadRequest, inspection.Profile.Reason)
				return
			}
			profileLanguages = inspection.Profile.Languages
			profileFrameworks = inspection.Profile.Frameworks
		}
	}
	if s.KB != nil {
		cards = s.KB.Match(profileLanguages, profileFrameworks, body.Domains, body.CWEs)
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
		rounds = modeRounds
	}
	if rounds > 8 {
		rounds = 8
	}
	vuln := modeVuln
	if body.EnableVulncheck != nil {
		vuln = *body.EnableVulncheck
	}
	triage := s.Triage || modeTriage
	if body.EnableTriage != nil {
		triage = *body.EnableTriage
	}
	modelReasoner := s.reasonerFor(r)
	if triage && modelReasoner == nil {
		triage = false
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = defaultName
	}
	for _, c := range body.Capabilities {
		if !cap.Valid(c) {
			writeErr(w, http.StatusBadRequest, "未知能力方向："+c)
			return
		}
	}
	id := model.NewID("eng_")
	now := model.Now()
	s.Store.Save(&model.Result{Engagement: model.Engagement{
		ID: id, Name: name, Target: target, Status: "running", Stage: "queued",
		CreatedAt: now, UpdatedAt: now, OwnerID: user.ID, Owner: user.Username, Team: user.Team,
		Options: model.Options{
			BudgetSeconds: budget, MaxRounds: rounds, IncludeTests: body.IncludeTests,
			EnableGosec: body.EnableGosec, EnableVulncheck: vuln, EnableTriage: triage,
			Mode: mode, WorkspaceID: workspaceID, Paths: selectedPaths, Ignore: body.Ignore,
			Domains: body.Domains, CWEs: body.CWEs, TacticalPacks: body.TacticalPacks,
			MCPServerIDs: body.MCPServerIDs, LLMProviderID: body.LLMProviderID, ChangedOnly: body.ChangedOnly,
			Languages: profileLanguages, TacticalCards: cards,
			VerificationEngine: body.VerificationEngine, VerifyTarget: body.VerifyTarget,
			Capabilities: body.Capabilities,
		},
	}})
	go func() {
		res, err := agents.Run(context.Background(), agents.Request{
			ID: id, Name: name, Target: target,
			Budget:             time.Duration(budget) * time.Second,
			MaxRounds:          rounds,
			IncludeTests:       body.IncludeTests,
			EnableGosec:        body.EnableGosec,
			EnableVulncheck:    vuln,
			EnableTriage:       triage,
			Mode:               mode,
			WorkspaceID:        workspaceID,
			Paths:              selectedPaths,
			Ignore:             body.Ignore,
			Domains:            body.Domains,
			CWEs:               body.CWEs,
			TacticalPacks:      body.TacticalPacks,
			MCPServerIDs:       body.MCPServerIDs,
			LLMProviderID:      body.LLMProviderID,
			ChangedOnly:        body.ChangedOnly,
			Languages:          profileLanguages,
			Cards:              cards,
			Reasoner:           modelReasoner,
			VerificationEngine: body.VerificationEngine,
			VerifyTarget:       body.VerifyTarget,
			Capabilities:       body.Capabilities,
		}, s.Store.Save)
		if err != nil {
			slog.Error("审计失败", "id", id, "err", err)
		}
		s.ingestEvolution(res)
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

// exportReport renders the structured report into HTML, JSON, SARIF, Markdown
// or PDF. The format is selected via the `format` query parameter (default html).
func (s *Server) exportReport(w http.ResponseWriter, r *http.Request) {
	res, ok := s.Store.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	if !s.allow(w, r, auth.PermReportRead, res.Engagement, "") {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}
	rep := report.Build(res)
	id := res.Engagement.ID
	switch format {
	case "json":
		body, err := report.RenderJSON(rep)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".json\"")
		_, _ = w.Write(body)
	case "sarif":
		body, err := report.RenderSARIF(rep)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".sarif.json\"")
		_, _ = w.Write(body)
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".md\"")
		_, _ = io.WriteString(w, report.Markdown(res))
	case "pdf":
		body, err := report.RenderPDF(r.Context(), rep)
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "PDF 导出不可用："+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".pdf\"")
		_, _ = w.Write(body)
	default:
		body, err := report.RenderHTML(rep)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".html\"")
		_, _ = w.Write(body)
	}
}

// reports returns the report-center index: every visible engagement with its
// security score and grade for triage at a glance.
func (s *Server) reports(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.PrincipalFrom(r.Context())
	if !s.allow(w, r, auth.PermReportRead, model.Engagement{}, "") {
		return
	}
	out := make([]model.Summary, 0)
	for _, row := range s.Store.List() {
		if s.visible(user, row.Target, row.Team, row.OwnerID, "", auth.PermReportRead) {
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, out)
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
		var kind string
		found := false
		for i := range res.Approvals {
			if res.Approvals[i].ID != aid {
				continue
			}
			res.Approvals[i].Status = body.Decision
			res.Approvals[i].Comment = strings.TrimSpace(body.Comment)
			res.Approvals[i].UpdatedAt = model.Now()
			findingID = res.Approvals[i].FindingID
			kind = res.Approvals[i].Kind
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
		msg := "已记录结论签收"
		if kind == "execution" {
			msg = "已放行受控验证，等待 MCP / 沙箱编排"
		}
		if body.Decision == "rejected" {
			msg = "已驳回签收"
			if kind == "execution" {
				msg = "已驳回执行放行"
			}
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
	if body.Decision == "rejected" && s.Evo != nil {
		for _, a := range res.Approvals {
			if a.ID != aid {
				continue
			}
			for _, f := range res.Findings {
				if f.ID != a.FindingID {
					continue
				}
				note := strings.TrimSpace(body.Comment)
				if note == "" {
					note = "人工驳回，未采纳该结论"
				}
				if _, absorbErr := s.Evo.AbsorbPattern(f.RuleID, "人工驳回："+note); absorbErr != nil {
					slog.Warn("反模式沉淀失败", "rule", f.RuleID, "err", absorbErr)
				}
				break
			}
			break
		}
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
