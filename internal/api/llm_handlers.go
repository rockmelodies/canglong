package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/llm"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/reason"
)

type providerRequest struct {
	Name                  string `json:"name"`
	Format                string `json:"format"`
	BaseURL               string `json:"base_url"`
	Model                 string `json:"model"`
	APIKey                string `json:"api_key"`
	Proxy                 string `json:"proxy"`
	Enabled               *bool  `json:"enabled"`
	AllowPrivate          bool   `json:"allow_private"`
	TimeoutSec            int    `json:"timeout_sec"`
	InputCostMicrosPer1K  int64  `json:"input_cost_micros_per_1k"`
	OutputCostMicrosPer1K int64  `json:"output_cost_micros_per_1k"`
	ClearKey              bool   `json:"clear_key"`
}

// SetLLM attaches the model center. The API returns 503 for model endpoints
// until this is called.
func (s *Server) SetLLM(reg *llm.Registry, meter *llm.Meter) {
	s.LLM = reg
	s.Meter = meter
}

func (s *Server) hasLLM(r *http.Request) bool {
	if s.Model != "" {
		return true
	}
	return s.LLM != nil && s.LLM.Configured(r.Context())
}

func (s *Server) reasonerFor(r *http.Request) reason.Reasoner {
	if !s.hasLLM(r) {
		return nil
	}
	return s.Reasoner
}

func (s *Server) llmProviderCount(r *http.Request) int {
	if s.LLM == nil {
		return 0
	}
	total, _, err := s.LLM.Count(r.Context())
	if err != nil {
		return 0
	}
	return total
}

func (s *Server) requireLLM(w http.ResponseWriter) bool {
	if s.LLM == nil {
		writeErr(w, http.StatusServiceUnavailable, "模型中心未启用")
		return false
	}
	return true
}

func (s *Server) llmProviders(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMRead, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	rows, err := s.LLM.List(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) createLLMProvider(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMWrite, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	var body providerRequest
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	p, err := s.LLM.Save(r.Context(), "", llm.ProviderInput{
		Name: body.Name, Format: llm.Format(body.Format), BaseURL: body.BaseURL, Model: body.Model,
		APIKey: body.APIKey, Proxy: body.Proxy, Enabled: enabled, AllowPrivate: body.AllowPrivate,
		TimeoutSec: body.TimeoutSec, InputCostMicrosPer1K: body.InputCostMicrosPer1K,
		OutputCostMicrosPer1K: body.OutputCostMicrosPer1K, ClearKey: body.ClearKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) llmProvider(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMRead, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	p, err := s.LLM.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) updateLLMProvider(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMWrite, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	id := r.PathValue("id")
	existing, err := s.LLM.Get(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var body providerRequest
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := existing.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	p, err := s.LLM.Save(r.Context(), id, llm.ProviderInput{
		Name: body.Name, Format: llm.Format(body.Format), BaseURL: body.BaseURL, Model: body.Model,
		APIKey: body.APIKey, Proxy: body.Proxy, Enabled: enabled, AllowPrivate: body.AllowPrivate,
		TimeoutSec: body.TimeoutSec, InputCostMicrosPer1K: body.InputCostMicrosPer1K,
		OutputCostMicrosPer1K: body.OutputCostMicrosPer1K, ClearKey: body.ClearKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deleteLLMProvider(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMWrite, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	if err := s.LLM.Delete(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) testLLMProvider(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMRead, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	health, err := s.LLM.Test(r.Context(), r.PathValue("id"))
	if err != nil && health.Status == "" {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, health)
}

func (s *Server) llmRouting(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMRead, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	routes, err := s.LLM.Routes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, routes)
}

func (s *Server) setLLMRouting(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMWrite, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	var body struct {
		Routes map[string]struct {
			ProviderID string `json:"provider_id"`
			Model      string `json:"model"`
		} `json:"routes"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	in := map[llm.Role]llm.RouteInput{}
	for rawRole, route := range body.Routes {
		role := llm.Role(strings.TrimSpace(rawRole))
		if !llm.ValidRole(string(role)) {
			writeErr(w, http.StatusBadRequest, "未知模型角色 "+rawRole)
			return
		}
		in[role] = llm.RouteInput{ProviderID: route.ProviderID, ModelOverride: route.Model}
	}
	if err := s.LLM.SetRoutes(r.Context(), in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) llmUsage(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermLLMRead, model.Engagement{}, "") || !s.requireLLM(w) {
		return
	}
	if s.Meter == nil {
		writeErr(w, http.StatusServiceUnavailable, "用量账本未启用")
		return
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	totals, rows, err := s.Meter.Summary(r.Context(), strings.TrimSpace(r.URL.Query().Get("engagement_id")), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"totals": totals, "rows": rows})
}
