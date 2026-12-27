package api

import (
	"encoding/json"
	"net/http"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/cap"
	"github.com/canglong/canglong/internal/model"
)

// capabilities 返回全链路能力分类，以及每个能力当前由哪个 worker 提供。
func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermEngagementRead, model.Engagement{}, "") {
		return
	}
	var infos []bus.Info
	if s.Bus != nil {
		infos = s.Bus.List(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"capabilities": cap.Catalog(),
		"providers":    cap.Availability(infos),
	})
}

// probeCapability 运行一个能力的探测路径：web-blackbox 走 nuclei，rev 走静态
// 逆向事实层。执行类能力先过 campaign:run 权限；PWN/社工将在审批门后开放。
func (s *Server) probeCapability(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !cap.Valid(id) {
		writeErr(w, http.StatusNotFound, "未知能力方向")
		return
	}
	if !s.allow(w, r, auth.PermCampaignRun, model.Engagement{}, "") {
		return
	}
	if s.Bus == nil {
		writeErr(w, http.StatusServiceUnavailable, "执行总线未启用")
		return
	}
	switch id {
	case cap.IDWebBlackbox:
		s.probeBlackbox(w, r)
	case cap.IDReverse:
		s.probeReverse(w, r)
	case cap.IDPWN:
		s.probePWN(w, r)
	case cap.IDAgentVuln:
		s.probeAgentVuln(w, r)
	default:
		writeErr(w, http.StatusNotImplemented, "该能力尚未接入执行路径")
	}
}

func (s *Server) probeBlackbox(w http.ResponseWriter, r *http.Request) {
	worker, ok := s.Bus.Get("blackbox")
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "黑盒探测节点未注册")
		return
	}
	var body struct {
		Target    string `json:"target"`
		Templates string `json:"templates"`
		Severity  string `json:"severity"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	input, _ := json.Marshal(map[string]any{
		"target": body.Target, "templates": body.Templates, "severity": body.Severity,
	})
	out, err := worker.Call(r.Context(), "probe.nuclei", input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func (s *Server) probeReverse(w http.ResponseWriter, r *http.Request) {
	worker, ok := s.Bus.Get("reverser")
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "逆向事实层未注册")
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	input, _ := json.Marshal(map[string]any{"path": body.Path})
	out, err := worker.Call(r.Context(), "bin.facts", input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func (s *Server) probePWN(w http.ResponseWriter, r *http.Request) {
	worker, ok := s.Bus.Get("pwn")
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "PWN 规划器未注册")
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	input, _ := json.Marshal(map[string]any{"path": body.Path})
	out, err := worker.Call(r.Context(), "pwn.plan", input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

func (s *Server) probeAgentVuln(w http.ResponseWriter, r *http.Request) {
	worker, ok := s.Bus.Get("agent-vuln")
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "Agent 漏洞检测器未注册")
		return
	}
	var body struct {
		System string           `json:"system"`
		Tools  []agentvulnTool `json:"tools"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	input, _ := json.Marshal(map[string]any{"system": body.System, "tools": body.Tools})
	out, err := worker.Call(r.Context(), "agent.audit", input)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(out)
}

type agentvulnTool struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	Unsafe      bool     `json:"unsafe"`
}