package api

import (
	"net/http"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/bus"
	"github.com/canglong/canglong/internal/mcp"
	"github.com/canglong/canglong/internal/model"
)

type mcpServerRequest struct {
	Name         string   `json:"name"`
	Transport    string   `json:"transport"`
	Endpoint     string   `json:"endpoint"`
	Command      string   `json:"command"`
	Args         []string `json:"args"`
	AuthToken    string   `json:"auth_token"`
	SSHHost      string   `json:"ssh_host"`
	SSHUser      string   `json:"ssh_user"`
	SSHPort      int      `json:"ssh_port"`
	SSHKey       string   `json:"ssh_key"`
	AllowPrivate bool     `json:"allow_private"`
	Enabled      *bool    `json:"enabled"`
	TimeoutSec   int      `json:"timeout_sec"`
	ClearAuth    bool     `json:"clear_auth"`
	ClearSSHKey  bool     `json:"clear_ssh_key"`
}

func (s *Server) SetMCP(manager *mcp.Manager, registry *bus.Registry) {
	s.MCP = manager
	s.Bus = registry
}

func (s *Server) requireMCP(w http.ResponseWriter) bool {
	if s.MCP == nil {
		writeErr(w, http.StatusServiceUnavailable, "MCP 控制面未启用")
		return false
	}
	return true
}

func (s *Server) mcpServerCount(r *http.Request) int {
	if s.MCP == nil {
		return 0
	}
	rows, err := s.MCP.ListServers(r.Context())
	if err != nil {
		return 0
	}
	return len(rows)
}

func (s *Server) mcpServers(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPRead, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	rows, err := s.MCP.ListServers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) createMCPServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	var body mcpServerRequest
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	view, err := s.MCP.SaveServer(r.Context(), "", mcp.ServerInput{
		Name: body.Name, Transport: body.Transport, Endpoint: body.Endpoint,
		Command: body.Command, Args: body.Args, AuthToken: body.AuthToken,
		SSHHost: body.SSHHost, SSHUser: body.SSHUser, SSHPort: body.SSHPort,
		SSHKey: body.SSHKey, AllowPrivate: body.AllowPrivate, Enabled: enabled,
		TimeoutSec: body.TimeoutSec, ClearAuth: body.ClearAuth, ClearSSHKey: body.ClearSSHKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) mcpServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPRead, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	view, err := s.MCP.GetServer(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) updateMCPServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	id := r.PathValue("id")
	existing, err := s.MCP.GetServer(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var body mcpServerRequest
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := existing.Enabled
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	view, err := s.MCP.SaveServer(r.Context(), id, mcp.ServerInput{
		Name: body.Name, Transport: body.Transport, Endpoint: body.Endpoint,
		Command: body.Command, Args: body.Args, AuthToken: body.AuthToken,
		SSHHost: body.SSHHost, SSHUser: body.SSHUser, SSHPort: body.SSHPort,
		SSHKey: body.SSHKey, AllowPrivate: body.AllowPrivate, Enabled: enabled,
		TimeoutSec: body.TimeoutSec, ClearAuth: body.ClearAuth, ClearSSHKey: body.ClearSSHKey,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) deleteMCPServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	if err := s.MCP.DeleteServer(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) testMCPServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	health, err := s.MCP.TestServer(r.Context(), r.PathValue("id"))
	if err != nil && health.Status == "" {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, health)
}

func (s *Server) discoverMCPServer(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	tools, err := s.MCP.Discover(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tools)
}

func (s *Server) mcpTools(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPRead, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	tools, err := s.MCP.ListTools(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tools)
}

func (s *Server) setMCPTools(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPWrite, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	var body struct {
		Tools []mcp.ToolInput `json:"tools"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tools, err := s.MCP.SetTools(r.Context(), r.PathValue("id"), body.Tools)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tools)
}

func (s *Server) mcpHealth(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPRead, model.Engagement{}, "") || !s.requireMCP(w) {
		return
	}
	health, err := s.MCP.Health(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, health)
}

func (s *Server) busWorkers(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermMCPRead, model.Engagement{}, "") {
		return
	}
	var out []bus.Info
	if s.Bus != nil {
		out = append(out, s.Bus.List(r.Context())...)
	}
	if s.MCP != nil {
		workers, err := s.MCP.Workers(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, worker := range workers {
			out = append(out, bus.InfoOf(r.Context(), worker))
		}
	}
	if out == nil {
		out = []bus.Info{}
	}
	writeJSON(w, http.StatusOK, out)
}
