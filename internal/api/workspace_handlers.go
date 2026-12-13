package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/model"
	"github.com/canglong/canglong/internal/workspace"
)

func (s *Server) SetWorkspace(manager *workspace.Manager) { s.Workspace = manager }

func (s *Server) requireWorkspace(w http.ResponseWriter) bool {
	if s.Workspace == nil {
		writeErr(w, http.StatusServiceUnavailable, "工作区未启用")
		return false
	}
	return true
}

func (s *Server) workspaceCount() int {
	if s.Workspace == nil {
		return 0
	}
	return len(s.Workspace.List())
}

func (s *Server) workspaces(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	user, _ := auth.PrincipalFrom(r.Context())
	out := make([]workspace.Workspace, 0)
	for _, ws := range s.Workspace.List() {
		if s.visible(user, ws.Path, "", "", "", auth.PermWorkspaceRead) {
			out = append(out, ws)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createLocalWorkspace(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	var body workspace.LocalInput
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if abs, err := filepath.Abs(strings.TrimSpace(body.Path)); err == nil {
		if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{Target: abs}, "") {
			return
		}
	}
	ws, err := s.Workspace.CreateLocal(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) createGitWorkspace(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	var body workspace.GitInput
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.AllowPrivate {
		user, _ := auth.PrincipalFrom(r.Context())
		if user.Role != auth.RoleAdmin {
			writeErr(w, http.StatusForbidden, "只有管理员可以放行内网 Git 地址")
			return
		}
	}
	ws, err := s.Workspace.StartGit(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, ws)
}

func (s *Server) uploadWorkspace(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<30)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "上传包过大或格式无效")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "缺少上传文件")
		return
	}
	defer file.Close()
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = filepath.Base(header.Filename)
	}
	tmp, err := os.CreateTemp("", "canglong-upload-*"+archiveExt(header.Filename))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	path := tmp.Name()
	if _, err := io.Copy(tmp, io.LimitReader(file, 2<<30)); err != nil {
		_ = tmp.Close()
		_ = os.Remove(path)
		writeErr(w, http.StatusBadRequest, "写入上传包失败")
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(path)
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ws, err := s.Workspace.StartUpload(name, path)
	if err != nil {
		_ = os.Remove(path)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, ws)
}

func (s *Server) getWorkspace(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	ws, ok := s.Workspace.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "工作区不存在")
		return
	}
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{Target: ws.Path}, "") {
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	ws, ok := s.Workspace.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "工作区不存在")
		return
	}
	if !s.allow(w, r, auth.PermWorkspaceWrite, model.Engagement{Target: ws.Path}, "") {
		return
	}
	if err := s.Workspace.Delete(ws.ID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) workspaceTree(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	ws, ok := s.Workspace.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "工作区不存在")
		return
	}
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{Target: ws.Path}, "") {
		return
	}
	if ws.Status != workspace.StatusReady && ws.Status != workspace.StatusUnsupported {
		writeErr(w, http.StatusConflict, "工作区尚未准备完成")
		return
	}
	tree, err := workspace.Tree(ws.Path, r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

func archiveExt(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		return ".tar.gz"
	case strings.HasSuffix(lower, ".tgz"):
		return ".tgz"
	case strings.HasSuffix(lower, ".tar"):
		return ".tar"
	default:
		return ".zip"
	}
}

func (s *Server) workspaceEvents(w http.ResponseWriter, r *http.Request) {	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{}, "") || !s.requireWorkspace(w) {
		return
	}
	ws, ok := s.Workspace.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "工作区不存在")
		return
	}
	if !s.allow(w, r, auth.PermWorkspaceRead, model.Engagement{Target: ws.Path}, "") {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "当前服务不支持 SSE")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, cancel := s.Workspace.Subscribe(ws.ID)
	defer cancel()
	send := func(v workspace.Workspace) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send(ws) {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var next workspace.Workspace
			if json.Unmarshal([]byte(msg), &next) == nil {
				if !send(next) {
					return
				}
			}
		}
	}
}
