package api

import (
	"log/slog"
	"net/http"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/evolution"
	"github.com/canglong/canglong/internal/model"
)

// SetEvolution 挂上本控制面的进化库。未挂载时进化接口返回空视图。
func (s *Server) SetEvolution(lib *evolution.Library) {
	s.Evo = lib
}

func (s *Server) evolutionView(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermReportRead, model.Engagement{}, "") {
		return
	}
	if s.Evo == nil {
		writeJSON(w, http.StatusOK, evolution.Snapshot{Soul: evolution.CanonicalSoul(), RedLines: evolution.RedLines(), Assets: []evolution.Asset{}, Counts: map[string]int{}})
		return
	}
	writeJSON(w, http.StatusOK, s.Evo.Snapshot())
}

func (s *Server) publishEvolution(w http.ResponseWriter, r *http.Request) {
	if s.Evo == nil {
		writeErr(w, http.StatusNotFound, "进化库未启用")
		return
	}
	if !s.allow(w, r, auth.PermUserWrite, model.Engagement{}, "") {
		return
	}
	root := evolution.RepoRoot()
	if root == "" {
		writeErr(w, http.StatusBadRequest, "找不到仓库根目录，不能发布")
		return
	}
	if err := s.Evo.Publish(root, r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) rollbackEvolution(w http.ResponseWriter, r *http.Request) {
	if s.Evo == nil {
		writeErr(w, http.StatusNotFound, "进化库未启用")
		return
	}
	if !s.allow(w, r, auth.PermUserWrite, model.Engagement{}, "") {
		return
	}
	if err := s.Evo.RollbackLatest(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) acceptEvolution(w http.ResponseWriter, r *http.Request) {
	if s.Evo == nil {
		writeErr(w, http.StatusNotFound, "进化库未启用")
		return
	}
	if !s.allow(w, r, auth.PermUserWrite, model.Engagement{}, "") {
		return
	}
	if err := s.Evo.Accept(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) ingestEvolution(res *model.Result) {
	if s.Evo == nil || res == nil || res.Engagement.Status != "completed" {
		return
	}
	if _, err := s.Evo.Ingest(res); err != nil {
		slog.Error("进化入库失败", "id", res.Engagement.ID, "err", err)
	}
}
