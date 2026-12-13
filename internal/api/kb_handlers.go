package api

import (
	"net/http"
	"strings"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/kb"
	"github.com/canglong/canglong/internal/model"
)

func (s *Server) SetKB(lib *kb.Library) { s.KB = lib }

func (s *Server) kbCount() int {
	if s.KB == nil {
		return 0
	}
	return len(s.KB.All())
}

func (s *Server) kbCards(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermKBRead, model.Engagement{}, "") {
		return
	}
	if s.KB == nil {
		writeJSON(w, http.StatusOK, []model.TacticalCard{})
		return
	}
	writeJSON(w, http.StatusOK, s.KB.All())
}

func (s *Server) saveKBCard(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermKBWrite, model.Engagement{}, "") {
		return
	}
	if s.KB == nil {
		writeErr(w, http.StatusServiceUnavailable, "知识库未启用")
		return
	}
	var card model.TacticalCard
	if err := readJSON(r, &card); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.KB.Save(card); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, card)
}

func (s *Server) deleteKBCard(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermKBWrite, model.Engagement{}, "") {
		return
	}
	if s.KB == nil {
		writeErr(w, http.StatusServiceUnavailable, "知识库未启用")
		return
	}
	if err := s.KB.Delete(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) kbMatch(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermKBRead, model.Engagement{}, "") {
		return
	}
	if s.KB == nil {
		writeJSON(w, http.StatusOK, []model.TacticalCard{})
		return
	}
	q := r.URL.Query()
	writeJSON(w, http.StatusOK, s.KB.Match(
		listArg(q.Get("languages")), listArg(q.Get("frameworks")),
		listArg(q.Get("domains")), listArg(q.Get("cwes")),
	))
}

func listArg(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(strings.ReplaceAll(raw, "；", ";"), func(r rune) bool {
		return r == ',' || r == ';'
	}) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
