package api

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/canglong/canglong/internal/auth"
	"github.com/canglong/canglong/internal/model"
)

const sessionCookie = "cl_session"

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	token, principal, err := s.Auth.Login(body.Username, body.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: 86400,
	})
	writeJSON(w, http.StatusOK, principal)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.Auth.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.PrincipalFrom(r.Context())
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) roles(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermUserRead, model.Engagement{}, "") {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"roles":    auth.Roles(),
		"policies": auth.PolicyLines(),
	})
}

func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermUserRead, model.Engagement{}, "") {
		return
	}
	writeJSON(w, http.StatusOK, s.Auth.List())
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermUserWrite, model.Engagement{}, "") {
		return
	}
	in, err := readUser(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.Auth.Create(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	if !s.allow(w, r, auth.PermUserWrite, model.Engagement{}, "") {
		return
	}
	in, err := readUser(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.Auth.Update(r.PathValue("id"), in, in.Password == "")
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	user, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "需要登录")
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Auth.ChangePassword(user.ID, body.OldPassword, body.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func readUser(r *http.Request) (auth.UserInput, error) {
	var body struct {
		Username    string   `json:"username"`
		DisplayName string   `json:"display_name"`
		Password    string   `json:"password"`
		Role        string   `json:"role"`
		Team        string   `json:"team"`
		Clearance   string   `json:"clearance"`
		Scopes      []string `json:"scopes"`
		Disabled    bool     `json:"disabled"`
	}
	if err := readJSON(r, &body); err != nil {
		return auth.UserInput{}, err
	}
	return auth.UserInput{
		Username: body.Username, DisplayName: body.DisplayName, Password: body.Password,
		Role: body.Role, Team: body.Team, Clearance: body.Clearance, Scopes: body.Scopes, Disabled: body.Disabled,
	}, nil
}

func (s *Server) allow(w http.ResponseWriter, r *http.Request, permission string, eng model.Engagement, severity string) bool {
	user, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "需要登录")
		return false
	}
	if err := auth.Allow(user, auth.Request{
		Permission: permission, Target: eng.Target, Team: eng.Team, OwnerID: eng.OwnerID, Severity: severity,
	}); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return false
	}
	return true
}

func (s *Server) visible(user auth.Principal, target, team, owner, severity, permission string) bool {
	return auth.Allow(user, auth.Request{
		Permission: permission, Target: target, Team: team, OwnerID: owner, Severity: severity,
	}) == nil
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(c.Value)
}
