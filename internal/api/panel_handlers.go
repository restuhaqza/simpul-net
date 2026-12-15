package api

import (
	"net/http"
	"path"
	"strings"
)

// safePanelNext limits post-login redirects to the React panel.
func safePanelNext(value string) string {
	value = strings.TrimSpace(value)
	if value == "/app" {
		return "/app/"
	}
	if !strings.HasPrefix(value, "/app/") || strings.Contains(value, "//") ||
		strings.ContainsAny(value, "\r\n") {
		return "/"
	}
	cleaned := path.Clean(value)
	if cleaned == "/app" {
		return "/app/"
	}
	if cleaned != value || !strings.HasPrefix(cleaned, "/app/") {
		return "/"
	}
	return cleaned
}

func (s *Server) handlePanelLoginGet(w http.ResponseWriter, r *http.Request) {
	next := safePanelNext(r.URL.Query().Get("next"))
	if _, ok := s.readPanelSession(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	csrf, err := s.setLoginCSRF(w, r)
	if err != nil {
		http.Error(w, "could not create login form", http.StatusInternalServerError)
		return
	}
	s.renderLogin(w, http.StatusOK, loginData{CSRF: csrf, Next: next})
}

func (s *Server) handlePanelLoginPost(w http.ResponseWriter, r *http.Request) {
	next := safePanelNext(r.PostFormValue("next"))
	if !s.loginCSRFValid(w, r) {
		s.renderLogin(w, http.StatusForbidden, loginData{Next: next, Error: "The login form expired. Reload and try again."})
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	if token == "" {
		s.renderLogin(w, http.StatusUnauthorized, loginData{CSRF: r.PostFormValue("csrf"), Next: next, Error: "Invalid token."})
		return
	}
	identity, ok := s.findToken(token)
	if !ok {
		s.renderLogin(w, http.StatusUnauthorized, loginData{CSRF: r.PostFormValue("csrf"), Next: next, Error: "Invalid token."})
		return
	}
	session, err := s.newPanelSession(identity)
	if err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	if err := s.setPanelSession(w, r, session); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	s.setPanelCookie(w, r, panelLoginCSRFCookie, "", -1)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handlePanelLogout(w http.ResponseWriter, r *http.Request) {
	session, ok := s.panelSessionFrom(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.panelCSRFValid(w, r, session.CSRF) {
		http.Error(w, "CSRF token is missing or wrong", http.StatusForbidden)
		return
	}
	s.clearPanelSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
