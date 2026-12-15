package api

import (
	"embed"
	"html/template"
	"net/http"
)

//go:embed templates/login.html
var loginTemplateFS embed.FS

var loginTemplate = template.Must(template.ParseFS(loginTemplateFS, "templates/login.html"))

type loginData struct {
	CSRF  string
	Next  string
	Error string
}

func (s *Server) renderLogin(w http.ResponseWriter, status int, data loginData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_ = loginTemplate.Execute(w, data)
}
