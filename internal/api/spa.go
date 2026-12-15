package api

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/web"
)

// handleSPA serves the embedded Vite build under /app/. Assets are served
// exactly; unknown non-asset paths fall back to index.html so client-side
// routes can be added without changing the server. A checkout that has not run
// npm yet contains only the committed placeholder, so the handler says how to
// build the panel instead of returning a misleading blank page.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/app/", http.StatusSeeOther)
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		http.Error(w, "web panel assets are unavailable", http.StatusServiceUnavailable)
		return
	}

	requested := strings.TrimPrefix(r.URL.Path, "/app/")
	requested = path.Clean("/" + requested)
	requested = strings.TrimPrefix(requested, "/")
	if requested == "" || requested == "." {
		requested = "index.html"
	}

	if strings.HasPrefix(requested, "assets/") {
		if serveSPAFile(w, r, dist, requested) {
			return
		}
		http.NotFound(w, r)
		return
	}
	if serveSPAFile(w, r, dist, requested) {
		return
	}
	if serveSPAFile(w, r, dist, "index.html") {
		return
	}
	http.Error(w, "web panel is not built; run npm --prefix web run build", http.StatusServiceUnavailable)
}

func serveSPAFile(w http.ResponseWriter, r *http.Request, dist fs.FS, name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	data, err := fs.ReadFile(dist, name)
	if err != nil {
		return false
	}

	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if strings.HasSuffix(name, ".html") {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	return true
}
