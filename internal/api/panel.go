package api

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/store"
)

//go:embed templates/*.html
var panelTemplateFS embed.FS

//go:embed static/*
var panelStaticFS embed.FS

var panelStatic = func() http.Handler {
	root, err := fs.Sub(panelStaticFS, "static")
	if err != nil {
		panic(err)
	}
	return http.StripPrefix("/static/", http.FileServer(http.FS(root)))
}()

var panelTemplates = template.Must(template.New("panel").Funcs(template.FuncMap{
	"join":            strings.Join,
	"short":           shortPanelHash,
	"at":              formatPanelTime,
	"stateText":       panelStateText,
	"stateMark":       panelStateMark,
	"resultClass":     panelResultClass,
	"hasSecretChange": hasSecretChange,
	"plural": func(n int, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	},
}).ParseFS(panelTemplateFS, "templates/*.html"))

type panelMeta struct {
	Title  string
	Active string
	CSRF   string
	User   string
	Scope  string
	Flash  string
	Error  string
}

type panelPrereq struct {
	Label  string
	OK     bool
	Detail string
}

type overviewData struct {
	Meta        panelMeta
	Device      string
	Readiness   readinessResponse
	ReadinessOK bool
	Tunnels     []tunnelRow
	TunnelErr   string
	HealthErr   string
	Loaded      int
	Total       int
	Drift       driftResponse
	DriftErr    string
	DriftCount  int
	RecentAudit []store.AuditEntry
	AuditErr    string
}

type tunnelRow struct {
	Name        string         `json:"name"`
	ConfigState string         `json:"config_state"`
	DaemonState string         `json:"daemon_state"`
	Loaded      bool           `json:"loaded"`
	State       driver.SAState `json:"state"`
	Children    int            `json:"children"`
	Local       string         `json:"local"`
	Remote      string         `json:"remote"`
	Unmanaged   bool           `json:"unmanaged,omitempty"`
}

type tunnelTab struct {
	Key      string
	Label    string
	Selected bool
}

type tunnelsData struct {
	Meta      panelMeta
	Rows      []tunnelRow
	Tabs      []tunnelTab
	View      string
	HealthErr string
	ConfigErr string
}

type groupsData struct {
	Meta   panelMeta
	Groups []groupJSON
	Err    string
}

type planData struct {
	Meta               panelMeta
	Plan               planResponse
	Problems           []string
	Err                string
	Prereqs            []panelPrereq
	ApplyOpen          bool
	ApplyLabel         string
	ApplyBlockedReason string
}

type auditData struct {
	Meta panelMeta
	Rows []store.AuditEntry
	Err  string
}

type loginData struct {
	CSRF  string
	Next  string
	Error string
}

func shortPanelHash(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}

func formatPanelTime(value time.Time) string {
	if value.IsZero() {
		return "never"
	}
	return value.UTC().Format("2006-01-02 15:04:05Z")
}

func panelStateText(state driver.SAState) string {
	switch state {
	case driver.SAInstalled:
		return "installed"
	case driver.SAEstablished:
		return "established"
	default:
		return "absent"
	}
}

func panelStateMark(state driver.SAState) string {
	switch state {
	case driver.SAInstalled:
		return "✓"
	case driver.SAEstablished:
		return "◐"
	default:
		return "○"
	}
}

func hasSecretChange(changes []changeJSON) bool {
	for _, change := range changes {
		if strings.HasPrefix(change.Object, "secret ") {
			return true
		}
	}
	return false
}

func panelResultClass(result string) string {
	switch result {
	case "applied", "repaired", "clean":
		return "ok"
	case "noop":
		return "muted"
	case "repairing":
		return "warn"
	default:
		return "bad"
	}
}

func (s *Server) renderPanel(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	if err := panelTemplates.ExecuteTemplate(w, name, data); err != nil {
		fmt.Fprintf(w, "panel render error: %v", err)
	}
}

func (s *Server) handlePanelStatic(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	panelStatic.ServeHTTP(w, r)
}
