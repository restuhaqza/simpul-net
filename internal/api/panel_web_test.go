package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/store"
	"github.com/restuhaqza/simpul-net/web"
)

func TestWebSessionAndOverviewUsePanelCookie(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "read-token")

	session := a.panelRequest(http.MethodGet, "/v1/session", cookies, nil)
	if session.Code != http.StatusOK {
		t.Fatalf("GET /v1/session = %d: %s", session.Code, session.Body.String())
	}
	var identity webSessionResponse
	decode(t, session, &identity)
	if identity.Name != "dashboard" || identity.Scope != ScopeRead || identity.CSRF == "" {
		t.Fatalf("session = %+v", identity)
	}
	if strings.Contains(session.Body.String(), "read-token") {
		t.Fatal("session response must not contain the plaintext API token")
	}

	overview := a.panelRequest(http.MethodGet, "/v1/overview", cookies, nil)
	if overview.Code != http.StatusOK {
		t.Fatalf("GET /v1/overview = %d: %s", overview.Code, overview.Body.String())
	}
	var data webOverviewResponse
	decode(t, overview, &data)
	if data.Device != "hq-fw" || !data.Ready || data.Total != 2 || len(data.Tunnels) != 2 {
		t.Fatalf("overview = %+v", data)
	}
	if data.Plan.Device != "hq-fw" || data.Plan.PlanID == "" || len(data.Plan.Changes) == 0 {
		t.Fatalf("pending plan = %+v", data.Plan)
	}
}

func TestWebOverviewReportsLiveDrift(t *testing.T) {
	a := newTestAPI(t)
	state, problems, err := a.server.loadDesired()
	if err != nil || len(problems) != 0 {
		t.Fatalf("load desired: problems=%v err=%v", problems, err)
	}

	// Leave one of the two managed connections loaded, so the live health
	// report differs from the baseline and Overview must show drift.
	one := driver.Config{
		Connections: state.Config.Connections[:1],
		Secrets:     state.Config.Secrets[:1],
	}
	diff := driver.Compare(driver.Config{}, one)
	diff.Device = driver.Device{Name: "hq-fw"}
	if err := a.fake.Apply(context.Background(), driver.Device{Name: "hq-fw"}, diff, driver.ApplyOpts{}); err != nil {
		t.Fatalf("seed fake state: %v", err)
	}
	if err := a.server.store.RecordAppliedPlan(context.Background(), store.AppliedPlan{
		Device:     "hq-fw",
		ConfigPath: "/etc/swanctl/swanctl.conf",
		PlanID:     "baseline-plan",
		At:         time.Now().Add(-time.Hour),
		Config:     state.Config,
	}); err != nil {
		t.Fatalf("record baseline: %v", err)
	}

	cookies := loginPanel(t, a, "read-token")
	overview := a.panelRequest(http.MethodGet, "/v1/overview", cookies, nil)
	if overview.Code != http.StatusOK {
		t.Fatalf("GET /v1/overview = %d: %s", overview.Code, overview.Body.String())
	}
	var data webOverviewResponse
	decode(t, overview, &data)
	if data.Loaded != 1 || data.Total != 2 || !data.Drift.Baseline || !data.Drift.Drift {
		t.Fatalf("overview drift = loaded %d/%d baseline=%v drift=%v",
			data.Loaded, data.Total, data.Drift.Baseline, data.Drift.Drift)
	}
	if data.Drift.PlanID != "baseline-plan" || data.DriftCount == 0 {
		t.Fatalf("drift details = %+v count=%d", data.Drift, data.DriftCount)
	}
	if data.Plan.Summary == "" || len(data.Plan.Changes) == 0 {
		t.Fatalf("pending plan = %+v", data.Plan)
	}
}

func TestWebEndpointsRequireSession(t *testing.T) {
	a := newTestAPI(t)
	for _, path := range []string{"/v1/session", "/v1/overview"} {
		recorder := a.panelRequest(http.MethodGet, path, nil, nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without session = %d, want 401", path, recorder.Code)
		}
		if strings.Contains(recorder.Body.String(), "simpul_panel_session") {
			t.Fatalf("GET %s leaked a cookie name: %s", path, recorder.Body.String())
		}
	}
}

func TestLoginNextReturnsToReactPanel(t *testing.T) {
	a := newTestAPI(t)
	get := a.panelRequest(http.MethodGet, "/login?next=/app/", nil, nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET /login?next = %d: %s", get.Code, get.Body.String())
	}
	loginCSRF := panelCookie(t, get, panelLoginCSRFCookie)
	csrf := panelInput(t, get.Body.String(), "csrf")
	post := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"csrf":  {csrf},
		"token": {"read-token"},
		"next":  {"/app/"},
	})
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != "/app/" {
		t.Fatalf("POST /login next = %d %q", post.Code, post.Header().Get("Location"))
	}
}

func TestSafePanelNextRejectsOpenRedirects(t *testing.T) {
	cases := map[string]string{
		"":                   "/",
		"/":                  "/",
		"/app":               "/app/",
		"/app/":              "/app/",
		"/app/tunnels":       "/app/tunnels",
		"https://evil.test":  "/",
		"//evil.test/app/":   "/",
		"/app/../admin":      "/",
		"/app//evil.test":    "/",
		"/app/\r\nX-Test: x": "/",
	}
	for input, want := range cases {
		if got := safePanelNext(input); got != want {
			t.Errorf("safePanelNext(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSPAHandlerServesEmbeddedBuild(t *testing.T) {
	if _, err := fs.Stat(web.Dist, "dist/index.html"); err != nil {
		t.Skip("frontend not built; the committed placeholder keeps go:embed valid")
	}
	a := newTestAPI(t)
	recorder := a.panelRequest(http.MethodGet, "/app/", nil, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /app/ = %d: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "Simpul") {
		t.Fatalf("GET /app/ did not return the built shell: %s", recorder.Body.String())
	}
	missing := a.panelRequest(http.MethodGet, "/app/assets/does-not-exist.js", nil, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing asset = %d, want 404", missing.Code)
	}
}

func TestWebOverviewJSONShape(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "read-token")
	recorder := a.panelRequest(http.MethodGet, "/v1/overview", cookies, nil)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode overview JSON: %v", err)
	}
	for _, key := range []string{"device", "readiness", "ready", "loaded", "total", "tunnels", "drift", "drift_count", "plan"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("overview JSON missing %q: %s", key, recorder.Body.String())
		}
	}
}
