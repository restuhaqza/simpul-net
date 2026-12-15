package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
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

func (a testAPI) webJSON(method, path string, cookies []*http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
	var requestBody *bytes.Reader
	if body == nil {
		requestBody = bytes.NewReader(nil)
	} else {
		encoded, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		requestBody = bytes.NewReader(encoded)
	}
	request := httptest.NewRequest(method, path, requestBody)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		request.Header.Set(panelCSRFHeader, csrf)
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func TestWebScreensUseLiveData(t *testing.T) {
	a := newTestAPI(t)
	if _, err := a.server.store.RecordAudit(context.Background(), store.AuditRecord{
		Actor: "ops@example.com", Action: "apply", PlanID: "0123456789abcdef",
		Summary: "add connection hq-branch", Reason: "ticket OPS-42", Result: "applied",
	}); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	cookies := loginPanel(t, a, "read-token")

	tunnels := a.panelRequest(http.MethodGet, "/v1/tunnels", cookies, nil)
	if tunnels.Code != http.StatusOK {
		t.Fatalf("GET /v1/tunnels = %d: %s", tunnels.Code, tunnels.Body.String())
	}
	var tunnelData webTunnelsResponse
	decode(t, tunnels, &tunnelData)
	if tunnelData.Device != "hq-fw" || len(tunnelData.Rows) != 2 || tunnelData.Rows[0].Name == "" {
		t.Fatalf("tunnels = %+v", tunnelData)
	}

	groups := a.panelRequest(http.MethodGet, "/v1/groups", cookies, nil)
	if groups.Code != http.StatusOK {
		t.Fatalf("GET /v1/groups = %d: %s", groups.Code, groups.Body.String())
	}
	var groupData webGroupsResponse
	decode(t, groups, &groupData)
	if len(groupData.Groups) == 0 || groupData.Groups[0].Members == nil {
		t.Fatalf("groups = %+v", groupData)
	}

	plan := a.panelRequest(http.MethodGet, "/v1/plan", cookies, nil)
	if plan.Code != http.StatusOK {
		t.Fatalf("GET /v1/plan = %d: %s", plan.Code, plan.Body.String())
	}
	var planData webPlanResponse
	decode(t, plan, &planData)
	if planData.Plan.PlanID == "" || len(planData.Plan.Changes) == 0 || planData.ApplyAllowed {
		t.Fatalf("read-only plan = %+v", planData)
	}
	if !strings.Contains(planData.ApplyBlockedReason, "read-only") {
		t.Fatalf("read-only reason = %q", planData.ApplyBlockedReason)
	}

	audit := a.panelRequest(http.MethodGet, "/v1/audit", cookies, nil)
	if audit.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit = %d: %s", audit.Code, audit.Body.String())
	}
	var auditData webAuditResponse
	decode(t, audit, &auditData)
	if len(auditData.Rows) != 1 || auditData.Rows[0].Actor != "ops@example.com" {
		t.Fatalf("audit = %+v", auditData)
	}
}

func TestWebApplyUsesSessionCSRFAndPlanID(t *testing.T) {
	a := newTestAPI(t)
	readCookies := loginPanel(t, a, "read-token")
	readSession := sessionFor(t, a, readCookies)
	plan := a.panelRequest(http.MethodGet, "/v1/plan", readCookies, nil)
	var planData webPlanResponse
	decode(t, plan, &planData)
	readApply := a.webJSON(http.MethodPost, "/v1/apply", readCookies, readSession.CSRF, applyRequest{
		PlanID: planData.Plan.PlanID, Reason: "read-only attempt",
	})
	if readApply.Code != http.StatusForbidden {
		t.Fatalf("read-only apply = %d, want 403: %s", readApply.Code, readApply.Body.String())
	}

	applyCookies := loginPanel(t, a, "apply-token")
	applySession := sessionFor(t, a, applyCookies)
	plan = a.panelRequest(http.MethodGet, "/v1/plan", applyCookies, nil)
	decode(t, plan, &planData)
	if !planData.ApplyAllowed || planData.Plan.PlanID == "" {
		t.Fatalf("apply plan = %+v", planData)
	}

	missingCSRF := a.webJSON(http.MethodPost, "/v1/apply", applyCookies, "", applyRequest{
		PlanID: planData.Plan.PlanID, Reason: "missing csrf",
	})
	if missingCSRF.Code != http.StatusForbidden {
		t.Fatalf("apply without CSRF = %d, want 403", missingCSRF.Code)
	}
	badCSRF := a.webJSON(http.MethodPost, "/v1/apply", applyCookies, "wrong", applyRequest{
		PlanID: planData.Plan.PlanID, Reason: "bad csrf",
	})
	if badCSRF.Code != http.StatusForbidden {
		t.Fatalf("apply with bad CSRF = %d, want 403", badCSRF.Code)
	}

	a.server.cfg.MTLS.Enabled = true
	noCertificate := a.webJSON(http.MethodPost, "/v1/apply", applyCookies, applySession.CSRF, applyRequest{
		PlanID: planData.Plan.PlanID, Reason: "mTLS",
	})
	if noCertificate.Code != http.StatusForbidden || !strings.Contains(noCertificate.Body.String(), "client certificate") {
		t.Fatalf("apply without certificate = %d: %s", noCertificate.Code, noCertificate.Body.String())
	}
	a.server.cfg.MTLS.Enabled = false

	applied := a.webJSON(http.MethodPost, "/v1/apply", applyCookies, applySession.CSRF, applyRequest{
		PlanID: planData.Plan.PlanID, Reason: "ticket OPS-42",
	})
	if applied.Code != http.StatusOK {
		t.Fatalf("session apply = %d: %s", applied.Code, applied.Body.String())
	}
	var result applyResponse
	decode(t, applied, &result)
	if result.Result != "applied" || result.PlanID != planData.Plan.PlanID {
		t.Fatalf("apply result = %+v", result)
	}
	var actor, reason, auditResult string
	if err := a.server.store.DB().QueryRow(`SELECT actor, reason, result FROM audit_log ORDER BY id DESC LIMIT 1`).
		Scan(&actor, &reason, &auditResult); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if actor != "ci-apply" || reason != "ticket OPS-42" || auditResult != "applied" {
		t.Fatalf("audit = actor %q reason %q result %q", actor, reason, auditResult)
	}
	if applied := a.fake.Applied(); len(applied) != 1 {
		t.Fatalf("session apply wrote %d diffs, want 1", len(applied))
	}

	fresh := a.panelRequest(http.MethodGet, "/v1/plan", applyCookies, nil)
	decode(t, fresh, &planData)
	if planData.ApplyAllowed || len(planData.Plan.Changes) != 0 {
		t.Fatalf("plan after apply = %+v", planData)
	}
}

type overviewPlanCounter struct {
	driver.Driver
	plans int
}

func (d *overviewPlanCounter) Plan(ctx context.Context, device driver.Device, want driver.Desired) (driver.Diff, error) {
	d.plans++
	return d.Driver.Plan(ctx, device, want)
}

func TestWebOverviewCachesPendingPlan(t *testing.T) {
	a := newTestAPI(t)
	counter := &overviewPlanCounter{Driver: a.fake}
	a.server.device = counter
	cookies := loginPanel(t, a, "read-token")

	if recorder := a.panelRequest(http.MethodGet, "/v1/overview", cookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("first overview = %d", recorder.Code)
	}
	if counter.plans != 1 {
		t.Fatalf("first overview planned %d times, want 1", counter.plans)
	}
	if recorder := a.panelRequest(http.MethodGet, "/v1/overview", cookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("second overview = %d", recorder.Code)
	}
	if counter.plans != 1 {
		t.Fatalf("cached overview planned %d times, want 1", counter.plans)
	}
	if recorder := a.panelRequest(http.MethodGet, "/v1/overview?refresh=1", cookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("refresh overview = %d", recorder.Code)
	}
	if counter.plans != 2 {
		t.Fatalf("refresh overview planned %d times, want 2", counter.plans)
	}
	if recorder := a.panelRequest(http.MethodGet, "/v1/plan", cookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("plan screen = %d", recorder.Code)
	}
	if counter.plans != 3 {
		t.Fatalf("plan screen planned %d times, want 3", counter.plans)
	}
}

func TestWebEndpointsRequireSessionForEveryScreen(t *testing.T) {
	a := newTestAPI(t)
	for _, path := range []string{"/v1/tunnels", "/v1/groups", "/v1/plan", "/v1/audit"} {
		recorder := a.panelRequest(http.MethodGet, path, nil, nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without session = %d, want 401", path, recorder.Code)
		}
	}
}

func TestTemplatePanelRoutesAreRetired(t *testing.T) {
	a := newTestAPI(t)
	for _, path := range []string{"/tunnels", "/groups", "/plan", "/audit", "/static/panel.css"} {
		recorder := a.panelRequest(http.MethodGet, path, nil, nil)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, recorder.Code)
		}
	}
	if recorder := a.panelRequest(http.MethodPost, "/apply", nil, nil); recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /apply = %d, want 405", recorder.Code)
	}
}
