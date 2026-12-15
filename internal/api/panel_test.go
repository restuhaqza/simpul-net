package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/store"
)

var (
	panelHiddenInput = regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)
	panelFullHash    = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
)

func (a testAPI) panelRequest(method, path string, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form == nil {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, path, body)
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func panelInput(t *testing.T, body, name string) string {
	t.Helper()
	for _, match := range panelHiddenInput.FindAllStringSubmatch(body, -1) {
		if match[1] == name {
			return match[2]
		}
	}
	t.Fatalf("input %q not found in page:\n%s", name, body)
	return ""
}

func panelCookie(t *testing.T, recorder *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q not found in %v", name, recorder.Result().Cookies())
	return nil
}

func loginPanel(t *testing.T, a testAPI, token string) []*http.Cookie {
	t.Helper()
	get := a.panelRequest(http.MethodGet, "/login", nil, nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET /login = %d: %s", get.Code, get.Body.String())
	}
	csrf := panelInput(t, get.Body.String(), "csrf")
	loginCSRF := panelCookie(t, get, panelLoginCSRFCookie)

	post := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"csrf":  {csrf},
		"token": {token},
	})
	if post.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303: %s", post.Code, post.Body.String())
	}
	session := panelCookie(t, post, panelSessionCookie)
	if session.Value == "" {
		t.Fatal("login did not set a session value")
	}
	return []*http.Cookie{session}
}

func panelPlanForm(t *testing.T, a testAPI, cookies []*http.Cookie) (planID, csrf string) {
	t.Helper()
	recorder := a.panelRequest(http.MethodGet, "/plan", cookies, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /plan = %d: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	return panelInput(t, body, "plan_id"), panelInput(t, body, "csrf")
}

func countAudit(t *testing.T, a testAPI) int {
	t.Helper()
	var count int
	if err := a.server.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&count); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	return count
}

func TestPanelCookiesAreSecureOnTLS(t *testing.T) {
	a := newTestAPI(t)
	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	request.TLS = &tls.ConnectionState{}
	recorder := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("TLS login = %d: %s", recorder.Code, recorder.Body.String())
	}
	cookie := panelCookie(t, recorder, panelLoginCSRFCookie)
	if !cookie.Secure {
		t.Fatal("a TLS request must mark the login CSRF cookie Secure")
	}
}

func TestPanelLoginAndSessionCookie(t *testing.T) {
	a := newTestAPI(t)

	redirect := a.panelRequest(http.MethodGet, "/", nil, nil)
	if redirect.Code != http.StatusSeeOther || redirect.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated overview = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}

	login := a.panelRequest(http.MethodGet, "/login", nil, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("GET /login = %d: %s", login.Code, login.Body.String())
	}
	body := login.Body.String()
	for _, want := range []string{`<label for="token">API token</label>`, `type="password"`, `name="csrf"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("login page missing %q", want)
		}
	}
	if strings.Contains(body, "read-token") || strings.Contains(body, "apply-token") {
		t.Fatal("login page must not contain a configured token")
	}
	loginCSRF := panelCookie(t, login, panelLoginCSRFCookie)
	if !loginCSRF.HttpOnly || loginCSRF.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login CSRF cookie flags = HttpOnly %v SameSite %v", loginCSRF.HttpOnly, loginCSRF.SameSite)
	}
	if loginCSRF.Secure {
		t.Fatal("a plain HTTP test must not mark the cookie Secure")
	}
	csrf := panelInput(t, body, "csrf")

	missing := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"token": {"read-token"},
	})
	if missing.Code != http.StatusForbidden {
		t.Fatalf("login without CSRF = %d, want 403", missing.Code)
	}
	wrong := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"csrf":  {"wrong"},
		"token": {"read-token"},
	})
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("login with wrong CSRF = %d, want 403", wrong.Code)
	}
	invalid := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"csrf":  {csrf},
		"token": {"not-a-token"},
	})
	if invalid.Code != http.StatusUnauthorized {
		t.Fatalf("login with invalid token = %d, want 401", invalid.Code)
	}
	expired := a.panelRequest(http.MethodPost, "/login", []*http.Cookie{loginCSRF}, url.Values{
		"csrf":  {csrf},
		"token": {"expired-token"},
	})
	if expired.Code != http.StatusUnauthorized {
		t.Fatalf("login with expired token = %d, want 401", expired.Code)
	}
	if len(invalid.Result().Cookies()) != 0 {
		t.Fatalf("a rejected login must not set a session: %v", invalid.Result().Cookies())
	}

	cookies := loginPanel(t, a, "read-token")
	session := cookies[0]
	if !session.HttpOnly || session.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie flags = HttpOnly %v SameSite %v", session.HttpOnly, session.SameSite)
	}
	if session.Secure {
		t.Fatal("a plain HTTP test must not mark the session Secure")
	}
	if strings.Contains(session.Value, "read-token") {
		t.Fatal("the signed session must not contain the plaintext token")
	}
	if page := a.panelRequest(http.MethodGet, "/", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("authenticated overview = %d: %s", page.Code, page.Body.String())
	}
	if again := a.panelRequest(http.MethodGet, "/login", cookies, nil); again.Code != http.StatusSeeOther || again.Header().Get("Location") != "/" {
		t.Fatalf("login while signed in = %d %q", again.Code, again.Header().Get("Location"))
	}

	tampered := &http.Cookie{Name: panelSessionCookie, Value: session.Value + "x"}
	if page := a.panelRequest(http.MethodGet, "/", []*http.Cookie{tampered}, nil); page.Code != http.StatusSeeOther {
		t.Fatalf("tampered session = %d, want 303", page.Code)
	}

	page := a.panelRequest(http.MethodGet, "/plan", cookies, nil)
	logoutCSRF := panelInput(t, page.Body.String(), "csrf")
	if bad := a.panelRequest(http.MethodPost, "/logout", cookies, url.Values{"csrf": {"wrong"}}); bad.Code != http.StatusForbidden {
		t.Fatalf("logout with wrong CSRF = %d, want 403", bad.Code)
	}
	logout := a.panelRequest(http.MethodPost, "/logout", cookies, url.Values{"csrf": {logoutCSRF}})
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d %q", logout.Code, logout.Header().Get("Location"))
	}
	if cleared := panelCookie(t, logout, panelSessionCookie); cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout cookie = %+v, want cleared", cleared)
	}
}

func TestPanelPagesRenderWithReadSession(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "read-token")

	pages := []struct {
		path string
		want []string
	}{
		{"/", []string{"Observe", "Overview", "Readiness", "Drift", "Pending plan", "no baseline", "0 / 2", "Recent audit", "Managed tunnels", `aria-label="Summary"`}},
		{"/tunnels", []string{"Observe", "Tunnels", `<th scope="col">Config state</th>`, `<th scope="col">Daemon state</th>`, `role="tablist"`, `role="tabpanel"`, "hq-branch-primary"}},
		{"/groups", []string{"Observe", "Groups", `<th scope="col">Group</th>`, "hq-prod", "10.10.0.0/24"}},
		{"/plan", []string{"Change", "Plan", "Prerequisites", `class="prereq-detail muted"`, "add connection hq-branch-primary", "read-only sessions cannot apply", "This session is read-only", `id="apply-button"`, "Apply 4 changes to hq-fw", "disabled", "hq-fw", "button.disabled = true"}},
		{"/audit", []string{"Audit", "Recent audit entries", `<th scope="col">Time</th>`, `<th scope="col">Reason</th>`, "No audit rows yet."}},
	}
	for _, page := range pages {
		t.Run(page.path, func(t *testing.T) {
			recorder := a.panelRequest(http.MethodGet, page.path, cookies, nil)
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", page.path, recorder.Code, recorder.Body.String())
			}
			if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/html") {
				t.Fatalf("GET %s content type = %q", page.path, contentType)
			}
			if cache := recorder.Header().Get("Cache-Control"); cache != "no-store" {
				t.Fatalf("GET %s Cache-Control = %q", page.path, cache)
			}
			if frame := recorder.Header().Get("X-Frame-Options"); frame != "DENY" {
				t.Fatalf("GET %s X-Frame-Options = %q", page.path, frame)
			}
			body := recorder.Body.String()
			for _, want := range append([]string{"Skip to main content", `class="brand-mark"`, `<nav aria-label="Primary">`}, page.want...) {
				if !strings.Contains(body, want) {
					t.Fatalf("GET %s missing %q", page.path, want)
				}
			}
			for _, secret := range []string{"test-primary-secret", "test-backup-secret"} {
				if strings.Contains(body, secret) {
					t.Fatalf("GET %s leaked a secret value", page.path)
				}
			}
			if panelFullHash.MatchString(body) {
				t.Fatalf("GET %s rendered a full 64-character hash", page.path)
			}
			if page.path == "/tunnels" && (strings.Contains(body, ">Loaded<") || strings.Contains(body, ">SA state<")) {
				t.Fatal("tunnels page still renders duplicate loaded/SA columns")
			}
			if page.path == "/audit" && (strings.Contains(body, ">Object<") || strings.Contains(body, ">Summary<")) {
				t.Fatal("audit page still renders separate object/summary columns")
			}
		})
	}

	css := a.panelRequest(http.MethodGet, "/static/panel.css", nil, nil)
	if css.Code != http.StatusOK {
		t.Fatalf("GET /static/panel.css = %d", css.Code)
	}
	for _, token := range []string{
		"--ink: #0C1512", "--surface: #132320", "--border: #1F3A33",
		"--brand: #2BB673", "--warn: #F5A524", "--danger: #E5484D",
		"--text: #E8F1ED", "--muted: #93ADA4", "--radius: 6px", "--radius-lg: 10px",
		"JetBrains Mono", ":focus-visible", ".table-wrap", ".overview-layout",
		".topbar-inner", ".apply-form { max-width: 560px; }", "--ease-out",
		"transform: scale(0.97)", "@media (hover: hover) and (pointer: fine)",
	} {
		if !strings.Contains(css.Body.String(), token) {
			t.Fatalf("panel.css missing %q", token)
		}
	}
	if strings.Contains(css.Body.String(), "border-radius: 3px") {
		t.Fatal("focus styles must not change the element radius")
	}
	if script := a.panelRequest(http.MethodGet, "/static/htmx.min.js", nil, nil); script.Code != http.StatusOK {
		t.Fatalf("GET /static/htmx.min.js = %d", script.Code)
	}
	if missing := a.panelRequest(http.MethodGet, "/not-a-page", cookies, nil); missing.Code != http.StatusNotFound {
		t.Fatalf("unknown panel path = %d, want 404", missing.Code)
	}
}

func TestPanelApplyRejectsUnsafeRequests(t *testing.T) {
	a := newTestAPI(t)
	readCookies := loginPanel(t, a, "read-token")
	readPage := a.panelRequest(http.MethodGet, "/plan", readCookies, nil)
	readCSRF := panelInput(t, readPage.Body.String(), "csrf")
	if strings.Contains(readPage.Body.String(), `action="/apply"`) {
		t.Fatal("a read-only plan must not render an apply form")
	}

	readApply := a.panelRequest(http.MethodPost, "/apply", readCookies, url.Values{
		"csrf":   {readCSRF},
		"reason": {"read-only session"},
	})
	if readApply.Code != http.StatusForbidden {
		t.Fatalf("read-only apply = %d, want 403: %s", readApply.Code, readApply.Body.String())
	}

	applyCookies := loginPanel(t, a, "apply-token")
	applyPlanID, applyCSRF := panelPlanForm(t, a, applyCookies)
	applyPage := a.panelRequest(http.MethodGet, "/plan", applyCookies, nil)
	for _, want := range []string{`<label for="apply-reason">Reason</label>`, `name="reason"`, `id="apply-button"`, `action="/apply"`, "Apply 4 changes to hq-fw"} {
		if !strings.Contains(applyPage.Body.String(), want) {
			t.Fatalf("apply plan page missing %q", want)
		}
	}

	missingReason := a.panelRequest(http.MethodPost, "/apply", applyCookies, url.Values{
		"csrf":    {applyCSRF},
		"plan_id": {applyPlanID},
	})
	if missingReason.Code != http.StatusBadRequest || !strings.Contains(missingReason.Body.String(), "reason is required") {
		t.Fatalf("apply without reason = %d: %s", missingReason.Code, missingReason.Body.String())
	}
	missingPlan := a.panelRequest(http.MethodPost, "/apply", applyCookies, url.Values{
		"csrf":   {applyCSRF},
		"reason": {"no plan"},
	})
	if missingPlan.Code != http.StatusBadRequest {
		t.Fatalf("apply without plan = %d, want 400", missingPlan.Code)
	}
	badCSRF := a.panelRequest(http.MethodPost, "/apply", applyCookies, url.Values{
		"csrf":    {"wrong"},
		"plan_id": {applyPlanID},
		"reason":  {"wrong csrf"},
	})
	if badCSRF.Code != http.StatusForbidden {
		t.Fatalf("apply with wrong CSRF = %d, want 403", badCSRF.Code)
	}

	a.server.cfg.MTLS.Enabled = true
	noCertificate := a.panelRequest(http.MethodPost, "/apply", applyCookies, url.Values{
		"csrf":    {applyCSRF},
		"plan_id": {applyPlanID},
		"reason":  {"mTLS test"},
	})
	if noCertificate.Code != http.StatusForbidden || !strings.Contains(noCertificate.Body.String(), "client certificate") {
		t.Fatalf("apply without client certificate = %d: %s", noCertificate.Code, noCertificate.Body.String())
	}
	a.server.cfg.MTLS.Enabled = false

	if applied := a.fake.Applied(); len(applied) != 0 {
		t.Fatalf("rejected panel applies wrote %d diffs", len(applied))
	}
	if count := countAudit(t, a); count != 0 {
		t.Fatalf("rejected panel applies wrote %d audit rows", count)
	}
}

func TestPanelApplySucceedsAndAudits(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "apply-token")
	planID, csrf := panelPlanForm(t, a, cookies)
	if planID == "" {
		t.Fatal("plan page did not carry a plan id")
	}

	recorder := a.panelRequest(http.MethodPost, "/apply", cookies, url.Values{
		"csrf":    {csrf},
		"plan_id": {planID},
		"reason":  {"ticket OPS-42"},
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("panel apply = %d: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{"Applied plan", "Audit row"} {
		if !strings.Contains(body, want) {
			t.Fatalf("apply result missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "test-primary-secret") || strings.Contains(body, "test-backup-secret") {
		t.Fatal("apply result leaked a secret value")
	}
	if applied := a.fake.Applied(); len(applied) != 1 {
		t.Fatalf("panel apply wrote %d diffs, want 1", len(applied))
	}

	var actor, reason, result, auditPlan string
	if err := a.server.store.DB().QueryRow(`
		SELECT actor, plan_id, reason, result FROM audit_log ORDER BY id DESC LIMIT 1`).
		Scan(&actor, &auditPlan, &reason, &result); err != nil {
		t.Fatalf("read panel audit: %v", err)
	}
	if actor != "ci-apply" || auditPlan != planID || reason != "ticket OPS-42" || result != "applied" {
		t.Fatalf("panel audit = actor %q plan %q reason %q result %q", actor, auditPlan, reason, result)
	}
	if _, found, err := a.server.store.LastAppliedPlan(context.Background(), "hq-fw"); err != nil || !found {
		t.Fatalf("panel apply baseline: found=%v err=%v", found, err)
	}
}

func TestPanelRendersHonestlyWhenViciIsUnavailable(t *testing.T) {
	a := newTestAPI(t)
	a.fake.FailWith(errors.New("vici socket unavailable"))
	cookies := loginPanel(t, a, "read-token")

	overview := a.panelRequest(http.MethodGet, "/", cookies, nil)
	if overview.Code != http.StatusOK {
		t.Fatalf("overview with broken vici = %d: %s", overview.Code, overview.Body.String())
	}
	for _, want := range []string{"vici socket unavailable", "not ready", "health unavailable"} {
		if !strings.Contains(overview.Body.String(), want) {
			t.Fatalf("overview should explain the vici failure, missing %q:\n%s", want, overview.Body.String())
		}
	}

	tunnels := a.panelRequest(http.MethodGet, "/tunnels", cookies, nil)
	if tunnels.Code != http.StatusOK || !strings.Contains(tunnels.Body.String(), "vici socket unavailable") {
		t.Fatalf("tunnels with broken vici = %d: %s", tunnels.Code, tunnels.Body.String())
	}
	if !strings.Contains(tunnels.Body.String(), "vici unavailable") {
		t.Fatalf("tunnels should mark daemon state unavailable:\n%s", tunnels.Body.String())
	}

	plan := a.panelRequest(http.MethodGet, "/plan", cookies, nil)
	if plan.Code != http.StatusOK || !strings.Contains(plan.Body.String(), "could not plan against the device") {
		t.Fatalf("plan with broken vici = %d: %s", plan.Code, plan.Body.String())
	}
	if page := a.panelRequest(http.MethodGet, "/groups", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("groups with broken vici = %d", page.Code)
	}
	if page := a.panelRequest(http.MethodGet, "/audit", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("audit with broken vici = %d", page.Code)
	}
}

func TestPanelAuditShowsStoredRowsAndEscapesThem(t *testing.T) {
	a := newTestAPI(t)
	reason := `<script>alert("audit")</script>`
	if _, err := a.server.store.RecordAudit(context.Background(), store.AuditRecord{
		Actor:   "ops@example.com",
		Action:  "apply",
		Object:  "testdata/intent.yaml",
		PlanID:  "0123456789abcdef",
		Summary: "add connection hq-branch",
		Reason:  reason,
		Result:  "applied",
	}); err != nil {
		t.Fatalf("record audit: %v", err)
	}

	cookies := loginPanel(t, a, "read-token")
	recorder := a.panelRequest(http.MethodGet, "/audit", cookies, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{"ops@example.com", "0123456789ab", "add connection hq-branch", "applied", "&lt;script&gt;"} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, reason) {
		t.Fatal("audit reason was rendered without HTML escaping")
	}
}

type panelPlanCounter struct {
	driver.Driver
	plans int
}

func (d *panelPlanCounter) Plan(ctx context.Context, device driver.Device, want driver.Desired) (driver.Diff, error) {
	d.plans++
	return d.Driver.Plan(ctx, device, want)
}

func TestReloadConfigSwapsTokensAndRevokesPanelSession(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "read-token")
	if page := a.panelRequest(http.MethodGet, "/", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("signed-in overview = %d", page.Code)
	}

	cfg := a.config
	cfg.Tokens = []Token{{Name: "dashboard", Scope: ScopeRead, Hash: HashToken("new-read-token")}}
	cfg.RateLimit = RateLimitConfig{RequestsPerSecond: 1, Burst: 1}
	cfg.Panel = PanelConfig{CookieSecure: true}
	path := filepath.Join(t.TempDir(), "serve.yaml")
	if err := WriteConfig(path, cfg); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	var logger bytes.Buffer
	a.server.logger = log.New(&logger, "", 0)
	if err := a.server.ReloadConfig(path); err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	if strings.Contains(logger.String(), "read-token") || strings.Contains(logger.String(), "new-read-token") {
		t.Fatalf("reload log leaked a token: %s", logger.String())
	}

	// The old token is rejected immediately and the new token works on the
	// same process.
	if recorder := a.request(t, http.MethodGet, "/v1/intent", "read-token", nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("old token after reload = %d, want 401", recorder.Code)
	}
	if recorder := a.request(t, http.MethodGet, "/v1/intent", "new-read-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("new token after reload = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	runtime := a.server.runtime.Load()
	if runtime == nil || runtime.limiter == nil || runtime.limiter.rps != 1 || runtime.limiter.burst != 1 {
		t.Fatalf("reloaded rate limiter = %+v", runtime)
	}
	if !runtime.cookieSecure {
		t.Fatal("reloaded panel.cookie_secure was not applied")
	}

	// A browser session bound to the old digest is no longer valid.
	if page := a.panelRequest(http.MethodGet, "/", cookies, nil); page.Code != http.StatusSeeOther {
		t.Fatalf("old panel session after reload = %d, want 303", page.Code)
	}
	newCookies := loginPanel(t, a, "new-read-token")
	if page := a.panelRequest(http.MethodGet, "/", newCookies, nil); page.Code != http.StatusOK {
		t.Fatalf("new panel session after reload = %d, want 200", page.Code)
	}
}

func TestReloadConfigKeepsOldTokensOnInvalidFile(t *testing.T) {
	a := newTestAPI(t)
	var logger bytes.Buffer
	a.server.logger = log.New(&logger, "", 0)
	path := filepath.Join(t.TempDir(), "serve.yaml")
	if err := os.WriteFile(path, []byte("tokens: [\n"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	if err := a.server.ReloadConfig(path); err == nil {
		t.Fatal("invalid config reload should return an error")
	}
	if recorder := a.request(t, http.MethodGet, "/v1/intent", "read-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("old token after invalid reload = %d, want 200", recorder.Code)
	}
	if !strings.Contains(logger.String(), "failed; keeping previous configuration") {
		t.Fatalf("invalid reload was not logged: %s", logger.String())
	}
}

func TestPanelCookieSecureConfig(t *testing.T) {
	cfg := Config{
		Intent: testIntent,
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []Token{{Name: "dashboard", Scope: ScopeRead, Hash: HashToken("read-token")}},
		Panel:  PanelConfig{CookieSecure: true},
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /login = %d: %s", recorder.Code, recorder.Body.String())
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == panelLoginCSRFCookie && !cookie.Secure {
			t.Fatal("panel.cookie_secure must mark the login CSRF cookie Secure")
		}
	}
}

func TestPanelRendersDoNotCountPlansOrPreviewOverview(t *testing.T) {
	a := newTestAPI(t)
	counter := &panelPlanCounter{Driver: a.fake}
	a.server.device = counter
	cookies := loginPanel(t, a, "read-token")

	if page := a.panelRequest(http.MethodGet, "/", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("overview = %d: %s", page.Code, page.Body.String())
	}
	if counter.plans != 0 {
		t.Fatalf("overview called Plan %d times, want 0", counter.plans)
	}
	if page := a.panelRequest(http.MethodGet, "/plan", cookies, nil); page.Code != http.StatusOK {
		t.Fatalf("plan page = %d: %s", page.Code, page.Body.String())
	}
	if counter.plans != 1 {
		t.Fatalf("plan page called Plan %d times, want 1", counter.plans)
	}

	metrics := a.request(t, http.MethodGet, "/metrics", "read-token", nil)
	if metrics.Code != http.StatusOK {
		t.Fatalf("metrics = %d: %s", metrics.Code, metrics.Body.String())
	}
	if strings.Contains(metrics.Body.String(), `simpul_plan_total{`) {
		t.Fatalf("panel renders incremented the plan counter:\n%s", metrics.Body.String())
	}
}
