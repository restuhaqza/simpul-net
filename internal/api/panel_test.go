package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var panelHiddenInput = regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`)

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

func sessionFor(t *testing.T, a testAPI, cookies []*http.Cookie) webSessionResponse {
	t.Helper()
	recorder := a.panelRequest(http.MethodGet, "/v1/session", cookies, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /v1/session = %d: %s", recorder.Code, recorder.Body.String())
	}
	var session webSessionResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &session); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	return session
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
	if redirect.Code != http.StatusSeeOther || redirect.Header().Get("Location") != "/app/" {
		t.Fatalf("root redirect = %d %q, want /app/", redirect.Code, redirect.Header().Get("Location"))
	}

	login := a.panelRequest(http.MethodGet, "/login", nil, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("GET /login = %d: %s", login.Code, login.Body.String())
	}
	body := login.Body.String()
	for _, want := range []string{`<label for="token">API token</label>`, `type="password"`, `name="csrf"`, `name="next"`} {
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
	identity := sessionFor(t, a, cookies)
	if identity.Name != "dashboard" || identity.Scope != ScopeRead || identity.CSRF == "" {
		t.Fatalf("session = %+v", identity)
	}
	if again := a.panelRequest(http.MethodGet, "/login", cookies, nil); again.Code != http.StatusSeeOther || again.Header().Get("Location") != "/" {
		t.Fatalf("login while signed in = %d %q", again.Code, again.Header().Get("Location"))
	}

	tampered := &http.Cookie{Name: panelSessionCookie, Value: session.Value + "x"}
	if recorder := a.panelRequest(http.MethodGet, "/v1/session", []*http.Cookie{tampered}, nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("tampered session = %d, want 401", recorder.Code)
	}

	if bad := a.panelRequest(http.MethodPost, "/logout", cookies, url.Values{"csrf": {"wrong"}}); bad.Code != http.StatusForbidden {
		t.Fatalf("logout with wrong CSRF = %d, want 403", bad.Code)
	}
	logout := a.panelRequest(http.MethodPost, "/logout", cookies, url.Values{"csrf": {identity.CSRF}})
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d %q", logout.Code, logout.Header().Get("Location"))
	}
	if cleared := panelCookie(t, logout, panelSessionCookie); cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout cookie = %+v, want cleared", cleared)
	}
}

func TestReloadConfigSwapsTokensAndRevokesPanelSession(t *testing.T) {
	a := newTestAPI(t)
	cookies := loginPanel(t, a, "read-token")
	if recorder := a.panelRequest(http.MethodGet, "/v1/session", cookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("signed-in session = %d", recorder.Code)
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

	if recorder := a.panelRequest(http.MethodGet, "/v1/session", cookies, nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("old panel session after reload = %d, want 401", recorder.Code)
	}
	newCookies := loginPanel(t, a, "new-read-token")
	if recorder := a.panelRequest(http.MethodGet, "/v1/session", newCookies, nil); recorder.Code != http.StatusOK {
		t.Fatalf("new panel session after reload = %d, want 200", recorder.Code)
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
