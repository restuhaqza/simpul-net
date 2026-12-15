package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/store"
)

const testIntent = "../../testdata/intent.yaml"

type testAPI struct {
	server *Server
	fake   *driver.Fake
	config Config
}

func newTestAPI(t *testing.T) testAPI {
	t.Helper()
	t.Setenv("SIMPUL_PSK_HQ_BRANCH", "test-primary-secret")
	t.Setenv("SIMPUL_PSK_HQ_BACKUP", "test-backup-secret")

	cfg := Config{
		Intent: testIntent,
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []Token{
			{Name: "dashboard", Scope: ScopeRead, Hash: HashToken("read-token")},
			{Name: "ci-apply", Scope: ScopeApply, Hash: HashToken("apply-token")},
			{Name: "expired", Scope: ScopeApply, Hash: HashToken("expired-token"), ExpiresAt: time.Now().Add(-time.Hour)},
		},
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	fake := driver.NewFake(driver.Config{})
	server.device = fake
	t.Cleanup(func() { server.Close() })
	return testAPI{server: server, fake: fake, config: cfg}
}

func (a testAPI) request(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else if raw, ok := body.([]byte); ok {
		reader = bytes.NewReader(raw)
	} else {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request := httptest.NewRequest(method, path, reader)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func decode(t *testing.T, recorder *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(recorder.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response %d %q: %v", recorder.Code, recorder.Body.String(), err)
	}
}

func TestAuthorizationMatrix(t *testing.T) {
	a := newTestAPI(t)

	unauthorized := []*httptest.ResponseRecorder{
		a.request(t, http.MethodGet, "/v1/intent", "", nil),
		a.request(t, http.MethodGet, "/v1/intent", "unknown-token", nil),
		a.request(t, http.MethodGet, "/v1/intent", "expired-token", nil),
	}
	for _, recorder := range unauthorized {
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401: %s", recorder.Code, recorder.Body.String())
		}
	}
	if unauthorized[0].Body.String() != unauthorized[1].Body.String() ||
		unauthorized[0].Body.String() != unauthorized[2].Body.String() {
		t.Fatalf("401 responses must not reveal whether a token exists:\nmissing: %s\nunknown: %s\nexpired: %s",
			unauthorized[0].Body.String(), unauthorized[1].Body.String(), unauthorized[2].Body.String())
	}

	if recorder := a.request(t, http.MethodGet, "/v1/intent", "read-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("read token on intent = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if recorder := a.request(t, http.MethodPost, "/v1/plan", "apply-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("apply token on plan = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	// A read token may never apply, even if the request is otherwise valid.
	recorder := a.request(t, http.MethodPost, "/v1/apply", "read-token", applyRequest{PlanID: "anything", Reason: "nope"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("read token on apply = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if applied := a.fake.Applied(); len(applied) != 0 {
		t.Fatalf("a read token must not write to the device, applied %d diffs", len(applied))
	}

	// With mTLS enabled, apply without a verified client certificate is
	// refused even for an apply token.
	a.server.cfg.MTLS.Enabled = true
	recorder = a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: "anything", Reason: "nope"})
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("apply without client certificate = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	a.server.cfg.MTLS.Enabled = false
}

func TestApplyValidation(t *testing.T) {
	a := newTestAPI(t)

	recorder := a.request(t, http.MethodPost, "/v1/apply", "apply-token", map[string]string{"reason": "missing plan"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing plan_id = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}

	recorder = a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: "0123456789abcdef"})
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing reason = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}

	recorder = a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: "does-not-exist", Reason: "unknown plan"})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown plan = %d, want 404: %s", recorder.Code, recorder.Body.String())
	}

	planned := a.request(t, http.MethodPost, "/v1/plan", "read-token", nil)
	if planned.Code != http.StatusOK {
		t.Fatalf("plan = %d: %s", planned.Code, planned.Body.String())
	}
	var plan planResponse
	decode(t, planned, &plan)
	if plan.PlanID == "" || len(plan.Changes) == 0 {
		t.Fatalf("plan should carry an id and changes: %+v", plan)
	}

	// Move the device after the plan was issued. The same plan id is now
	// stale and must be refused with a conflict.
	other := driver.Config{Connections: []driver.Connection{{Name: "other"}}}
	diff, err := a.fake.Plan(context.Background(), driver.Device{Name: "hq-fw"}, other)
	if err != nil {
		t.Fatalf("plan other: %v", err)
	}
	if err := a.fake.Apply(context.Background(), driver.Device{Name: "hq-fw"}, diff, driver.ApplyOpts{}); err != nil {
		t.Fatalf("apply other: %v", err)
	}
	recorder = a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: plan.PlanID, Reason: "stale plan"})
	if recorder.Code != http.StatusConflict {
		t.Fatalf("stale plan = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}

	// None of the rejected requests wrote an audit row.
	var count int
	if err := a.server.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&count); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if count != 0 {
		t.Fatalf("rejected applies must not audit, got %d rows", count)
	}
}

func TestApplyAuditsTokenIdentityAndBaseline(t *testing.T) {
	a := newTestAPI(t)

	planned := a.request(t, http.MethodPost, "/v1/plan", "read-token", nil)
	var plan planResponse
	decode(t, planned, &plan)

	recorder := a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{
		PlanID: plan.PlanID,
		Reason: "roll out reviewed plan",
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", recorder.Code, recorder.Body.String())
	}
	var applied applyResponse
	decode(t, recorder, &applied)
	if applied.Result != "applied" || applied.PlanID != plan.PlanID || applied.AuditID == 0 {
		t.Fatalf("unexpected apply response: %+v", applied)
	}
	if strings.Contains(recorder.Body.String(), "test-primary-secret") ||
		strings.Contains(recorder.Body.String(), "test-backup-secret") {
		t.Fatalf("apply response leaked a secret value: %s", recorder.Body.String())
	}

	var actor, planID, reason, result string
	if err := a.server.store.DB().QueryRow(`
		SELECT actor, plan_id, reason, result FROM audit_log ORDER BY id DESC LIMIT 1`).
		Scan(&actor, &planID, &reason, &result); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if actor != "ci-apply" {
		t.Fatalf("audit actor = %q, want the apply token name", actor)
	}
	if planID != plan.PlanID || reason != "roll out reviewed plan" || result != "applied" {
		t.Fatalf("audit row = plan %q reason %q result %q", planID, reason, result)
	}
	t.Logf("API audit row: actor=%s plan_id=%s reason=%q result=%s", actor, planID, reason, result)

	baseline, found, err := a.server.store.LastAppliedPlan(context.Background(), "hq-fw")
	if err != nil || !found {
		t.Fatalf("baseline: found=%v err=%v", found, err)
	}
	if baseline.PlanID != plan.PlanID {
		t.Fatalf("baseline plan id = %q, want %q", baseline.PlanID, plan.PlanID)
	}
	if len(baseline.Config.Connections) != 2 {
		t.Fatalf("baseline config has %d connections, want 2", len(baseline.Config.Connections))
	}

	// The device now matches the plan, so a fresh plan is empty and applying
	// it is a noop.
	fresh := a.request(t, http.MethodPost, "/v1/plan", "read-token", nil)
	var next planResponse
	decode(t, fresh, &next)
	if next.Summary != "no changes" {
		t.Fatalf("fresh plan after apply = %q, want no changes", next.Summary)
	}
	noop := a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: next.PlanID, Reason: "confirm"})
	if noop.Code != http.StatusOK {
		t.Fatalf("noop apply = %d: %s", noop.Code, noop.Body.String())
	}
	var noopResult applyResponse
	decode(t, noop, &noopResult)
	if noopResult.Result != "noop" {
		t.Fatalf("noop result = %q", noopResult.Result)
	}
}

func TestResponsesNeverContainSecretValues(t *testing.T) {
	a := newTestAPI(t)
	t.Setenv("SIMPUL_PSK_HQ_BRANCH", "super-secret-psk-value")

	responses := []*httptest.ResponseRecorder{
		a.request(t, http.MethodGet, "/v1/intent", "read-token", nil),
		a.request(t, http.MethodPost, "/v1/plan", "read-token", nil),
		a.request(t, http.MethodGet, "/v1/drift", "read-token", nil),
		a.request(t, http.MethodGet, "/v1/groups/hq-prod/members", "read-token", nil),
	}
	for _, recorder := range responses {
		if strings.Contains(recorder.Body.String(), "super-secret-psk-value") {
			t.Fatalf("response leaked the secret value: %s", recorder.Body.String())
		}
	}
}

func TestPlanResponseUsesShortSecretHashes(t *testing.T) {
	t.Setenv("SIMPUL_PSK_HQ_BRANCH", "primary-hash-test")
	t.Setenv("SIMPUL_PSK_HQ_BACKUP", "backup-hash-test")

	dir := t.TempDir()
	cfg := Config{
		Intent:        testIntent,
		Device:        "hq-fw",
		SwanctlConfig: filepath.Join(dir, "swanctl.conf"),
		DB:            filepath.Join(dir, "simpul.db"),
		Tokens:        []Token{{Name: "reader", Scope: ScopeRead, Hash: HashToken("read-token")}},
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { server.Close() })

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/plan", nil)
	request.Header.Set("Authorization", "Bearer read-token")
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("plan = %d: %s", recorder.Code, recorder.Body.String())
	}
	var plan planResponse
	decode(t, recorder, &plan)
	if len(plan.SecretHashes) != 2 {
		t.Fatalf("secret_hashes = %v, want two entries", plan.SecretHashes)
	}
	for name, hash := range plan.SecretHashes {
		if len(hash) != 12 {
			t.Fatalf("secret hash for %s = %q, want 12 characters", name, hash)
		}
	}
	if strings.Contains(recorder.Body.String(), "primary-hash-test") {
		t.Fatal("plan response leaked a secret value")
	}
}

func TestConfigRejectsPlaintextToken(t *testing.T) {
	cfg := Config{
		Intent: "intent.yaml",
		Tokens: []Token{{Name: "bad", Scope: ScopeRead, Hash: "plaintext-token"}},
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err == nil {
		t.Fatal("a plaintext token hash must be rejected")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	a := newTestAPI(t)

	planned := a.request(t, http.MethodPost, "/v1/plan", "read-token", nil)
	var plan planResponse
	decode(t, planned, &plan)
	if recorder := a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{
		PlanID: plan.PlanID,
		Reason: "metrics seed",
	}); recorder.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", recorder.Code, recorder.Body.String())
	}
	if recorder := a.request(t, http.MethodGet, "/v1/drift", "read-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("drift = %d: %s", recorder.Code, recorder.Body.String())
	}

	// A repair recorded by reconcile in the same database appears even
	// though reconcile is a different process.
	if _, err := a.server.store.RecordAudit(context.Background(), store.AuditRecord{
		At:     time.Now(),
		Actor:  "reconciler",
		Action: "reconcile",
		Result: "repaired",
	}); err != nil {
		t.Fatalf("record repair audit: %v", err)
	}

	recorder := a.request(t, http.MethodGet, "/metrics", "read-token", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics = %d: %s", recorder.Code, recorder.Body.String())
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/plain") {
		t.Fatalf("metrics content type = %q", contentType)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		`simpul_plan_total{device="hq-fw"} 1`,
		`simpul_apply_total{device="hq-fw"} 1`,
		`simpul_drift_total{device="hq-fw"} 1`,
		`simpul_repair_total{device="hq-fw"} 1`,
		`simpul_apply_duration_seconds_count{device="hq-fw"} 1`,
		`simpul_loaded_connections{device="hq-fw"} 2`,
		`simpul_last_drift_age_seconds{device="hq-fw"}`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "test-primary-secret") || strings.Contains(body, "test-backup-secret") {
		t.Fatalf("metrics output leaked a secret value:\n%s", body)
	}

	if recorder := a.request(t, http.MethodGet, "/metrics", "", nil); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("metrics without token = %d, want 401", recorder.Code)
	}
}

func TestReadinessChecksVici(t *testing.T) {
	a := newTestAPI(t)

	recorder := a.request(t, http.MethodGet, "/readyz", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("readiness = %d: %s", recorder.Code, recorder.Body.String())
	}
	var ready readinessResponse
	decode(t, recorder, &ready)
	for _, name := range []string{"store", "intent", "vici"} {
		if check, ok := ready.Checks[name]; !ok || !check.OK {
			t.Fatalf("readiness check %s = %+v", name, check)
		}
	}

	a.fake.FailWith(errors.New("vici socket unavailable"))
	recorder = a.request(t, http.MethodGet, "/readyz", "", nil)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("readiness with broken vici = %d, want 503: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "vici socket unavailable") {
		t.Fatalf("readiness should explain the vici failure: %s", recorder.Body.String())
	}
}

func TestHealthEndpoints(t *testing.T) {
	a := newTestAPI(t)
	if recorder := a.request(t, http.MethodGet, "/healthz", "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("liveness = %d", recorder.Code)
	}
	if recorder := a.request(t, http.MethodGet, "/readyz", "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("readiness = %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestDriftWithoutBaseline(t *testing.T) {
	a := newTestAPI(t)
	recorder := a.request(t, http.MethodGet, "/v1/drift", "read-token", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("drift = %d: %s", recorder.Code, recorder.Body.String())
	}
	var drift driftResponse
	decode(t, recorder, &drift)
	if drift.Baseline || drift.Drift {
		t.Fatalf("drift without a baseline = %+v", drift)
	}
}

func TestDriftAfterApplyIsClean(t *testing.T) {
	a := newTestAPI(t)
	planned := a.request(t, http.MethodPost, "/v1/plan", "read-token", nil)
	var plan planResponse
	decode(t, planned, &plan)
	if recorder := a.request(t, http.MethodPost, "/v1/apply", "apply-token", applyRequest{PlanID: plan.PlanID, Reason: "seed"}); recorder.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", recorder.Code, recorder.Body.String())
	}
	recorder := a.request(t, http.MethodGet, "/v1/drift", "read-token", nil)
	var drift driftResponse
	decode(t, recorder, &drift)
	if !drift.Baseline || drift.Drift || !drift.ConfigMatches {
		t.Fatalf("drift after apply = %+v", drift)
	}
}

func TestWebhookSignatureAndCommitPlan(t *testing.T) {
	secret := "webhook-test-secret"
	repo, sha := testRepo(t)
	cfg := Config{
		Intent: filepath.Join(t.TempDir(), "missing.yaml"),
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []Token{{Name: "reader", Scope: ScopeRead, Hash: HashToken("read-token")}},
		Webhook: WebhookConfig{
			Secret:       secret,
			Repo:         repo,
			IntentInRepo: "intent.yaml",
		},
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	server.device = driver.NewFake(driver.Config{})

	body, err := json.Marshal(map[string]any{
		"action": "opened",
		"number": 7,
		"pull_request": map[string]any{
			"head": map[string]any{"sha": sha, "ref": "feature/api"},
		},
		"repository": map[string]any{"full_name": "restuhaqza/simpul-net"},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	send := func(event, signature string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/v1/webhooks/github", bytes.NewReader(body))
		request.Header.Set("X-GitHub-Event", event)
		request.Header.Set("X-Hub-Signature-256", signature)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		return recorder
	}

	if recorder := send("pull_request", "sha256=deadbeef"); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
	signature := signWebhook(body, secret)
	if recorder := send("issues", signature); recorder.Code != http.StatusAccepted {
		t.Fatalf("non-PR event = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	recorder := send("pull_request", signature)
	if recorder.Code != http.StatusOK {
		t.Fatalf("webhook = %d: %s", recorder.Code, recorder.Body.String())
	}
	var response webhookResponse
	decode(t, recorder, &response)
	if response.Status != "planned" || response.Commit != sha || response.PullRequest != 7 {
		t.Fatalf("unexpected webhook response: %+v", response)
	}
	if response.Plan.PlanID == "" || len(response.Plan.Changes) == 0 {
		t.Fatalf("webhook plan should carry an id and changes: %+v", response.Plan)
	}
	if !strings.Contains(recorder.Body.String(), "add connection hq-branch-primary") {
		t.Fatalf("webhook plan should describe the PR commit intent: %s", recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "test-primary-secret") {
		t.Fatal("webhook response leaked a secret value")
	}
}

func testRepo(t *testing.T) (string, string) {
	t.Helper()
	repo := t.TempDir()
	data, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatalf("read intent: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "intent.yaml"), data, 0o644); err != nil {
		t.Fatalf("write repo intent: %v", err)
	}
	runGit(t, repo, "init", "-q")
	runGit(t, repo, "add", "intent.yaml")
	runGit(t, repo, "-c", "user.name=Simpul Test", "-c", "user.email=test@example.invalid",
		"commit", "-q", "-m", "intent")
	sha := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))
	return repo, sha
}

func runGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", repo}, args...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func signWebhook(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestLoadConfigParsesTokenHashAndExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.yaml")
	content := `
listen: "127.0.0.1:0"
intent: intent.yaml
device: hq-fw
panel:
  cookie_secure: true
tokens:
  - name: reader
    scope: read
    hash: ` + HashToken("read-token") + `
    expires_at: 2027-01-02T03:04:05Z
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(cfg.Tokens) != 1 || cfg.Tokens[0].Name != "reader" {
		t.Fatalf("tokens = %+v", cfg.Tokens)
	}
	if !cfg.Panel.CookieSecure {
		t.Fatal("panel.cookie_secure did not load")
	}
	want := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	if !cfg.Tokens[0].ExpiresAt.Equal(want) {
		t.Fatalf("expires_at = %v, want %v", cfg.Tokens[0].ExpiresAt, want)
	}
}

func TestRateLimitIsPerTokenAndReturnsRetryAfter(t *testing.T) {
	cfg := Config{
		Intent: testIntent,
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []Token{
			{Name: "reader", Scope: ScopeRead, Hash: HashToken("read-token")},
			{Name: "writer", Scope: ScopeApply, Hash: HashToken("apply-token")},
		},
		RateLimit: RateLimitConfig{RequestsPerSecond: 1, Burst: 2},
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	fake := driver.NewFake(driver.Config{})
	server.device = fake
	fixed := time.Now()
	server.now = func() time.Time { return fixed }
	a := testAPI{server: server, fake: fake, config: cfg}

	for i := 0; i < 2; i++ {
		if recorder := a.request(t, http.MethodGet, "/v1/intent", "read-token", nil); recorder.Code != http.StatusOK {
			t.Fatalf("request %d = %d: %s", i, recorder.Code, recorder.Body.String())
		}
	}
	recorder := a.request(t, http.MethodGet, "/v1/intent", "read-token", nil)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("third request = %d, want 429: %s", recorder.Code, recorder.Body.String())
	}
	if retry := recorder.Header().Get("Retry-After"); retry == "" {
		t.Fatal("429 should carry Retry-After")
	}
	if strings.Contains(recorder.Body.String(), "read-token") {
		t.Fatalf("rate-limit response leaked the token: %s", recorder.Body.String())
	}

	// A different token has its own bucket.
	if recorder := a.request(t, http.MethodGet, "/v1/intent", "apply-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("apply token = %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestRotateTokenRejectsOldTokenIdentically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serve.yaml")
	cfg := Config{
		Intent: testIntent,
		Device: "hq-fw",
		DB:     filepath.Join(t.TempDir(), "simpul.db"),
		Tokens: []Token{{Name: "reader", Scope: ScopeRead, Hash: HashToken("old-token")}},
	}
	if err := WriteConfig(path, cfg); err != nil {
		t.Fatalf("WriteConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %o, want 600", info.Mode().Perm())
	}

	old, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	oldServer, err := New(old)
	if err != nil {
		t.Fatalf("New old: %v", err)
	}
	oldAPI := testAPI{server: oldServer, fake: driver.NewFake(driver.Config{}), config: old}
	oldServer.device = oldAPI.fake
	if recorder := oldAPI.request(t, http.MethodGet, "/v1/intent", "old-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("old token before rotation = %d: %s", recorder.Code, recorder.Body.String())
	}
	oldServer.Close()

	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	rotated, err := RotateToken(old, "reader", "new-token", expires)
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if err := WriteConfig(path, rotated); err != nil {
		t.Fatalf("WriteConfig rotated: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rotated config: %v", err)
	}
	if bytes.Contains(data, []byte("new-token")) {
		t.Fatal("rotated config contains the plaintext token")
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig rotated: %v", err)
	}
	if loaded.Tokens[0].Hash != HashToken("new-token") {
		t.Fatalf("config did not store the new digest: %+v", loaded.Tokens[0])
	}
	if !loaded.Tokens[0].ExpiresAt.Equal(expires) {
		t.Fatalf("expiry = %v, want %v", loaded.Tokens[0].ExpiresAt, expires)
	}

	newServer, err := New(loaded)
	if err != nil {
		t.Fatalf("New rotated: %v", err)
	}
	t.Cleanup(func() { newServer.Close() })
	newAPI := testAPI{server: newServer, fake: driver.NewFake(driver.Config{}), config: loaded}
	newServer.device = newAPI.fake

	oldResponse := newAPI.request(t, http.MethodGet, "/v1/intent", "old-token", nil)
	unknownResponse := newAPI.request(t, http.MethodGet, "/v1/intent", "never-issued", nil)
	if oldResponse.Code != http.StatusUnauthorized || unknownResponse.Code != http.StatusUnauthorized {
		t.Fatalf("old = %d, unknown = %d, want 401 both", oldResponse.Code, unknownResponse.Code)
	}
	if oldResponse.Body.String() != unknownResponse.Body.String() {
		t.Fatalf("old and unknown 401 bodies differ:\nold: %s\nunknown: %s",
			oldResponse.Body.String(), unknownResponse.Body.String())
	}
	if recorder := newAPI.request(t, http.MethodGet, "/v1/intent", "new-token", nil); recorder.Code != http.StatusOK {
		t.Fatalf("new token = %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestRateLimitDefaultsAndValidation(t *testing.T) {
	base := Config{
		Intent: "intent.yaml",
		Tokens: []Token{{Name: "reader", Scope: ScopeRead, Hash: HashToken("read-token")}},
	}
	cfg := base.withDefaults()
	if cfg.RateLimit.RequestsPerSecond != 10 || cfg.RateLimit.Burst != 20 {
		t.Fatalf("rate limit defaults = %+v", cfg.RateLimit)
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("default rate limit should validate: %v", err)
	}

	broken := base
	broken.RateLimit = RateLimitConfig{RequestsPerSecond: 0, Burst: 2}
	if err := broken.withDefaults().validate(); err == nil {
		t.Fatal("a partial rate limit must be rejected")
	}

	disabled := base
	disabled.RateLimit = RateLimitConfig{Disabled: true}
	if err := disabled.withDefaults().validate(); err != nil {
		t.Fatalf("disabled rate limit should validate: %v", err)
	}
}
