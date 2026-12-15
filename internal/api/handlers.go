package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/metrics"
	"github.com/restuhaqza/simpul-net/internal/policy"
	"github.com/restuhaqza/simpul-net/internal/render"
	"github.com/restuhaqza/simpul-net/internal/resolve"
	"github.com/restuhaqza/simpul-net/internal/store"
)

type desiredState struct {
	Intent *intent.Intent
	Config driver.Config
	Groups []resolve.GroupResolution
}

func (s *Server) target() driver.Device { return driver.Device{Name: s.cfg.Device} }

func loadIntentFile(path string) (*intent.Intent, error) {
	in, err := intent.Load(path)
	if err != nil {
		return nil, err
	}
	return in, nil
}

// buildDesired checks the intent and renders it. Problems are returned as
// human-readable strings that never contain a secret value.
func buildDesired(in *intent.Intent) (desiredState, []string) {
	var problems []string
	for _, problem := range intent.Validate(in) {
		problems = append(problems, problem.String())
	}
	for _, problem := range policy.Check(in) {
		problems = append(problems, problem.String())
	}

	resolutions, err := resolve.ResolveGroups(in)
	if err != nil {
		var groupErr *resolve.Error
		if errors.As(err, &groupErr) {
			for _, problem := range groupErr.Problems {
				problems = append(problems, problem.Error())
			}
		} else {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return desiredState{Intent: in}, problems
	}

	config, err := render.Render(in)
	if err != nil {
		return desiredState{Intent: in}, []string{"render: " + err.Error()}
	}
	return desiredState{Intent: in, Config: config, Groups: resolutions}, nil
}

func (s *Server) loadDesired() (desiredState, []string, error) {
	in, err := loadIntentFile(s.cfg.Intent)
	if err != nil {
		return desiredState{}, nil, err
	}
	state, problems := buildDesired(in)
	return state, problems, nil
}

func (s *Server) handleIntent(w http.ResponseWriter, r *http.Request) {
	state, problems, err := s.loadDesired()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the intent")
		return
	}
	if len(problems) > 0 {
		writeProblems(w, http.StatusUnprocessableEntity, "intent is not valid", problems)
		return
	}
	groups := make([]groupJSON, 0, len(state.Groups))
	for _, resolution := range state.Groups {
		groups = append(groups, renderGroup(resolution))
	}
	writeJSON(w, http.StatusOK, intentResponse{
		Path:   s.cfg.Intent,
		Intent: state.Intent,
		Groups: groups,
	})
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request) {
	state, problems, err := s.loadDesired()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the intent")
		return
	}
	if len(problems) > 0 {
		writeProblems(w, http.StatusUnprocessableEntity, "intent is not valid", problems)
		return
	}

	diff, err := s.device.Plan(r.Context(), s.target(), state.Config)
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not plan against the device")
		return
	}
	token := planToken(diff)
	s.plans.remember(token)
	s.metrics.Inc(metrics.PlanTotal, s.cfg.Device)
	writeJSON(w, http.StatusOK, renderPlan(s.cfg.Device, diff, token))
}

func (s *Server) handleGroupMembers(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	state, problems, err := s.loadDesired()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the intent")
		return
	}
	if len(problems) > 0 {
		writeProblems(w, http.StatusUnprocessableEntity, "intent is not valid", problems)
		return
	}
	for _, resolution := range state.Groups {
		if resolution.Group.Name == name {
			writeJSON(w, http.StatusOK, renderGroup(resolution))
			return
		}
	}
	writeError(w, http.StatusNotFound, "group not found")
}

func renderGroup(resolution resolve.GroupResolution) groupJSON {
	group := groupJSON{
		Name:        resolution.Group.Name,
		Owner:       resolution.Group.Owner,
		Selector:    resolution.Group.Selector,
		Description: resolution.Group.Description,
		Members:     make([]prefixJSON, 0, len(resolution.Prefixes)),
	}
	for _, prefix := range resolution.Prefixes {
		group.Members = append(group.Members, prefixJSON{
			Name: prefix.Name,
			CIDR: prefix.CIDR,
			Site: prefix.Site,
			Tags: prefix.Tags,
		})
	}
	return group
}

type driftResponse struct {
	Device           string       `json:"device"`
	Baseline         bool         `json:"baseline"`
	PlanID           string       `json:"plan_id,omitempty"`
	AppliedAt        string       `json:"applied_at,omitempty"`
	Drift            bool         `json:"drift"`
	ConfigMatches    bool         `json:"config_matches"`
	Changes          []changeJSON `json:"changes"`
	Health           []healthJSON `json:"health,omitempty"`
	DaemonDeviations []string     `json:"daemon_deviations,omitempty"`
	HealthError      string       `json:"health_error,omitempty"`
}

func (s *Server) driftSnapshot(ctx context.Context) (driftResponse, string, int) {
	return s.driftSnapshotWith(ctx, nil, nil)
}

// driftSnapshotWith accepts health already read by the caller. A nil health
// asks for a fresh read after the baseline is found, so a no-baseline API drift
// request still avoids touching the daemon.
func (s *Server) driftSnapshotWith(ctx context.Context, health *driver.Health, healthErr error) (driftResponse, string, int) {
	s.metrics.Inc(metrics.DriftTotal, s.cfg.Device)
	s.markDrift()
	applied, found, err := s.store.LastAppliedPlan(ctx, s.cfg.Device)
	if err != nil {
		return driftResponse{}, "could not read the baseline", http.StatusInternalServerError
	}
	if !found {
		return driftResponse{
			Device:   s.cfg.Device,
			Baseline: false,
			Changes:  []changeJSON{},
		}, "", http.StatusOK
	}

	observed, err := s.device.Read(ctx, s.target())
	if err != nil {
		return driftResponse{}, "could not read the device", http.StatusBadGateway
	}
	if health == nil {
		fresh, freshErr := s.device.Health(ctx, s.target())
		health, healthErr = &fresh, freshErr
	}
	if healthErr == nil {
		s.recordHealth(*health)
	}

	// Compare baseline to current state, so before is the plan and after is
	// what the device enforces now.
	diff := driver.Compare(applied.Config, observed)
	var deviations []string
	if healthErr == nil {
		deviations = driver.HealthDeviations(applied.Config, *health)
	}

	response := driftResponse{
		Device:           s.cfg.Device,
		Baseline:         true,
		PlanID:           applied.PlanID,
		AppliedAt:        applied.At.UTC().Format(time.RFC3339),
		ConfigMatches:    diff.Empty(),
		Changes:          renderChanges(diff.Changes),
		Health:           renderHealth(*health),
		DaemonDeviations: deviations,
	}
	if healthErr != nil {
		response.HealthError = healthErr.Error()
	}
	response.Drift = !diff.Empty() || len(deviations) > 0 || healthErr != nil
	return response, "", http.StatusOK
}

func (s *Server) handleDrift(w http.ResponseWriter, r *http.Request) {
	response, message, status := s.driftSnapshot(r.Context())
	if status != http.StatusOK {
		writeError(w, status, message)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleLiveness(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type readinessCheck struct {
	OK       bool     `json:"ok"`
	Error    string   `json:"error,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

type readinessResponse struct {
	Status string                    `json:"status"`
	Checks map[string]readinessCheck `json:"checks"`
}

// readiness checks the store, the intent, and the daemon over vici. A scrape
// of liveness is not enough: a process with a broken socket or an invalid
// intent is not ready to serve.
func (s *Server) readiness(ctx context.Context) (readinessResponse, int) {
	health, healthErr := s.device.Health(ctx, s.target())
	return s.readinessWith(ctx, health, healthErr)
}

func (s *Server) readinessWith(ctx context.Context, health driver.Health, healthErr error) (readinessResponse, int) {
	checks := make(map[string]readinessCheck)
	ready := true

	if err := s.store.DB().PingContext(ctx); err != nil {
		checks["store"] = readinessCheck{Error: err.Error()}
		ready = false
	} else {
		checks["store"] = readinessCheck{OK: true}
	}

	_, problems, err := s.loadDesired()
	switch {
	case err != nil:
		checks["intent"] = readinessCheck{Error: err.Error()}
		ready = false
	case len(problems) > 0:
		checks["intent"] = readinessCheck{Error: "intent is not valid", Problems: problems}
		ready = false
	default:
		checks["intent"] = readinessCheck{OK: true}
	}

	if healthErr != nil {
		checks["vici"] = readinessCheck{Error: healthErr.Error()}
		ready = false
	} else {
		checks["vici"] = readinessCheck{OK: true}
		s.recordHealth(health)
	}

	if !ready {
		return readinessResponse{Status: "not ready", Checks: checks}, http.StatusServiceUnavailable
	}
	return readinessResponse{Status: "ready", Checks: checks}, http.StatusOK
}

func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	response, code := s.readiness(r.Context())
	writeJSON(w, code, response)
}

// handleMetrics exposes Prometheus text. Repair counts come from the audit
// log, because reconcile may run in another process against the same database.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if last, ok := s.lastDriftTime(); ok {
		s.metrics.Set(metrics.LastDriftAge, s.cfg.Device, s.now().Sub(last).Seconds())
	}
	var applies, repairs int64
	if err := s.store.DB().QueryRowContext(r.Context(), `
		SELECT COUNT(*) FROM audit_log WHERE action = 'apply'`).Scan(&applies); err == nil {
		s.metrics.SetCounter(metrics.ApplyTotal, s.cfg.Device, uint64(applies))
	}
	if err := s.store.DB().QueryRowContext(r.Context(), `
		SELECT COUNT(*) FROM audit_log
		WHERE action = 'reconcile' AND result = 'repaired'`).Scan(&repairs); err == nil {
		s.metrics.SetCounter(metrics.RepairTotal, s.cfg.Device, uint64(repairs))
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, s.metrics.Text()) //nolint:errcheck // the client may disconnect
}

func (s *Server) markDrift() {
	s.lastDriftMu.Lock()
	defer s.lastDriftMu.Unlock()
	s.lastDrift[s.cfg.Device] = s.now()
}

func (s *Server) lastDriftTime() (time.Time, bool) {
	s.lastDriftMu.Lock()
	defer s.lastDriftMu.Unlock()
	at, ok := s.lastDrift[s.cfg.Device]
	return at, ok
}

func (s *Server) recordHealth(health driver.Health) {
	loaded := 0
	for _, connection := range health.Connections {
		if connection.Loaded {
			loaded++
		}
	}
	s.metrics.Set(metrics.LoadedConnections, s.cfg.Device, float64(loaded))
}

type applyRequest struct {
	PlanID string `json:"plan_id"`
	Reason string `json:"reason"`
}

type applyResponse struct {
	PlanID  string `json:"plan_id"`
	Result  string `json:"result"`
	Summary string `json:"summary"`
	AuditID int64  `json:"audit_id"`
}

type failedApplyResponse struct {
	Error   string `json:"error"`
	Result  string `json:"result"`
	AuditID int64  `json:"audit_id,omitempty"`
}

// applyOutcome carries the result of an apply in a form both the JSON API and
// the HTML panel can render.
type applyOutcome struct {
	Status   int
	PlanID   string
	Result   string
	Summary  string
	Error    string
	AuditID  int64
	Problems []string
}

// performApply is the shared apply path: plan validation, device apply, audit,
// and baseline. Callers do authentication and request decoding themselves.
func (s *Server) performApply(ctx context.Context, planID, reason, actor string) applyOutcome {
	if !s.plans.known(planID) {
		return applyOutcome{Status: http.StatusNotFound, Error: "unknown plan"}
	}

	// One apply at a time: plan, write, audit, and baseline must not
	// interleave with another request for the same device.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	defer s.invalidatePreviewPlan()

	state, problems, err := s.loadDesired()
	if err != nil {
		return applyOutcome{Status: http.StatusInternalServerError, Error: "could not read the intent"}
	}
	if len(problems) > 0 {
		return applyOutcome{Status: http.StatusUnprocessableEntity, Error: "intent is not valid", Problems: problems}
	}

	diff, err := s.device.Plan(ctx, s.target(), state.Config)
	if err != nil {
		return applyOutcome{Status: http.StatusBadGateway, Error: "could not plan against the device"}
	}
	if planToken(diff) != planID {
		return applyOutcome{Status: http.StatusConflict, Error: "plan is stale; request a new plan"}
	}

	applyStarted := s.now()
	applyErr := s.device.Apply(ctx, s.target(), diff, driver.ApplyOpts{Reason: reason})
	s.metrics.Observe(metrics.ApplyDuration, s.cfg.Device, s.now().Sub(applyStarted).Seconds())
	result := "applied"
	if diff.Empty() {
		result = "noop"
	}
	if applyErr != nil {
		result = "failed: " + applyErr.Error()
	}

	auditID, auditErr := s.store.RecordAudit(ctx, store.AuditRecord{
		At:      s.now(),
		Actor:   actor,
		Action:  "apply",
		Object:  s.cfg.Intent,
		PlanID:  planID,
		Summary: diff.Summary(),
		Reason:  reason,
		Result:  result,
	})

	var baselineErr error
	if applyErr == nil {
		baselineErr = s.store.RecordAppliedPlan(ctx, store.AppliedPlan{
			Device:            s.cfg.Device,
			ConfigPath:        s.cfg.SwanctlConfig,
			PlanID:            planID,
			At:                s.now(),
			Config:            diff.Want(),
			SecretFingerprint: diff.SecretFingerprint,
		})
	}

	if applyErr != nil {
		return applyOutcome{
			Status:  http.StatusInternalServerError,
			Result:  "failed",
			Error:   "apply failed",
			AuditID: auditID,
		}
	}
	if auditErr != nil {
		return applyOutcome{
			Status: http.StatusInternalServerError,
			Result: result,
			Error:  "config applied but the audit entry failed",
		}
	}
	if baselineErr != nil {
		return applyOutcome{
			Status:  http.StatusInternalServerError,
			Result:  result,
			Error:   "config applied but the baseline failed",
			AuditID: auditID,
		}
	}
	return applyOutcome{
		Status:  http.StatusOK,
		PlanID:  planID,
		Result:  result,
		Summary: diff.Summary(),
		AuditID: auditID,
	}
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var request applyRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(request.PlanID) == "" {
		writeError(w, http.StatusBadRequest, "plan_id is required")
		return
	}
	reason := strings.TrimSpace(request.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
		return
	}

	outcome := s.performApply(r.Context(), request.PlanID, reason, id.Name)
	switch outcome.Status {
	case http.StatusOK:
		writeJSON(w, http.StatusOK, applyResponse{
			PlanID:  outcome.PlanID,
			Result:  outcome.Result,
			Summary: outcome.Summary,
			AuditID: outcome.AuditID,
		})
	case http.StatusUnprocessableEntity:
		writeProblems(w, outcome.Status, outcome.Error, outcome.Problems)
	default:
		writeJSON(w, outcome.Status, failedApplyResponse{
			Error:   outcome.Error,
			Result:  outcome.Result,
			AuditID: outcome.AuditID,
		})
	}
}
