package api

import (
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

func (s *Server) handleDrift(w http.ResponseWriter, r *http.Request) {
	s.metrics.Inc(metrics.DriftTotal, s.cfg.Device)
	s.markDrift()
	applied, found, err := s.store.LastAppliedPlan(r.Context(), s.cfg.Device)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the baseline")
		return
	}
	if !found {
		writeJSON(w, http.StatusOK, driftResponse{
			Device:   s.cfg.Device,
			Baseline: false,
			Changes:  []changeJSON{},
		})
		return
	}

	observed, err := s.device.Read(r.Context(), s.target())
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not read the device")
		return
	}
	health, healthErr := s.device.Health(r.Context(), s.target())
	if healthErr == nil {
		s.recordHealth(health)
	}

	// Compare baseline to current state, so before is the plan and after is
	// what the device enforces now.
	diff := driver.Compare(applied.Config, observed)
	var deviations []string
	if healthErr == nil {
		deviations = driver.HealthDeviations(applied.Config, health)
	}

	response := driftResponse{
		Device:           s.cfg.Device,
		Baseline:         true,
		PlanID:           applied.PlanID,
		AppliedAt:        applied.At.UTC().Format(time.RFC3339),
		ConfigMatches:    diff.Empty(),
		Changes:          renderChanges(diff.Changes),
		Health:           renderHealth(health),
		DaemonDeviations: deviations,
	}
	if healthErr != nil {
		response.HealthError = healthErr.Error()
	}
	response.Drift = !diff.Empty() || len(deviations) > 0 || healthErr != nil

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

// handleReadiness checks the store, the intent, and the daemon over vici. A
// scrape of liveness is not enough: a process with a broken socket or an
// invalid intent is not ready to serve.
func (s *Server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	checks := make(map[string]readinessCheck)
	ready := true

	if err := s.store.DB().PingContext(r.Context()); err != nil {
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

	health, healthErr := s.device.Health(r.Context(), s.target())
	if healthErr != nil {
		checks["vici"] = readinessCheck{Error: healthErr.Error()}
		ready = false
	} else {
		checks["vici"] = readinessCheck{OK: true}
		s.recordHealth(health)
	}

	status := "ready"
	code := http.StatusOK
	if !ready {
		status = "not ready"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, readinessResponse{Status: status, Checks: checks})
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
	if !s.plans.known(request.PlanID) {
		writeError(w, http.StatusNotFound, "unknown plan")
		return
	}

	// One apply at a time: plan, write, audit, and baseline must not
	// interleave with another request for the same device.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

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
	if planToken(diff) != request.PlanID {
		writeError(w, http.StatusConflict, "plan is stale; request a new plan")
		return
	}

	applyStarted := s.now()
	applyErr := s.device.Apply(r.Context(), s.target(), diff, driver.ApplyOpts{Reason: reason})
	s.metrics.Observe(metrics.ApplyDuration, s.cfg.Device, s.now().Sub(applyStarted).Seconds())
	result := "applied"
	if diff.Empty() {
		result = "noop"
	}
	if applyErr != nil {
		result = "failed: " + applyErr.Error()
	}

	auditID, auditErr := s.store.RecordAudit(r.Context(), store.AuditRecord{
		At:      s.now(),
		Actor:   id.Name,
		Action:  "apply",
		Object:  s.cfg.Intent,
		PlanID:  request.PlanID,
		Summary: diff.Summary(),
		Reason:  reason,
		Result:  result,
	})

	var baselineErr error
	if applyErr == nil {
		baselineErr = s.store.RecordAppliedPlan(r.Context(), store.AppliedPlan{
			Device:            s.cfg.Device,
			ConfigPath:        s.cfg.SwanctlConfig,
			PlanID:            request.PlanID,
			At:                s.now(),
			Config:            diff.Want(),
			SecretFingerprint: diff.SecretFingerprint,
		})
	}

	if applyErr != nil {
		// The audit row keeps the driver's error; the response stays generic
		// so a device message cannot leak credential material.
		writeJSON(w, http.StatusInternalServerError, failedApplyResponse{
			Error:   "apply failed",
			Result:  "failed",
			AuditID: auditID,
		})
		return
	}
	if auditErr != nil {
		writeJSON(w, http.StatusInternalServerError, failedApplyResponse{
			Error:  "config applied but the audit entry failed",
			Result: result,
		})
		return
	}
	if baselineErr != nil {
		writeJSON(w, http.StatusInternalServerError, failedApplyResponse{
			Error:   "config applied but the baseline failed",
			Result:  result,
			AuditID: auditID,
		})
		return
	}

	writeJSON(w, http.StatusOK, applyResponse{
		PlanID:  request.PlanID,
		Result:  result,
		Summary: diff.Summary(),
		AuditID: auditID,
	})
}
