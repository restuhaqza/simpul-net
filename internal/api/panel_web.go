package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

// webSessionResponse is the minimum identity the SPA needs from the HttpOnly
// session cookie. The cookie carries the session; this response only exposes
// the display name, scope, and per-session CSRF token.
type webSessionResponse struct {
	Name  string `json:"name"`
	Scope string `json:"scope"`
	CSRF  string `json:"csrf"`
}

// webOverviewResponse is the Overview screen's read model. It combines the
// readiness, loaded connection set, drift report, and pending plan that the
// existing handlers already compute, without exposing secret values.
type webOverviewResponse struct {
	Device      string            `json:"device"`
	Readiness   readinessResponse `json:"readiness"`
	Ready       bool              `json:"ready"`
	Loaded      int               `json:"loaded"`
	Total       int               `json:"total"`
	Tunnels     []tunnelRow       `json:"tunnels"`
	HealthError string            `json:"health_error,omitempty"`
	IntentError string            `json:"intent_error,omitempty"`
	Drift       driftResponse     `json:"drift"`
	DriftError  string            `json:"drift_error,omitempty"`
	DriftCount  int               `json:"drift_count"`
	Plan        planResponse      `json:"plan"`
	PlanError   string            `json:"plan_error,omitempty"`
}

const previewPlanTTL = 5 * time.Second

func writePanelJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, value)
}

// previewPlan briefly caches the pending plan for Overview. The Plan screen
// asks for a fresh calculation, and an apply invalidates the cache.
func (s *Server) previewPlan(ctx context.Context, want driver.Config, refresh bool) (planResponse, string) {
	s.previewMu.Lock()
	defer s.previewMu.Unlock()

	if !refresh && !s.previewAt.IsZero() && s.now().Sub(s.previewAt) < previewPlanTTL {
		return s.previewCache, s.previewErr
	}
	diff, err := s.device.Plan(ctx, s.target(), want)
	if err != nil {
		plan := planResponse{Device: s.cfg.Device}
		s.previewAt = s.now()
		s.previewCache = plan
		s.previewErr = "could not plan against the device"
		return plan, s.previewErr
	}
	token := planToken(diff)
	s.plans.remember(token)
	plan := renderPlan(s.cfg.Device, diff, token)
	s.previewAt = s.now()
	s.previewCache = plan
	s.previewErr = ""
	return plan, ""
}

func (s *Server) invalidatePreviewPlan() {
	s.previewMu.Lock()
	defer s.previewMu.Unlock()
	s.previewAt = time.Time{}
	s.previewCache = planResponse{}
	s.previewErr = ""
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) requireWebSession(w http.ResponseWriter, r *http.Request) (panelSession, bool) {
	session, ok := s.readPanelSession(r)
	if !ok {
		s.clearPanelSession(w, r)
		writePanelJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return panelSession{}, false
	}
	return session, true
}

func (s *Server) handleWebSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireWebSession(w, r)
	if !ok {
		return
	}
	writePanelJSON(w, http.StatusOK, webSessionResponse{
		Name:  session.Name,
		Scope: session.Scope,
		CSRF:  session.CSRF,
	})
}

func (s *Server) handleWebOverview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.readPanelSession(r); !ok {
		s.clearPanelSession(w, r)
		writePanelJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
		return
	}

	ctx := r.Context()
	health, healthErr := s.device.Health(ctx, s.target())
	readiness, readyStatus := s.readinessWith(ctx, health, healthErr)
	drift, driftMessage, _ := s.driftSnapshotWith(ctx, &health, healthErr)

	response := webOverviewResponse{
		Device:      s.cfg.Device,
		Readiness:   readiness,
		Ready:       readyStatus == http.StatusOK,
		Tunnels:     []tunnelRow{},
		HealthError: errorString(healthErr),
		Drift:       drift,
		DriftError:  driftMessage,
	}
	response.Drift.Device = s.cfg.Device
	if response.Drift.Changes == nil {
		response.Drift.Changes = []changeJSON{}
	}

	state, problems, stateErr := s.loadDesired()
	switch {
	case stateErr != nil:
		response.IntentError = "could not read the intent"
	case len(problems) > 0:
		response.IntentError = strings.Join(problems, "; ")
	}
	response.Tunnels = panelTunnelRows(state.Config.Connections, health, healthErr)
	response.Total = len(state.Config.Connections)
	for _, tunnel := range response.Tunnels {
		if tunnel.Loaded {
			response.Loaded++
		}
	}
	if driftMessage == "" {
		response.DriftCount = len(response.Drift.Changes) + len(response.Drift.DaemonDeviations)
	}

	response.Plan = planResponse{Device: s.cfg.Device, Changes: []changeJSON{}}
	if response.IntentError == "" {
		refresh := r.URL.Query().Get("refresh") == "1"
		response.Plan, response.PlanError = s.previewPlan(ctx, state.Config, refresh)
	}

	writePanelJSON(w, http.StatusOK, response)
}
