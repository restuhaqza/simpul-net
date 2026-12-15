package api

import (
	"net/http"
	"strings"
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

func writePanelJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, value)
}

func (s *Server) handleWebSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.readPanelSession(r)
	if !ok {
		s.clearPanelSession(w, r)
		writePanelJSON(w, http.StatusUnauthorized, errorResponse{Error: "unauthorized"})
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
		diff, planErr := s.device.Plan(ctx, s.target(), state.Config)
		if planErr != nil {
			response.PlanError = "could not plan against the device"
		} else {
			token := planToken(diff)
			s.plans.remember(token)
			response.Plan = renderPlan(s.cfg.Device, diff, token)
		}
	}

	writePanelJSON(w, http.StatusOK, response)
}
