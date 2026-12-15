package api

import (
	"net/http"
	"strings"
	"time"
)

type webTunnelsResponse struct {
	Device      string      `json:"device"`
	Rows        []tunnelRow `json:"rows"`
	HealthError string      `json:"health_error,omitempty"`
	IntentError string      `json:"intent_error,omitempty"`
}

type webGroupsResponse struct {
	Groups []groupJSON `json:"groups"`
	Error  string      `json:"error,omitempty"`
}

type webAuditEntry struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Object  string    `json:"object"`
	PlanID  string    `json:"plan_id"`
	Summary string    `json:"summary"`
	Reason  string    `json:"reason"`
	Result  string    `json:"result"`
}

type webAuditResponse struct {
	Rows []webAuditEntry `json:"rows"`
}

type webPlanResponse struct {
	Device             string       `json:"device"`
	Plan               planResponse `json:"plan"`
	Problems           []string     `json:"problems,omitempty"`
	Error              string       `json:"error,omitempty"`
	ApplyAllowed       bool         `json:"apply_allowed"`
	ApplyBlockedReason string       `json:"apply_blocked_reason,omitempty"`
}

func (s *Server) handleWebTunnels(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireWebSession(w, r); !ok {
		return
	}
	health, healthErr := s.device.Health(r.Context(), s.target())
	state, problems, stateErr := s.loadDesired()
	response := webTunnelsResponse{
		Device:      s.cfg.Device,
		Rows:        []tunnelRow{},
		HealthError: errorString(healthErr),
	}
	switch {
	case stateErr != nil:
		response.IntentError = "could not read the intent"
	case len(problems) > 0:
		response.IntentError = strings.Join(problems, "; ")
	}
	response.Rows = panelTunnelRows(state.Config.Connections, health, healthErr)
	writePanelJSON(w, http.StatusOK, response)
}

func (s *Server) handleWebGroups(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireWebSession(w, r); !ok {
		return
	}
	state, problems, stateErr := s.loadDesired()
	response := webGroupsResponse{Groups: []groupJSON{}}
	switch {
	case stateErr != nil:
		response.Error = "could not read the intent"
	case len(problems) > 0:
		response.Error = strings.Join(problems, "; ")
	default:
		for _, resolution := range state.Groups {
			response.Groups = append(response.Groups, renderGroup(resolution))
		}
	}
	writePanelJSON(w, http.StatusOK, response)
}

func (s *Server) handleWebAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireWebSession(w, r); !ok {
		return
	}
	entries, err := s.store.RecentAudit(r.Context(), 200)
	response := webAuditResponse{Rows: []webAuditEntry{}}
	if err != nil {
		writePanelJSON(w, http.StatusInternalServerError, errorResponse{Error: "could not read the audit log"})
		return
	}
	for _, entry := range entries {
		response.Rows = append(response.Rows, webAuditEntry{
			ID:      entry.ID,
			At:      entry.At,
			Actor:   entry.Actor,
			Action:  entry.Action,
			Object:  entry.Object,
			PlanID:  entry.PlanID,
			Summary: entry.Summary,
			Reason:  entry.Reason,
			Result:  entry.Result,
		})
	}
	writePanelJSON(w, http.StatusOK, response)
}

func (s *Server) handleWebPlan(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireWebSession(w, r)
	if !ok {
		return
	}
	response := webPlanResponse{
		Device: s.cfg.Device,
		Plan:   planResponse{Device: s.cfg.Device, Changes: []changeJSON{}},
	}
	state, problems, stateErr := s.loadDesired()
	switch {
	case stateErr != nil:
		response.Error = "could not read the intent"
		response.ApplyBlockedReason = "The plan is unavailable, so apply is disabled."
	case len(problems) > 0:
		response.Problems = problems
		response.ApplyBlockedReason = "The intent is not valid, so apply is disabled."
	default:
		plan, planErr := s.previewPlan(r.Context(), state.Config, true)
		if planErr != "" {
			response.Plan = planResponse{Device: s.cfg.Device, Changes: []changeJSON{}}
			response.Error = "could not plan against the device"
			response.ApplyBlockedReason = "The plan is unavailable, so apply is disabled."
			break
		}
		response.Plan = plan
		switch {
		case session.Scope != ScopeApply:
			response.ApplyBlockedReason = "This session is read-only. Sign in with an apply-scope token to apply."
		case !s.clientCertificateOK(r):
			response.ApplyBlockedReason = "A verified client certificate is required to apply."
		case len(plan.Changes) == 0:
			response.ApplyBlockedReason = "There are no changes to apply."
		default:
			response.ApplyAllowed = true
		}
	}
	writePanelJSON(w, http.StatusOK, response)
}
