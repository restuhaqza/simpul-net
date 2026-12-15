package api

import (
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

type panelErrorData struct {
	Meta panelMeta
}

func (s *Server) panelMeta(r *http.Request, session panelSession, title, active string) panelMeta {
	return panelMeta{
		Title:  title,
		Active: active,
		CSRF:   session.CSRF,
		User:   session.Name,
		Scope:  session.Scope,
	}
}

func (s *Server) handlePanelOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	session, ok := s.panelSessionFrom(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	health, healthErr := s.device.Health(r.Context(), s.target())
	readiness, readyStatus := s.readinessWith(r.Context(), health, healthErr)
	loaded := 0
	for _, connection := range health.Connections {
		if connection.Loaded {
			loaded++
		}
	}
	drift, driftMessage, _ := s.driftSnapshotWith(r.Context(), &health, healthErr)

	state, problems, stateErr := s.loadDesired()
	var configErr string
	switch {
	case stateErr != nil:
		configErr = "could not read the intent"
	case len(problems) > 0:
		configErr = strings.Join(problems, "; ")
	}
	audit, auditErr := s.store.RecentAudit(r.Context(), 4)

	data := overviewData{
		Meta:        s.panelMeta(r, session, "Overview", "overview"),
		Readiness:   readiness,
		ReadinessOK: readyStatus == http.StatusOK,
		Tunnels:     panelTunnelRows(state.Config.Connections, health, healthErr),
		TunnelErr:   configErr,
		HealthErr:   errorString(healthErr),
		Loaded:      loaded,
		Total:       len(state.Config.Connections),
		Drift:       drift,
		DriftErr:    driftMessage,
		Device:      s.cfg.Device,
		RecentAudit: audit,
		AuditErr:    errorString(auditErr),
	}
	if driftMessage == "" {
		data.DriftCount = len(drift.Changes) + len(drift.DaemonDeviations)
	}
	s.renderPanel(w, http.StatusOK, "overview", data)
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) handlePanelTunnels(w http.ResponseWriter, r *http.Request) {
	session, _ := s.panelSessionFrom(r.Context())
	view := r.URL.Query().Get("view")
	switch view {
	case "all", "idle", "not-loaded":
	default:
		view = "all"
	}

	var configErr string
	state, problems, err := s.loadDesired()
	switch {
	case err != nil:
		configErr = "could not read the intent"
	case len(problems) > 0:
		configErr = strings.Join(problems, "; ")
	}

	health, healthErr := s.device.Health(r.Context(), s.target())

	rows := panelTunnelRows(state.Config.Connections, health, healthErr)

	filtered := rows[:0]
	for _, row := range rows {
		switch view {
		case "idle":
			if !row.Loaded || row.State != driver.SAAbsent {
				continue
			}
		case "not-loaded":
			if row.Loaded {
				continue
			}
		}
		filtered = append(filtered, row)
	}

	tabs := []tunnelTab{
		{Key: "all", Label: "All tunnels", Selected: view == "all"},
		{Key: "idle", Label: "Loaded, idle", Selected: view == "idle"},
		{Key: "not-loaded", Label: "Not loaded", Selected: view == "not-loaded"},
	}
	data := tunnelsData{
		Meta:      s.panelMeta(r, session, "Tunnels", "tunnels"),
		Rows:      filtered,
		Tabs:      tabs,
		View:      view,
		HealthErr: errorString(healthErr),
		ConfigErr: configErr,
	}
	s.renderPanel(w, http.StatusOK, "tunnels", data)
}

func panelDaemonState(entry driver.ConnectionHealth, found bool, healthErr error) (string, bool, driver.SAState) {
	if healthErr != nil {
		return "vici unavailable", false, driver.SAAbsent
	}
	if !found {
		return "not loaded", false, driver.SAAbsent
	}
	state := panelStateMark(entry.State) + " " + panelStateText(entry.State)
	if entry.Loaded {
		return "loaded · " + state, true, entry.State
	}
	return "not loaded · " + state, false, entry.State
}

func panelTunnelRows(configured []driver.Connection, health driver.Health, healthErr error) []tunnelRow {
	healthByName := health.ByName()
	rows := make([]tunnelRow, 0, len(configured)+len(health.Connections))
	seen := make(map[string]bool)
	for _, connection := range configured {
		seen[connection.Name] = true
		entry, found := healthByName[connection.Name]
		daemonState, loaded, saState := panelDaemonState(entry, found, healthErr)
		actions := make([]string, 0, len(connection.Children))
		for _, child := range connection.Children {
			actions = append(actions, child.StartAction)
		}
		rows = append(rows, tunnelRow{
			Name:        connection.Name,
			ConfigState: fmt.Sprintf("managed · %d child SA(s) · %s", len(connection.Children), strings.Join(actions, ",")),
			DaemonState: daemonState,
			Loaded:      loaded,
			State:       saState,
			Children:    len(connection.Children),
			Local:       strings.Join(connection.LocalAddrs, ","),
			Remote:      strings.Join(connection.RemoteAddrs, ","),
		})
	}
	for _, entry := range health.Connections {
		if seen[entry.Name] {
			continue
		}
		daemonState, loaded, saState := panelDaemonState(entry, true, healthErr)
		rows = append(rows, tunnelRow{
			Name:        entry.Name,
			ConfigState: "not in intent",
			DaemonState: daemonState,
			Loaded:      loaded,
			State:       saState,
			Unmanaged:   true,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	return rows
}

func (s *Server) handlePanelGroups(w http.ResponseWriter, r *http.Request) {
	session, _ := s.panelSessionFrom(r.Context())
	state, problems, err := s.loadDesired()

	data := groupsData{Meta: s.panelMeta(r, session, "Groups", "groups")}
	switch {
	case err != nil:
		data.Err = "could not read the intent"
	case len(problems) > 0:
		data.Err = strings.Join(problems, "; ")
	default:
		for _, resolution := range state.Groups {
			data.Groups = append(data.Groups, renderGroup(resolution))
		}
	}
	s.renderPanel(w, http.StatusOK, "groups", data)
}

func (s *Server) handlePanelPlan(w http.ResponseWriter, r *http.Request) {
	session, _ := s.panelSessionFrom(r.Context())
	s.renderPlanPage(w, r, session, http.StatusOK, "", "")
}

func (s *Server) renderPlanPage(w http.ResponseWriter, r *http.Request, session panelSession, status int, problem, flash string) {
	data := planData{Meta: s.panelMeta(r, session, "Plan", "plan")}
	data.Meta.Error = problem
	data.Meta.Flash = flash

	state, problems, err := s.loadDesired()
	switch {
	case err != nil:
		data.Err = "could not read the intent"
	case len(problems) > 0:
		data.Problems = problems
	default:
		diff, planErr := s.device.Plan(r.Context(), s.target(), state.Config)
		if planErr != nil {
			data.Err = "could not plan against the device"
			break
		}
		token := planToken(diff)
		s.plans.remember(token)
		data.Plan = renderPlan(s.cfg.Device, diff, token)
	}

	scopeOK := session.Scope == ScopeApply
	certOK := s.clientCertificateOK(r)
	planOK := data.Err == "" && len(data.Problems) == 0 && len(data.Plan.Changes) > 0
	data.Prereqs = []panelPrereq{
		{Label: "Apply-scope session", OK: scopeOK, Detail: "read-only sessions cannot apply"},
		{Label: "Plan available", OK: planOK, Detail: "current diff must contain changes"},
	}
	if s.cfg.MTLS.Enabled {
		data.Prereqs = append(data.Prereqs, panelPrereq{
			Label: "Client certificate verified", OK: certOK, Detail: "required because mTLS is enabled",
		})
	}
	switch {
	case !scopeOK:
		data.ApplyBlockedReason = "This session is read-only. Sign in with an apply-scope token to apply."
	case !certOK:
		data.ApplyBlockedReason = "A verified client certificate is required to apply."
	case data.Err != "":
		data.ApplyBlockedReason = "The plan is unavailable, so apply is disabled."
	case len(data.Problems) > 0:
		data.ApplyBlockedReason = "The intent is not valid, so apply is disabled."
	case len(data.Plan.Changes) == 0:
		data.ApplyBlockedReason = "There are no changes to apply."
	default:
		data.ApplyOpen = true
	}
	if planOK {
		changes := len(data.Plan.Changes)
		word := "changes"
		if changes == 1 {
			word = "change"
		}
		data.ApplyLabel = fmt.Sprintf("Apply %d %s to %s", changes, word, data.Plan.Device)
	} else {
		data.ApplyLabel = "Apply unavailable"
	}

	if data.Err != "" || len(data.Problems) > 0 {
		data.Meta.Error = data.Err
		if len(data.Problems) > 0 {
			data.Meta.Error = "intent is not valid"
		}
	}
	s.renderPanel(w, status, "plan", data)
}

func (s *Server) handlePanelAudit(w http.ResponseWriter, r *http.Request) {
	session, _ := s.panelSessionFrom(r.Context())
	rows, err := s.store.RecentAudit(r.Context(), 100)
	data := auditData{
		Meta: s.panelMeta(r, session, "Audit", "audit"),
		Rows: rows,
		Err:  errorString(err),
	}
	s.renderPanel(w, http.StatusOK, "audit", data)
}

// safePanelNext limits post-login redirects to the React panel. The legacy
// panel uses the default root path.
func safePanelNext(value string) string {
	value = strings.TrimSpace(value)
	if value == "/app" {
		return "/app/"
	}
	if !strings.HasPrefix(value, "/app/") || strings.Contains(value, "//") ||
		strings.ContainsAny(value, "\r\n") {
		return "/"
	}
	cleaned := path.Clean(value)
	if cleaned == "/app" {
		return "/app/"
	}
	if cleaned != value || !strings.HasPrefix(cleaned, "/app/") {
		return "/"
	}
	return cleaned
}

func (s *Server) handlePanelLoginGet(w http.ResponseWriter, r *http.Request) {
	next := safePanelNext(r.URL.Query().Get("next"))
	if _, ok := s.readPanelSession(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	csrf, err := s.setLoginCSRF(w, r)
	if err != nil {
		http.Error(w, "could not create login form", http.StatusInternalServerError)
		return
	}
	s.renderPanel(w, http.StatusOK, "login", loginData{CSRF: csrf, Next: next})
}

func (s *Server) handlePanelLoginPost(w http.ResponseWriter, r *http.Request) {
	next := safePanelNext(r.PostFormValue("next"))
	if !s.loginCSRFValid(w, r) {
		s.renderPanel(w, http.StatusForbidden, "login", loginData{Next: next, Error: "The login form expired. Reload and try again."})
		return
	}
	token := strings.TrimSpace(r.PostFormValue("token"))
	if token == "" {
		s.renderPanel(w, http.StatusUnauthorized, "login", loginData{CSRF: r.PostFormValue("csrf"), Next: next, Error: "Invalid token."})
		return
	}
	identity, ok := s.findToken(token)
	if !ok {
		s.renderPanel(w, http.StatusUnauthorized, "login", loginData{CSRF: r.PostFormValue("csrf"), Next: next, Error: "Invalid token."})
		return
	}
	session, err := s.newPanelSession(identity)
	if err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	if err := s.setPanelSession(w, r, session); err != nil {
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	s.setPanelCookie(w, r, panelLoginCSRFCookie, "", -1)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handlePanelLogout(w http.ResponseWriter, r *http.Request) {
	session, ok := s.panelSessionFrom(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.panelCSRFValid(w, r, session.CSRF) {
		s.renderPanelError(w, r, session, http.StatusForbidden, "Logout rejected", "CSRF token is missing or wrong.")
		return
	}
	s.clearPanelSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handlePanelApply(w http.ResponseWriter, r *http.Request) {
	session, ok := s.panelSessionFrom(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if session.Scope != ScopeApply {
		s.renderPlanPage(w, r, session, http.StatusForbidden, "This session is read-only and cannot apply.", "")
		return
	}
	if !s.clientCertificateOK(r) {
		s.renderPlanPage(w, r, session, http.StatusForbidden, "A verified client certificate is required to apply.", "")
		return
	}
	if !s.panelCSRFValid(w, r, session.CSRF) {
		s.renderPlanPage(w, r, session, http.StatusForbidden, "CSRF token is missing or wrong.", "")
		return
	}
	planID := strings.TrimSpace(r.PostFormValue("plan_id"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if planID == "" {
		s.renderPlanPage(w, r, session, http.StatusBadRequest, "Plan id is required.", "")
		return
	}
	if reason == "" {
		s.renderPlanPage(w, r, session, http.StatusBadRequest, "A reason is required before applying.", "")
		return
	}

	outcome := s.performApply(r.Context(), planID, reason, session.Name)
	if outcome.Status == http.StatusOK {
		flash := fmt.Sprintf("Applied plan %s: %s. Audit row %d.", outcome.PlanID, outcome.Result, outcome.AuditID)
		s.renderPlanPage(w, r, session, http.StatusOK, "", flash)
		return
	}
	message := outcome.Error
	if message == "" {
		message = "Apply failed."
	}
	if len(outcome.Problems) > 0 {
		message += ": " + strings.Join(outcome.Problems, "; ")
	}
	s.renderPlanPage(w, r, session, outcome.Status, message, "")
}

func (s *Server) renderPanelError(w http.ResponseWriter, r *http.Request, session panelSession, status int, title, message string) {
	data := panelErrorData{Meta: s.panelMeta(r, session, title, "")}
	data.Meta.Error = message
	s.renderPanel(w, status, "panel_error", data)
}
