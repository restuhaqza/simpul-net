package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/intent"
)

const maxRequestBody = 1 << 20

type errorResponse struct {
	Error    string   `json:"error"`
	Problems []string `json:"problems,omitempty"`
}

type fieldJSON struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type changeJSON struct {
	Kind   string      `json:"kind"`
	Object string      `json:"object"`
	Fields []fieldJSON `json:"fields,omitempty"`
}

type planResponse struct {
	PlanID       string            `json:"plan_id"`
	Device       string            `json:"device"`
	Summary      string            `json:"summary"`
	Changes      []changeJSON      `json:"changes"`
	SecretHashes map[string]string `json:"secret_hashes,omitempty"`
}

type prefixJSON struct {
	Name string   `json:"name"`
	CIDR string   `json:"cidr"`
	Site string   `json:"site"`
	Tags []string `json:"tags,omitempty"`
}

type groupJSON struct {
	Name        string       `json:"name"`
	Owner       string       `json:"owner"`
	Selector    string       `json:"selector"`
	Description string       `json:"description,omitempty"`
	Members     []prefixJSON `json:"members"`
}

type intentResponse struct {
	Path   string         `json:"path"`
	Intent *intent.Intent `json:"intent"`
	Groups []groupJSON    `json:"groups"`
}

type healthJSON struct {
	Name   string `json:"name"`
	Loaded bool   `json:"loaded"`
	State  string `json:"state"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value) //nolint:errcheck // the client is gone if this fails
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}

func writeProblems(w http.ResponseWriter, status int, message string, problems []string) {
	writeJSON(w, status, errorResponse{Error: message, Problems: problems})
}

// decodeJSON reads one JSON object into dst, rejecting unknown fields and
// oversized bodies.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("body must contain one JSON object")
	}
	return nil
}

func renderChanges(changes []driver.Change) []changeJSON {
	out := make([]changeJSON, 0, len(changes))
	for _, change := range changes {
		entry := changeJSON{Kind: string(change.Kind), Object: change.Object}
		for _, field := range change.Fields {
			entry.Fields = append(entry.Fields, fieldJSON{
				Field:  field.Field,
				Before: field.Before,
				After:  field.After,
			})
		}
		out = append(out, entry)
	}
	return out
}

func renderPlan(device string, diff driver.Diff, planID string) planResponse {
	return planResponse{
		PlanID:       planID,
		Device:       device,
		Summary:      diff.Summary(),
		Changes:      renderChanges(diff.Changes),
		SecretHashes: shortHashes(diff.SecretFingerprint),
	}
}

// shortHashes exposes only the first 12 characters of each secret-value hash,
// matching what plan output already shows. Values never leave the process.
func shortHashes(fingerprint map[string]string) map[string]string {
	if len(fingerprint) == 0 {
		return nil
	}
	short := make(map[string]string, len(fingerprint))
	for name, hash := range fingerprint {
		if len(hash) > 12 {
			hash = hash[:12]
		}
		short[name] = hash
	}
	return short
}

func renderHealth(health driver.Health) []healthJSON {
	out := make([]healthJSON, 0, len(health.Connections))
	for _, connection := range health.Connections {
		out = append(out, healthJSON{
			Name:   connection.Name,
			Loaded: connection.Loaded,
			State:  string(connection.State),
		})
	}
	return out
}
