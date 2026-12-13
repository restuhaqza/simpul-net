package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

type pullRequestPayload struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Head struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

type webhookResponse struct {
	Status      string       `json:"status"`
	Commit      string       `json:"commit"`
	PullRequest int          `json:"pull_request"`
	Repository  string       `json:"repository,omitempty"`
	Plan        planResponse `json:"plan"`
}

func (s *Server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	if len(s.webhookSecret) == 0 {
		writeError(w, http.StatusServiceUnavailable, "webhook is not configured")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "webhook body is too large")
		return
	}
	if !validWebhookSignature(s.webhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		writeError(w, http.StatusUnauthorized, "invalid webhook signature")
		return
	}

	event := r.Header.Get("X-GitHub-Event")
	if event == "" {
		writeError(w, http.StatusBadRequest, "missing X-GitHub-Event")
		return
	}
	if event != "pull_request" {
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": "not a pull_request event"})
		return
	}

	var payload pullRequestPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid pull_request payload")
		return
	}
	switch payload.Action {
	case "opened", "synchronize", "reopened", "ready_for_review":
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "ignored", "reason": "unsupported pull_request action"})
		return
	}

	sha := strings.TrimSpace(payload.PullRequest.Head.SHA)
	if !validCommitSHA(sha) {
		writeError(w, http.StatusBadRequest, "pull_request payload has no usable head SHA")
		return
	}

	in, err := s.intentFromCommit(r, sha)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the intent at that commit")
		return
	}
	state, problems := buildDesired(in)
	if len(problems) > 0 {
		writeProblems(w, http.StatusUnprocessableEntity, "intent at that commit is not valid", problems)
		return
	}

	diff, err := s.device.Plan(r.Context(), s.target(), state.Config)
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not plan against the device")
		return
	}

	writeJSON(w, http.StatusOK, webhookResponse{
		Status:      "planned",
		Commit:      sha,
		PullRequest: payload.Number,
		Repository:  payload.Repository.FullName,
		Plan:        renderPlan(s.cfg.Device, diff, planToken(diff)),
	})
}

// intentFromCommit reads the intent blob from the PR commit, without touching
// the working tree. The SHA is validated first so it cannot become a git
// revision expression such as "--help" or "HEAD^{commit}".
func (s *Server) intentFromCommit(r *http.Request, sha string) (*intent.Intent, error) {
	if s.cfg.Webhook.Repo == "" || s.cfg.Webhook.IntentInRepo == "" {
		return nil, fmt.Errorf("webhook repo is not configured")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "git",
		"-C", s.cfg.Webhook.Repo, "show", sha+":"+s.cfg.Webhook.IntentInRepo)
	output, err := command.Output()
	if err != nil {
		return nil, err
	}
	return intent.Decode(bytes.NewReader(output))
}

func validWebhookSignature(secret, body []byte, header string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(provided, mac.Sum(nil))
}

func validCommitSHA(sha string) bool {
	if len(sha) != 40 && len(sha) != 64 {
		return false
	}
	_, err := hex.DecodeString(sha)
	return err == nil
}
