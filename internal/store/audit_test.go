package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestRecordAudit(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "simpul.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	at := time.Date(2026, 12, 13, 9, 30, 0, 0, time.UTC)
	id, err := s.RecordAudit(ctx, AuditRecord{
		At:      at,
		Actor:   "ops@example.com",
		Action:  "apply",
		Object:  "testdata/intent.yaml",
		PlanID:  "0123456789abcdef",
		Summary: "add connection hq-branch-primary; add secret ike-hq-branch-primary",
		Reason:  "roll out branch tunnel",
		Result:  "applied",
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}

	var (
		gotAt, gotActor, gotAction, gotObject string
		gotPlanID, gotSummary, gotReason      string
		gotResult                             string
	)
	err = s.DB().QueryRowContext(ctx, `
		SELECT at, actor, action, object, plan_id, summary, reason, result
		FROM audit_log WHERE id = ?`, id).Scan(
		&gotAt, &gotActor, &gotAction, &gotObject,
		&gotPlanID, &gotSummary, &gotReason, &gotResult)
	if err != nil {
		t.Fatalf("read audit row: %v", err)
	}

	if gotAt != at.Format(time.RFC3339) {
		t.Errorf("at = %q, want %q", gotAt, at.Format(time.RFC3339))
	}
	if gotActor != "ops@example.com" {
		t.Errorf("actor = %q", gotActor)
	}
	if gotAction != "apply" || gotObject != "testdata/intent.yaml" {
		t.Errorf("action/object = %q/%q", gotAction, gotObject)
	}
	if gotPlanID != "0123456789abcdef" {
		t.Errorf("plan_id = %q", gotPlanID)
	}
	if gotSummary != "add connection hq-branch-primary; add secret ike-hq-branch-primary" {
		t.Errorf("summary = %q", gotSummary)
	}
	if gotReason != "roll out branch tunnel" || gotResult != "applied" {
		t.Errorf("reason/result = %q/%q", gotReason, gotResult)
	}
}
