package store

import (
	"context"
	"fmt"
	"time"
)

// AuditRecord is one row of the audit log: who changed what, why, and how it
// went.
type AuditRecord struct {
	At      time.Time
	Actor   string
	Action  string
	Object  string
	PlanID  string
	Summary string
	Reason  string
	Result  string
}

// RecordAudit appends a record and returns its id.
func (s *Store) RecordAudit(ctx context.Context, record AuditRecord) (int64, error) {
	at := record.At
	if at.IsZero() {
		at = time.Now()
	}

	result, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_log (at, actor, action, object, plan_id, summary, reason, result)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		at.UTC().Format(time.RFC3339),
		record.Actor, record.Action, record.Object,
		record.PlanID, record.Summary, record.Reason, record.Result)
	if err != nil {
		return 0, fmt.Errorf("record audit: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("record audit: %w", err)
	}
	return id, nil
}

// SetAuditResult rewrites the result of an existing row. Reconcile uses it to
// turn a pre-written "repairing" row into "repaired" or "failed: ...", so an
// interrupted repair still leaves the trace that it started.
func (s *Store) SetAuditResult(ctx context.Context, id int64, result string) error {
	updated, err := s.db.ExecContext(ctx, `UPDATE audit_log SET result = ? WHERE id = ?`, result, id)
	if err != nil {
		return fmt.Errorf("update audit result: %w", err)
	}
	rows, err := updated.RowsAffected()
	if err != nil {
		return fmt.Errorf("update audit result: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("update audit result: no audit row with id %d", id)
	}
	return nil
}
