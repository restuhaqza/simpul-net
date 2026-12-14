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

// AuditEntry is one row read back for the audit screen.
type AuditEntry struct {
	ID      int64
	At      time.Time
	Actor   string
	Action  string
	Object  string
	PlanID  string
	Summary string
	Reason  string
	Result  string
}

// RecentAudit returns the newest rows first. The limit is clamped to 1..500.
func (s *Store) RecentAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, at, actor, action, object, plan_id, summary, reason, result
		FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()

	var entries []AuditEntry
	for rows.Next() {
		var (
			entry AuditEntry
			at    string
		)
		if err := rows.Scan(&entry.ID, &at, &entry.Actor, &entry.Action, &entry.Object,
			&entry.PlanID, &entry.Summary, &entry.Reason, &entry.Result); err != nil {
			return nil, fmt.Errorf("list audit: %w", err)
		}
		parsed, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return nil, fmt.Errorf("list audit: parse time: %w", err)
		}
		entry.At = parsed
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	return entries, nil
}
