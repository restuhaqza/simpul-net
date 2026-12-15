package store

import (
	"context"
	"fmt"
	"time"
)

// PruneSnapshots enforces the snapshot retention policy for one device. It
// keeps the newest keep snapshots and deletes any snapshot older than maxAge.
// A zero keep or maxAge disables that limit; zero for both deletes nothing.
//
// Only device_snapshots is touched. applied_plans is the drift baseline, not
// history, and must survive every prune.
func (s *Store) PruneSnapshots(ctx context.Context, device string, keep int, maxAge time.Duration) (int64, error) {
	if keep < 0 {
		return 0, fmt.Errorf("snapshot retention: keep must not be negative, got %d", keep)
	}
	if maxAge < 0 {
		return 0, fmt.Errorf("snapshot retention: max age must not be negative, got %s", maxAge)
	}
	if keep == 0 && maxAge == 0 {
		return 0, nil
	}

	var removed int64
	if keep > 0 {
		result, err := s.db.ExecContext(ctx, `
			DELETE FROM device_snapshots
			WHERE device = ? AND id NOT IN (
				SELECT id FROM device_snapshots
				WHERE device = ? ORDER BY observed_at DESC, id DESC LIMIT ?
			)`, device, device, keep)
		if err != nil {
			return removed, fmt.Errorf("prune snapshots by count: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return removed, fmt.Errorf("prune snapshots by count: %w", err)
		}
		removed += count
	}

	if maxAge > 0 {
		cutoff := time.Now().Add(-maxAge).UTC().Format(time.RFC3339)
		// julianday parses the stored RFC3339 timestamps, including ones
		// seeded with a non-UTC offset, so the comparison stays absolute.
		result, err := s.db.ExecContext(ctx, `
			DELETE FROM device_snapshots
			WHERE device = ? AND julianday(observed_at) < julianday(?)`, device, cutoff)
		if err != nil {
			return removed, fmt.Errorf("prune snapshots by age: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return removed, fmt.Errorf("prune snapshots by age: %w", err)
		}
		removed += count
	}
	return removed, nil
}

// PruneAudit deletes audit rows older than maxAge, but never a row whose
// plan_id is still the applied-plan baseline. The baseline is not history and
// must remain traceable. A zero maxAge disables audit pruning.
func (s *Store) PruneAudit(ctx context.Context, maxAge time.Duration) (int64, error) {
	if maxAge < 0 {
		return 0, fmt.Errorf("audit retention: max age must not be negative, got %s", maxAge)
	}
	if maxAge == 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-maxAge).UTC().Format(time.RFC3339)
	// plan_id is NOT NULL in the current schema. The IS NULL branch keeps this
	// safe for a legacy or imported database whose column predates that
	// constraint; NULL NOT IN (...) evaluates to NULL and would never prune.
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM audit_log
		WHERE julianday(at) < julianday(?)
		  AND (
			plan_id IS NULL
			OR plan_id = ''
			OR plan_id NOT IN (SELECT plan_id FROM applied_plans)
		  )`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune audit log: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune audit log: %w", err)
	}
	return removed, nil
}
