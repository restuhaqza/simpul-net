package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "simpul.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func countSnapshots(t *testing.T, s *Store, device string) int {
	t.Helper()
	var count int
	if err := s.DB().QueryRow(
		`SELECT COUNT(*) FROM device_snapshots WHERE device = ?`, device).Scan(&count); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	return count
}

func TestPruneSnapshotsKeepsNewestPerDevice(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	const device = "hq-fw"
	for i := 0; i < 5; i++ {
		if _, err := s.RecordSnapshot(ctx, Snapshot{
			Device: device,
			At:     time.Date(2026, 12, 13, 10, i, 0, 0, time.UTC),
		}); err != nil {
			t.Fatalf("RecordSnapshot %d: %v", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := s.RecordSnapshot(ctx, Snapshot{Device: "branch-fw"}); err != nil {
			t.Fatalf("RecordSnapshot other %d: %v", i, err)
		}
	}
	// Inserted last but observed first: retention keeps the newest by time,
	// not merely the highest row id.
	if _, err := s.RecordSnapshot(ctx, Snapshot{
		Device: device,
		At:     time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("RecordSnapshot backdated: %v", err)
	}

	removed, err := s.PruneSnapshots(ctx, device, 2, 0)
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	if removed != 4 {
		t.Fatalf("removed = %d, want 4", removed)
	}
	if got := countSnapshots(t, s, device); got != 2 {
		t.Fatalf("device snapshots = %d, want 2", got)
	}
	if got := countSnapshots(t, s, "branch-fw"); got != 2 {
		t.Fatalf("another device's snapshots must not be pruned, got %d", got)
	}

	// The newest rows survive, in order.
	rows, err := s.DB().Query(`SELECT observed_at FROM device_snapshots WHERE device = ? ORDER BY id`, device)
	if err != nil {
		t.Fatalf("query snapshots: %v", err)
	}
	defer rows.Close()
	var times []string
	for rows.Next() {
		var at string
		if err := rows.Scan(&at); err != nil {
			t.Fatalf("scan: %v", err)
		}
		times = append(times, at)
	}
	want := []string{"2026-12-13T10:03:00Z", "2026-12-13T10:04:00Z"}
	if len(times) != len(want) || times[0] != want[0] || times[1] != want[1] {
		t.Fatalf("kept snapshots = %v, want %v", times, want)
	}
}

func TestPruneSnapshotsDeletesRowsOlderThanMaxAge(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	now := time.Now()

	for _, at := range []time.Time{now.Add(-2 * time.Hour), now.Add(-30 * time.Minute), now} {
		if _, err := s.RecordSnapshot(ctx, Snapshot{Device: "hq-fw", At: at}); err != nil {
			t.Fatalf("RecordSnapshot: %v", err)
		}
	}

	removed, err := s.PruneSnapshots(ctx, "hq-fw", 0, time.Hour)
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if got := countSnapshots(t, s, "hq-fw"); got != 2 {
		t.Fatalf("snapshots = %d, want 2", got)
	}
}

func TestPruneSnapshotsKeepsAppliedPlanBaseline(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	baseline := AppliedPlan{
		Device:     "hq-fw",
		ConfigPath: "/etc/swanctl/swanctl.conf",
		PlanID:     "0123456789abcdef",
		At:         time.Now().Add(-48 * time.Hour),
		Config:     driver.Config{Connections: []driver.Connection{{Name: "hq-branch"}}},
	}
	if err := s.RecordAppliedPlan(ctx, baseline); err != nil {
		t.Fatalf("RecordAppliedPlan: %v", err)
	}
	for i, at := range []time.Time{
		time.Now().Add(-2 * time.Hour),
		time.Now().Add(-time.Hour - time.Minute),
		time.Now().Add(-30 * time.Minute),
	} {
		if _, err := s.RecordSnapshot(ctx, Snapshot{
			Device: "hq-fw",
			At:     at,
		}); err != nil {
			t.Fatalf("RecordSnapshot %d: %v", i, err)
		}
	}

	removed, err := s.PruneSnapshots(ctx, "hq-fw", 2, time.Hour)
	if err != nil {
		t.Fatalf("PruneSnapshots: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if got := countSnapshots(t, s, "hq-fw"); got != 1 {
		t.Fatalf("snapshots = %d, want 1", got)
	}

	applied, found, err := s.LastAppliedPlan(ctx, "hq-fw")
	if err != nil {
		t.Fatalf("LastAppliedPlan: %v", err)
	}
	if !found {
		t.Fatal("pruning snapshots must never delete the applied-plan baseline")
	}
	if applied.PlanID != baseline.PlanID || len(applied.Config.Connections) != 1 {
		t.Fatalf("baseline changed: %+v", applied)
	}
}

func TestPruneSnapshotsRejectsNegativeLimits(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	if _, err := s.RecordSnapshot(ctx, Snapshot{Device: "hq-fw"}); err != nil {
		t.Fatalf("RecordSnapshot: %v", err)
	}

	if _, err := s.PruneSnapshots(ctx, "hq-fw", -1, 0); err == nil {
		t.Fatal("a negative keep must be rejected")
	}
	if _, err := s.PruneSnapshots(ctx, "hq-fw", 0, -time.Hour); err == nil {
		t.Fatal("a negative max age must be rejected")
	}
	if got := countSnapshots(t, s, "hq-fw"); got != 1 {
		t.Fatalf("rejected policies must not delete anything, snapshots = %d", got)
	}

	// Both limits disabled is a no-op, not an error.
	removed, err := s.PruneSnapshots(ctx, "hq-fw", 0, 0)
	if err != nil {
		t.Fatalf("disabled policy: %v", err)
	}
	if removed != 0 || countSnapshots(t, s, "hq-fw") != 1 {
		t.Fatalf("disabled policy removed %d snapshots", removed)
	}
}

func TestPruneAuditHandlesLegacyNullPlanID(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate a database created before plan_id gained NOT NULL. Open sees
	// schema version 2 and applies the later tables, leaving this legacy
	// audit_log column nullable so the NULL branch can be exercised.
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `CREATE TABLE audit_log (
		id INTEGER PRIMARY KEY,
		at TEXT NOT NULL,
		actor TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		object TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		plan_id TEXT,
		reason TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL DEFAULT '',
		result TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		legacy.Close()
		t.Fatalf("create legacy audit_log: %v", err)
	}
	if _, err := legacy.ExecContext(ctx, `PRAGMA user_version = 2`); err != nil {
		legacy.Close()
		t.Fatalf("set legacy schema version: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open legacy db: %v", err)
	}
	defer s.Close()

	if err := s.RecordAppliedPlan(ctx, AppliedPlan{
		Device: "hq-fw", PlanID: "baseline-plan", At: time.Now().Add(-48 * time.Hour),
		Config: driver.Config{Connections: []driver.Connection{{Name: "hq-branch"}}},
	}); err != nil {
		t.Fatalf("RecordAppliedPlan: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	recent := time.Now().UTC().Format(time.RFC3339)
	for _, row := range []struct {
		at     string
		planID any
		reason string
	}{
		{old, nil, "legacy null plan"},
		{old, "", "legacy empty plan"},
		{old, "other-plan", "legacy other plan"},
		{recent, "recent-plan", "recent plan"},
	} {
		if _, err := s.DB().ExecContext(ctx,
			`INSERT INTO audit_log (at, action, plan_id, reason) VALUES (?, 'apply', ?, ?)`,
			row.at, row.planID, row.reason); err != nil {
			t.Fatalf("insert legacy row: %v", err)
		}
	}

	removed, err := s.PruneAudit(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	if removed != 3 {
		t.Fatalf("removed = %d, want 3", removed)
	}
	var reason string
	if err := s.DB().QueryRowContext(ctx, `SELECT reason FROM audit_log`).Scan(&reason); err != nil {
		t.Fatalf("read remaining audit row: %v", err)
	}
	if reason != "recent plan" {
		t.Fatalf("remaining audit row = %q, want recent plan", reason)
	}
}

func TestPruneAuditKeepsBaselinePlanRows(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	old := time.Now().Add(-48 * time.Hour)

	if err := s.RecordAppliedPlan(ctx, AppliedPlan{
		Device: "hq-fw", ConfigPath: "/etc/swanctl/swanctl.conf",
		PlanID: "baseline-plan", At: old,
		Config: driver.Config{Connections: []driver.Connection{{Name: "hq-branch"}}},
	}); err != nil {
		t.Fatalf("RecordAppliedPlan: %v", err)
	}

	rows := []AuditRecord{
		{At: old, Action: "apply", PlanID: "baseline-plan", Reason: "old baseline apply"},
		{At: old, Action: "apply", PlanID: "other-plan", Reason: "old non-baseline apply"},
		{At: old, Action: "reconcile", PlanID: "", Reason: "old no-plan reconcile"},
		{At: time.Now(), Action: "apply", PlanID: "recent-plan", Reason: "recent apply"},
	}
	for _, row := range rows {
		if _, err := s.RecordAudit(ctx, row); err != nil {
			t.Fatalf("RecordAudit: %v", err)
		}
	}

	removed, err := s.PruneAudit(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}

	var reasons []string
	query, err := s.DB().Query(`SELECT reason FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer query.Close()
	for query.Next() {
		var reason string
		if err := query.Scan(&reason); err != nil {
			t.Fatalf("scan: %v", err)
		}
		reasons = append(reasons, reason)
	}
	if len(reasons) != 2 || reasons[0] != "old baseline apply" || reasons[1] != "recent apply" {
		t.Fatalf("remaining audit rows = %v", reasons)
	}

	if _, found, err := s.LastAppliedPlan(ctx, "hq-fw"); err != nil || !found {
		t.Fatalf("baseline after audit prune: found=%v err=%v", found, err)
	}

	if _, err := s.PruneAudit(ctx, -time.Hour); err == nil {
		t.Fatal("a negative audit retention must be rejected")
	}
	if removed, err := s.PruneAudit(ctx, 0); err != nil || removed != 0 {
		t.Fatalf("disabled audit retention = %d, %v", removed, err)
	}
}
