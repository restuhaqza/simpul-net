package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/store"
)

func countSnapshots(t *testing.T, dbPath, device string) int {
	t.Helper()
	s, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var count int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM device_snapshots WHERE device = ?`, device).Scan(&count); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	return count
}

func TestObserveAppliesSnapshotRetention(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}

	socket := filepath.Join(dir, "missing.vici")
	var last runResult
	for i := 0; i < 3; i++ {
		last = runCommand(t, "observe",
			"--config", configPath,
			"--db", dbPath,
			"--vici-socket", socket,
			"--keep", "1",
			"--max-age", "0")
		if last.code != 0 {
			t.Fatalf("observe %d exit = %d, stderr:\n%s", i, last.code, last.stderr)
		}
	}
	if !strings.Contains(last.stdout, "retention: pruned 1 old snapshots (keep 1, no age limit)") {
		t.Fatalf("observe should show the pruned count, got:\n%s", last.stdout)
	}
	if got := countSnapshots(t, dbPath, "localhost"); got != 1 {
		t.Fatalf("snapshots after keep 1 = %d, want 1", got)
	}

	// The baseline is a separate table and survives the prune.
	applied, found, err := lastApplied(context.Background(), dbPath, "localhost")
	if err != nil || !found {
		t.Fatalf("applied plan after pruning: found=%v err=%v", found, err)
	}
	if applied.PlanID == "" {
		t.Fatal("the applied-plan baseline lost its plan id")
	}
}

func TestPruneCommandShowsCountAndKeepsBaseline(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}

	// Seed history through the store, including one row older than a day.
	ctx := context.Background()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	now := time.Now()
	for _, at := range []time.Time{now.Add(-48 * time.Hour), now.Add(-2 * time.Hour), now.Add(-time.Hour), now.Add(-5 * time.Minute)} {
		if _, err := s.RecordSnapshot(ctx, store.Snapshot{Device: "localhost", At: at}); err != nil {
			t.Fatalf("seed snapshot: %v", err)
		}
	}
	s.Close()
	if got := countSnapshots(t, dbPath, "localhost"); got != 4 {
		t.Fatalf("seeded snapshots = %d, want 4", got)
	}

	result := runCommand(t, "prune", "--db", dbPath, "--device", "localhost", "--keep", "2", "--max-age", "24h")
	if result.code != 0 {
		t.Fatalf("prune exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	for _, want := range []string{"policy: keep 2, max age 24h", "pruned: 2 old snapshots"} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("prune output missing %q:\n%s", want, result.stdout)
		}
	}
	if got := countSnapshots(t, dbPath, "localhost"); got != 2 {
		t.Fatalf("snapshots after prune = %d, want 2", got)
	}

	// A max-age-only prune can remove the remaining history, but never the
	// applied-plan baseline.
	if result := runCommand(t, "prune", "--db", dbPath, "--device", "localhost", "--keep", "0", "--max-age", "1ns"); result.code != 0 {
		t.Fatalf("max-age prune exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	if got := countSnapshots(t, dbPath, "localhost"); got != 0 {
		t.Fatalf("snapshots after max-age prune = %d, want 0", got)
	}
	applied, found, err := lastApplied(context.Background(), dbPath, "localhost")
	if err != nil || !found || applied.PlanID == "" {
		t.Fatalf("baseline must survive every prune: found=%v err=%v plan=%q", found, err, applied.PlanID)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("prune must not touch the managed config: %v", err)
	}
}

func TestPruneAndObserveRejectNegativeRetention(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "simpul.db")
	configPath := filepath.Join(dir, "swanctl.conf")

	for _, args := range [][]string{
		{"prune", "--db", dbPath, "--keep", "-1"},
		{"prune", "--db", dbPath, "--max-age", "-1h"},
		{"prune", "--db", dbPath, "--audit-max-age", "-1h"},
		{"observe", "--db", dbPath, "--config", configPath, "--keep", "-1"},
	} {
		result := runCommand(t, args...)
		if result.code != 2 {
			t.Fatalf("%v exit = %d, want 2\nstdout:%s\nstderr:%s", args, result.code, result.stdout, result.stderr)
		}
		if !strings.Contains(result.stderr, "must not be negative") {
			t.Fatalf("%v stderr should reject the value:\n%s", args, result.stderr)
		}
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("rejected retention must not open the database, stat: %v", err)
	}
}

func TestPruneWithRetentionDisabled(t *testing.T) {
	result := runCommand(t, "prune", "--db", filepath.Join(t.TempDir(), "simpul.db"), "--keep", "0", "--max-age", "0")
	if result.code != 0 {
		t.Fatalf("disabled prune exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	if !strings.Contains(result.stdout, "pruned: 0 old snapshots (retention disabled)") {
		t.Fatalf("disabled prune output:\n%s", result.stdout)
	}
}

func TestPruneAuditKeepsTheAppliedPlanBaseline(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	baseline, found, err := lastApplied(context.Background(), dbPath, "localhost")
	if err != nil || !found {
		t.Fatalf("baseline: found=%v err=%v", found, err)
	}

	ctx := context.Background()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, row := range []store.AuditRecord{
		{At: old, Action: "apply", PlanID: baseline.PlanID, Reason: "old baseline"},
		{At: old, Action: "apply", PlanID: "other-plan", Reason: "old other"},
	} {
		if _, err := s.RecordAudit(ctx, row); err != nil {
			t.Fatalf("record audit: %v", err)
		}
	}
	s.Close()

	result := runCommand(t, "prune", "--db", dbPath, "--device", "localhost",
		"--keep", "0", "--max-age", "0", "--audit-max-age", "24h")
	if result.code != 0 {
		t.Fatalf("prune exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	if !strings.Contains(result.stdout, "audit: pruned 1 old rows") {
		t.Fatalf("prune should show the audit count:\n%s", result.stdout)
	}

	s, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer s.Close()
	var oldBaselineRows, otherRows int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE plan_id = ? AND reason = 'old baseline'`, baseline.PlanID).Scan(&oldBaselineRows); err != nil {
		t.Fatalf("count baseline audit: %v", err)
	}
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE plan_id = 'other-plan'`).Scan(&otherRows); err != nil {
		t.Fatalf("count other audit: %v", err)
	}
	if oldBaselineRows != 1 || otherRows != 0 {
		t.Fatalf("old baseline rows = %d, other rows = %d", oldBaselineRows, otherRows)
	}
	if _, found, err := s.LastAppliedPlan(ctx, "localhost"); err != nil || !found {
		t.Fatalf("baseline after audit prune: found=%v err=%v", found, err)
	}
}
