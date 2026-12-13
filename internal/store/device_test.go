package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

func TestSnapshotsAndAppliedPlansRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "simpul.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	at := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	config := driver.Config{
		Connections: []driver.Connection{{Name: "hq-branch", LocalAddrs: []string{"198.18.0.10"}}},
		Secrets:     []driver.Secret{{Name: "ike-hq-branch", Ref: "SIMPUL_PSK"}},
	}
	health := driver.Health{Connections: []driver.ConnectionHealth{
		{Name: "hq-branch", Loaded: true, State: driver.SAInstalled},
	}}

	id, err := s.RecordSnapshot(ctx, Snapshot{
		Device: "hq-fw", ConfigPath: "/etc/swanctl/swanctl.conf", At: at,
		Config: config, Health: health,
	})
	if err != nil {
		t.Fatalf("RecordSnapshot: %v", err)
	}
	if id == 0 {
		t.Fatal("snapshot should have an id")
	}

	var configJSON, healthJSON string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT config, health FROM device_snapshots WHERE id = ?`, id).
		Scan(&configJSON, &healthJSON); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if !strings.Contains(configJSON, "hq-branch") || !strings.Contains(healthJSON, "installed") {
		t.Fatalf("snapshot did not keep config and health: %s / %s", configJSON, healthJSON)
	}

	fingerprint := map[string]string{"ike-hq-branch": strings.Repeat("a", 64)}
	if err := s.RecordAppliedPlan(ctx, AppliedPlan{
		Device: "hq-fw", ConfigPath: "/etc/swanctl/swanctl.conf", PlanID: "plan-1",
		At: at, Config: config, SecretFingerprint: fingerprint,
	}); err != nil {
		t.Fatalf("RecordAppliedPlan: %v", err)
	}

	applied, found, err := s.LastAppliedPlan(ctx, "hq-fw")
	if err != nil {
		t.Fatalf("LastAppliedPlan: %v", err)
	}
	if !found || applied.PlanID != "plan-1" || applied.At != at {
		t.Fatalf("unexpected applied plan: %+v found=%v", applied, found)
	}
	if applied.SecretFingerprint["ike-hq-branch"] != fingerprint["ike-hq-branch"] {
		t.Fatalf("fingerprint did not round trip: %+v", applied.SecretFingerprint)
	}
	if len(applied.Config.Connections) != 1 || applied.Config.Connections[0].Name != "hq-branch" {
		t.Fatalf("config did not round trip: %+v", applied.Config)
	}

	// A second apply replaces the baseline instead of appending a row.
	if err := s.RecordAppliedPlan(ctx, AppliedPlan{
		Device: "hq-fw", ConfigPath: "/etc/swanctl/swanctl.conf", PlanID: "plan-2",
		At: at.Add(time.Minute), Config: config, SecretFingerprint: fingerprint,
	}); err != nil {
		t.Fatalf("RecordAppliedPlan replace: %v", err)
	}
	applied, found, err = s.LastAppliedPlan(ctx, "hq-fw")
	if err != nil || !found {
		t.Fatalf("LastAppliedPlan after replace: %v found=%v", err, found)
	}
	if applied.PlanID != "plan-2" {
		t.Fatalf("baseline was not replaced: %+v", applied)
	}

	if _, found, err := s.LastAppliedPlan(ctx, "other-device"); err != nil || found {
		t.Fatalf("unknown device should have no baseline: found=%v err=%v", found, err)
	}
}
