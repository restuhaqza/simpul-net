package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

// Snapshot is one observation of a device. The configuration carries secret
// references, never values, and health is kept beside it so a later reader can
// see whether the configuration was alive at that moment.
type Snapshot struct {
	Device      string
	ConfigPath  string
	At          time.Time
	Config      driver.Config
	Health      driver.Health
	HealthError string
}

// RecordSnapshot appends an observation and returns its id.
func (s *Store) RecordSnapshot(ctx context.Context, snapshot Snapshot) (int64, error) {
	at := snapshot.At
	if at.IsZero() {
		at = time.Now()
	}
	config, err := json.Marshal(snapshot.Config)
	if err != nil {
		return 0, fmt.Errorf("encode snapshot config: %w", err)
	}
	health, err := json.Marshal(snapshot.Health)
	if err != nil {
		return 0, fmt.Errorf("encode snapshot health: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO device_snapshots (device, config_path, observed_at, config, health, health_error)
		VALUES (?, ?, ?, ?, ?, ?)`,
		snapshot.Device, snapshot.ConfigPath, at.UTC().Format(time.RFC3339),
		string(config), string(health), snapshot.HealthError)
	if err != nil {
		return 0, fmt.Errorf("record snapshot: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("record snapshot: %w", err)
	}
	return id, nil
}

// AppliedPlan is the desired state of the last successful apply for a device.
// It is the anchor drift compares against: a manual change must not become the
// new baseline merely because someone ran observe.
type AppliedPlan struct {
	Device            string
	ConfigPath        string
	PlanID            string
	At                time.Time
	Config            driver.Config
	SecretFingerprint map[string]string
}

// RecordAppliedPlan stores, or replaces, the baseline for a device.
func (s *Store) RecordAppliedPlan(ctx context.Context, plan AppliedPlan) error {
	at := plan.At
	if at.IsZero() {
		at = time.Now()
	}
	config, err := json.Marshal(plan.Config)
	if err != nil {
		return fmt.Errorf("encode applied config: %w", err)
	}
	fingerprint, err := json.Marshal(plan.SecretFingerprint)
	if err != nil {
		return fmt.Errorf("encode secret fingerprint: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO applied_plans (device, config_path, plan_id, applied_at, config, secret_fingerprint)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(device) DO UPDATE SET
			config_path = excluded.config_path,
			plan_id = excluded.plan_id,
			applied_at = excluded.applied_at,
			config = excluded.config,
			secret_fingerprint = excluded.secret_fingerprint`,
		plan.Device, plan.ConfigPath, plan.PlanID, at.UTC().Format(time.RFC3339),
		string(config), string(fingerprint))
	if err != nil {
		return fmt.Errorf("record applied plan: %w", err)
	}
	return nil
}

// LastAppliedPlan returns the baseline for a device. The boolean is false when
// the device has no successful apply yet.
func (s *Store) LastAppliedPlan(ctx context.Context, device string) (AppliedPlan, bool, error) {
	var (
		plan        AppliedPlan
		at          string
		config      string
		fingerprint string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT config_path, plan_id, applied_at, config, secret_fingerprint
		FROM applied_plans WHERE device = ?`, device).
		Scan(&plan.ConfigPath, &plan.PlanID, &at, &config, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return AppliedPlan{}, false, nil
	}
	if err != nil {
		return AppliedPlan{}, false, fmt.Errorf("read applied plan: %w", err)
	}
	plan.Device = device
	if err := json.Unmarshal([]byte(config), &plan.Config); err != nil {
		return AppliedPlan{}, false, fmt.Errorf("decode applied config: %w", err)
	}
	if err := json.Unmarshal([]byte(fingerprint), &plan.SecretFingerprint); err != nil {
		return AppliedPlan{}, false, fmt.Errorf("decode secret fingerprint: %w", err)
	}
	parsed, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return AppliedPlan{}, false, fmt.Errorf("parse applied time: %w", err)
	}
	plan.At = parsed
	return plan, true, nil
}
