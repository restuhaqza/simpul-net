package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestOpenMigratesSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "simpul.db")

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	version, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version = %d, want %d", version, len(migrations))
	}

	wantTables := []string{
		"applied_plans", "audit_log", "device_snapshots", "devices",
		"group_members", "groups", "policies", "prefixes", "snapshots",
		"terminations", "tunnels",
	}
	rows, err := s.DB().QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()

	var gotTables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		gotTables = append(gotTables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tables: %v", err)
	}

	if len(gotTables) != len(wantTables) {
		t.Fatalf("tables = %v, want %v", gotTables, wantTables)
	}
	for i, name := range wantTables {
		if gotTables[i] != name {
			t.Fatalf("tables = %v, want %v", gotTables, wantTables)
		}
	}
}

func TestAuditPlanIDIsNotNull(t *testing.T) {
	s := openTestStore(t)
	rows, err := s.DB().Query(`PRAGMA table_info(audit_log)`)
	if err != nil {
		t.Fatalf("table info: %v", err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var (
			cid, notNull, primaryKey int
			name, kind               string
			defaultValue             any
		)
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan table info: %v", err)
		}
		if name != "plan_id" {
			continue
		}
		found = true
		if notNull != 1 {
			t.Fatalf("audit_log.plan_id notnull = %d, want 1", notNull)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate table info: %v", err)
	}
	if !found {
		t.Fatal("audit_log has no plan_id column")
	}
}

func TestOpenIsIdempotentAndEnforcesForeignKeys(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "simpul.db")

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO devices (name, site) VALUES ('hq-fw-01', 'hq')`); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	// A termination for a tunnel that does not exist must be refused.
	if _, err := s.DB().ExecContext(ctx,
		`INSERT INTO terminations (tunnel_id, device_id, address) VALUES (99, 1, '203.0.113.10')`); err == nil {
		t.Fatal("expected a foreign key violation for an unknown tunnel")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	version, err := reopened.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if version != len(migrations) {
		t.Fatalf("schema version after reopen = %d, want %d", version, len(migrations))
	}

	var count int
	if err := reopened.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&count); err != nil {
		t.Fatalf("count devices: %v", err)
	}
	if count != 1 {
		t.Fatalf("device count = %d, want 1", count)
	}
}
