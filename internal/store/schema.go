package store

import (
	"context"
	"fmt"
)

// migrations is the schema history, oldest first. A database at version N has
// migrations[0..N-1] applied; PRAGMA user_version records N.
//
// To change the schema, append a new entry. Never edit an entry that has
// shipped.
var migrations = [][]string{
	{
		`CREATE TABLE devices (
			id         INTEGER PRIMARY KEY,
			name       TEXT NOT NULL UNIQUE,
			site       TEXT NOT NULL DEFAULT '',
			vendor     TEXT NOT NULL DEFAULT '',
			address    TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE prefixes (
			id         INTEGER PRIMARY KEY,
			name       TEXT NOT NULL UNIQUE,
			cidr       TEXT NOT NULL,
			site       TEXT NOT NULL DEFAULT '',
			tags       TEXT NOT NULL DEFAULT '[]',
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE groups (
			id          INTEGER PRIMARY KEY,
			name        TEXT NOT NULL UNIQUE,
			owner       TEXT NOT NULL DEFAULT '',
			selector    TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			created_at  TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE group_members (
			group_id  INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
			prefix_id INTEGER NOT NULL REFERENCES prefixes(id) ON DELETE CASCADE,
			PRIMARY KEY (group_id, prefix_id)
		)`,
		`CREATE TABLE tunnels (
			id         INTEGER PRIMARY KEY,
			name       TEXT NOT NULL UNIQUE,
			psk_ref    TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE terminations (
			id        INTEGER PRIMARY KEY,
			tunnel_id INTEGER NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
			device_id INTEGER NOT NULL REFERENCES devices(id),
			address   TEXT NOT NULL,
			role      TEXT NOT NULL DEFAULT '',
			UNIQUE (tunnel_id, device_id)
		)`,
		`CREATE TABLE policies (
			id          INTEGER PRIMARY KEY,
			name        TEXT NOT NULL UNIQUE,
			"order"     INTEGER NOT NULL,
			action      TEXT NOT NULL,
			source      TEXT NOT NULL,
			destination TEXT NOT NULL,
			services    TEXT NOT NULL DEFAULT '[]',
			tunnel_id   INTEGER REFERENCES tunnels(id)
		)`,
		`CREATE TABLE snapshots (
			id          INTEGER PRIMARY KEY,
			intent_hash TEXT NOT NULL,
			note        TEXT NOT NULL DEFAULT '',
			created_at  TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE audit_log (
			id      INTEGER PRIMARY KEY,
			at      TEXT NOT NULL DEFAULT (datetime('now')),
			actor   TEXT NOT NULL DEFAULT '',
			action  TEXT NOT NULL,
			object  TEXT NOT NULL DEFAULT '',
			detail  TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_group_members_prefix ON group_members(prefix_id)`,
		`CREATE INDEX idx_terminations_tunnel ON terminations(tunnel_id)`,
		`CREATE INDEX idx_policies_order ON policies("order")`,
	},
	{
		// Apply records carry the plan they came from, the operator's reason,
		// and the outcome, on top of who and when.
		`ALTER TABLE audit_log ADD COLUMN plan_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE audit_log ADD COLUMN reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE audit_log ADD COLUMN summary TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE audit_log ADD COLUMN result TEXT NOT NULL DEFAULT ''`,
	},
	{
		// P2 keeps two histories: every observe is a device snapshot, while
		// drift compares against the last successfully applied plan. The
		// applied plan holds the desired config and secret hashes, never a
		// secret value.
		`CREATE TABLE device_snapshots (
			id           INTEGER PRIMARY KEY,
			device       TEXT NOT NULL,
			config_path  TEXT NOT NULL DEFAULT '',
			observed_at  TEXT NOT NULL,
			config       TEXT NOT NULL,
			health       TEXT NOT NULL DEFAULT '{}',
			health_error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX idx_device_snapshots_device ON device_snapshots(device, id)`,
		`CREATE TABLE applied_plans (
			device             TEXT PRIMARY KEY,
			config_path        TEXT NOT NULL DEFAULT '',
			plan_id            TEXT NOT NULL,
			applied_at         TEXT NOT NULL,
			config             TEXT NOT NULL,
			secret_fingerprint TEXT NOT NULL DEFAULT '{}'
		)`,
	},
}

// SchemaVersion reports the applied schema version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var version int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return version, nil
}

// Migrate applies every migration newer than the database's version. Each
// migration runs in its own transaction together with its version bump, so a
// failure leaves the database at the last complete version.
func (s *Store) Migrate(ctx context.Context) error {
	version, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d)", version, len(migrations))
	}

	for i := version; i < len(migrations); i++ {
		if err := s.applyMigration(ctx, i); err != nil {
			return fmt.Errorf("migrate to version %d: %w", i+1, err)
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, index int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // rolled back unless committed

	for _, statement := range migrations[index] {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, index+1)); err != nil {
		return err
	}
	return tx.Commit()
}
