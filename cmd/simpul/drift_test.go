package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/store"
)

type runResult struct {
	code   int
	stdout string
	stderr string
}

func runCommand(t *testing.T, args ...string) runResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return runResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func applyTestIntent(t *testing.T, configPath, dbPath, bin string) runResult {
	t.Helper()
	return runCommand(t, "apply", intentPath,
		"--config", configPath,
		"--db", dbPath,
		"--swanctl-bin", bin,
		"--reason", "seed the baseline")
}

func TestPlanDetectsSecretRotationAndSecondApplyIsNoop(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("first apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}

	// Rotate one credential without touching the intent or the config file.
	t.Setenv("SIMPUL_PSK_HQ_BRANCH", "rotated-primary-secret")

	planned := runCommand(t, "plan", intentPath,
		"--config", configPath, "--db", dbPath, "--swanctl-bin", bin)
	if planned.code != 0 {
		t.Fatalf("plan exit = %d, stderr:\n%s", planned.code, planned.stderr)
	}
	for _, want := range []string{
		"update secret ike-hq-branch-primary",
		"value hash:",
	} {
		if !strings.Contains(planned.stdout, want) {
			t.Fatalf("plan should show the rotation, missing %q:\n%s", want, planned.stdout)
		}
	}
	if strings.Contains(planned.stdout, "rotated-primary-secret") {
		t.Fatalf("plan leaked the secret value:\n%s", planned.stdout)
	}

	applied := runCommand(t, "apply", intentPath,
		"--config", configPath, "--db", dbPath, "--swanctl-bin", bin,
		"--reason", "rotate the PSK")
	if applied.code != 0 {
		t.Fatalf("rotation apply exit = %d, stderr:\n%s", applied.code, applied.stderr)
	}
	if !strings.Contains(applied.stdout, "applied: wrote") {
		t.Fatalf("rotation should apply, got:\n%s", applied.stdout)
	}

	again := runCommand(t, "plan", intentPath,
		"--config", configPath, "--db", dbPath, "--swanctl-bin", bin)
	if again.code != 0 {
		t.Fatalf("plan after rotation exit = %d, stderr:\n%s", again.code, again.stderr)
	}
	if !strings.Contains(again.stdout, "no changes: the device already matches the intent") {
		t.Fatalf("the second plan must be empty, got:\n%s", again.stdout)
	}

	noop := runCommand(t, "apply", intentPath,
		"--config", configPath, "--db", dbPath, "--swanctl-bin", bin,
		"--reason", "confirm idempotence")
	if noop.code != 0 {
		t.Fatalf("second apply exit = %d, stderr:\n%s", noop.code, noop.stderr)
	}
	if !strings.Contains(noop.stdout, "no changes: nothing written") {
		t.Fatalf("the second apply must be a no-op, got:\n%s", noop.stdout)
	}

	ctx := context.Background()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var result string
	if err := s.DB().QueryRowContext(ctx,
		`SELECT result FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&result); err != nil {
		t.Fatalf("read audit result: %v", err)
	}
	if result != "noop" {
		t.Fatalf("the last audit result = %q, want noop", result)
	}

	// The store keeps hashes, never a secret value.
	database, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read database: %v", err)
	}
	for _, value := range []string{"primary-secret", "rotated-primary-secret"} {
		if bytes.Contains(database, []byte(value)) {
			t.Fatalf("database contains the secret value %q", value)
		}
	}
}

func TestDriftComparesAgainstAppliedPlanNotLastRead(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)
	socket := filepath.Join(dir, "charon.vici")
	serveFakeVici(t, socket, fakeVici{
		conns: []string{"hq-branch-primary", "hq-branch-backup"},
		sas: map[string]string{
			"hq-branch-primary": "ESTABLISHED",
			"hq-branch-backup":  "ESTABLISHED",
		},
	})

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}

	// An observe records a snapshot but must not become the drift baseline.
	if observed := runCommand(t, "observe", "--config", configPath, "--db", dbPath, "--vici-socket", socket); observed.code != 0 {
		t.Fatalf("observe exit = %d, stderr:\n%s", observed.code, observed.stderr)
	}
	ctx := context.Background()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	var snapshotsBefore int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM device_snapshots`).Scan(&snapshotsBefore); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	s.Close()
	if snapshotsBefore != 1 {
		t.Fatalf("observe should record one snapshot, got %d", snapshotsBefore)
	}

	clean := runCommand(t, "drift", "--config", configPath, "--db", dbPath, "--vici-socket", socket)
	s, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	var snapshotsAfter int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM device_snapshots`).Scan(&snapshotsAfter); err != nil {
		t.Fatalf("count snapshots after drift: %v", err)
	}
	s.Close()
	if snapshotsAfter != snapshotsBefore {
		t.Fatalf("drift must not add snapshots, %d -> %d", snapshotsBefore, snapshotsAfter)
	}
	if clean.code != 0 {
		t.Fatalf("clean drift exit = %d\nstdout:\n%s\nstderr:\n%s", clean.code, clean.stdout, clean.stderr)
	}
	for _, want := range []string{"config: matches the last applied plan", "hq-branch-primary  installed", "OK: no drift"} {
		if !strings.Contains(clean.stdout, want) {
			t.Fatalf("clean drift should contain %q:\n%s", want, clean.stdout)
		}
	}

	// Change the file out of band: drift must still compare with the applied
	// plan, not with the snapshot observe just wrote.
	managed, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	changed := strings.Replace(string(managed), "198.51.100.20", "198.51.100.21", -1)
	if changed == string(managed) {
		t.Fatal("test did not change the managed config")
	}
	if err := os.WriteFile(configPath, []byte(changed), 0o600); err != nil {
		t.Fatalf("write changed config: %v", err)
	}

	deviated := runCommand(t, "drift", "--config", configPath, "--db", dbPath, "--vici-socket", socket)
	if deviated.code == 0 {
		t.Fatalf("drift after a manual change must fail, got:\n%s", deviated.stdout)
	}
	for _, want := range []string{"config drift:", "update connection hq-branch-backup", "DRIFT:"} {
		if !strings.Contains(deviated.stdout, want) {
			t.Fatalf("drift output should contain %q:\n%s", want, deviated.stdout)
		}
	}
}

func TestDriftDetectsDaemonStateLoss(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)
	socket := filepath.Join(dir, "charon.vici")

	if result := applyTestIntent(t, configPath, dbPath, bin); result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}

	// The file is untouched; only the daemon lost one connection.
	serveFakeVici(t, socket, fakeVici{
		conns: []string{"hq-branch-primary"},
		sas:   map[string]string{"hq-branch-primary": "ESTABLISHED"},
	})

	result := runCommand(t, "drift", "--config", configPath, "--db", dbPath, "--vici-socket", socket)
	if result.code == 0 {
		t.Fatalf("drift must fail when the daemon lost a connection, got:\n%s", result.stdout)
	}
	for _, want := range []string{
		"config: matches the last applied plan",
		"daemon drift:",
		"connection hq-branch-backup is not loaded by the daemon",
		"DRIFT:",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("drift output should contain %q:\n%s", want, result.stdout)
		}
	}
}

func TestDriftWithoutBaselineFails(t *testing.T) {
	dir := t.TempDir()
	result := runCommand(t, "drift",
		"--config", filepath.Join(dir, "swanctl.conf"),
		"--db", filepath.Join(dir, "simpul.db"),
		"--vici-socket", filepath.Join(dir, "missing.vici"))
	if result.code != 1 {
		t.Fatalf("drift without a baseline exit = %d, stderr:\n%s", result.code, result.stderr)
	}
	if !strings.Contains(result.stderr, "no applied plan recorded") {
		t.Fatalf("drift should explain the missing baseline:\n%s", result.stderr)
	}
}

func TestHealthDeviationsOnlyReportsLoadedConnectionDifferences(t *testing.T) {
	applied := driver.Config{Connections: []driver.Connection{{Name: "expected"}}}
	health := driver.Health{Connections: []driver.ConnectionHealth{
		{Name: "expected", Loaded: true, State: driver.SAAbsent},
	}}
	if deviations := healthDeviations(applied, health); len(deviations) != 0 {
		t.Fatalf("a loaded trap with no SA is not drift: %v", deviations)
	}

	health.Connections = append(health.Connections, driver.ConnectionHealth{
		Name: "extra", Loaded: true, State: driver.SAInstalled,
	})
	deviations := healthDeviations(applied, health)
	if len(deviations) != 1 || !strings.Contains(deviations[0], "extra") {
		t.Fatalf("an unexpected loaded connection is drift: %v", deviations)
	}

	health.Connections = nil
	deviations = healthDeviations(applied, health)
	if len(deviations) != 1 || !strings.Contains(deviations[0], "expected is not loaded") {
		t.Fatalf("a missing connection is drift: %v", deviations)
	}
}
