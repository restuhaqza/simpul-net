package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/store"
)

const intentPath = "../../testdata/intent.yaml"

// setIntentSecrets provides the values the test intent's tunnels reference.
func setIntentSecrets(t *testing.T) {
	t.Helper()
	t.Setenv("SIMPUL_PSK_HQ_BRANCH", "primary-secret")
	t.Setenv("SIMPUL_PSK_HQ_BACKUP", "backup-secret")
}

// writeSwanctlStub writes a stand-in for the swanctl binary so Apply can be
// exercised through the real exec path without strongSwan installed.
func writeSwanctlStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "swanctl")
	script := "#!/bin/sh\necho \"stub swanctl $*\"\nexit 0\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write swanctl stub: %v", err)
	}
	return path
}

func TestRunPlanShowsWhatWouldChange(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"plan", intentPath,
		"--config", filepath.Join(dir, "swanctl.conf"),
		"--device", "hq-fw-01",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr:\n%s", code, stderr.String())
	}

	output := stdout.String()
	for _, want := range []string{
		"device: hq-fw-01 (strongswan)",
		"plan id: ",
		"add connection hq-branch-backup",
		"add connection hq-branch-primary",
		"add secret ike-hq-branch-primary",
		"4 changes",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("plan output should contain %q, got:\n%s", want, output)
		}
	}
	if strings.Contains(output, "no changes") {
		t.Errorf("plan against an empty device must show changes, got:\n%s", output)
	}
}

func TestRunApplyRequiresReason(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"apply", intentPath,
		"--config", configPath,
		"--db", dbPath,
		"--swanctl-bin", writeSwanctlStub(t),
	}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "--reason is required") {
		t.Fatalf("stderr should explain the missing reason, got:\n%s", stderr.String())
	}
	if _, err := os.Stat(configPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("apply without a reason must not write config, stat: %v", err)
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("apply without a reason must not open the audit database, stat: %v", err)
	}
}

func TestRunApplyWritesConfigAndAudits(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	apply := func() (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"apply", intentPath,
			"--config", configPath,
			"--db", dbPath,
			"--swanctl-bin", bin,
			"--reason", "rotate branch tunnel",
			"--actor", "unit-test",
		}, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	code, output, stderr := apply()
	if code != 0 {
		t.Fatalf("exit = %d\nstdout:\n%s\nstderr:\n%s", code, output, stderr)
	}

	written, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read applied config: %v", err)
	}
	if !strings.Contains(string(written), "hq-branch-primary") {
		t.Fatalf("applied config is missing the primary connection:\n%s", written)
	}
	if strings.Contains(string(written), "%env:SIMPUL_PSK_HQ_BRANCH%") == false {
		t.Fatalf("applied config must reference the secret, got:\n%s", written)
	}

	ctx := context.Background()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	defer s.Close()

	var actor, planID, summary, reason, result string
	if err := s.DB().QueryRowContext(ctx, `
		SELECT actor, plan_id, summary, reason, result FROM audit_log ORDER BY id LIMIT 1`).
		Scan(&actor, &planID, &summary, &reason, &result); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if actor != "unit-test" || reason != "rotate branch tunnel" || result != "applied" {
		t.Fatalf("audit row = actor %q reason %q result %q", actor, reason, result)
	}
	if planID == "" {
		t.Fatal("audit row should carry a plan id")
	}
	if !strings.Contains(summary, "add connection hq-branch-primary") {
		t.Fatalf("audit summary should describe the diff, got %q", summary)
	}

	// Applying the same intent again must change nothing and still be logged.
	code, output, stderr = apply()
	if code != 0 {
		t.Fatalf("second apply exit = %d\nstdout:\n%s\nstderr:\n%s", code, output, stderr)
	}
	if !strings.Contains(output, "no changes: nothing written") {
		t.Fatalf("second apply should report no changes, got:\n%s", output)
	}

	var count int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&count); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if count != 2 {
		t.Fatalf("each apply must be audited, got %d rows", count)
	}

	if err := s.DB().QueryRowContext(ctx, `
		SELECT result FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&result); err != nil {
		t.Fatalf("read latest audit row: %v", err)
	}
	if result != "noop" {
		t.Fatalf("a no-op apply should be logged as noop, got %q", result)
	}
}

func TestRunApplyDryRunWritesNothing(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	var stdout, stderr bytes.Buffer

	code := run([]string{
		"apply", intentPath,
		"--config", configPath,
		"--db", dbPath,
		"--swanctl-bin", writeSwanctlStub(t),
		"--reason", "preview",
		"--dry-run",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dry run: nothing written") {
		t.Fatalf("output should report the dry run, got:\n%s", stdout.String())
	}
	if _, err := os.Stat(configPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("dry run must not write config, stat: %v", err)
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("dry run must not write an audit row, stat: %v", err)
	}
}

func TestRunObserveShowsAppliedConfig(t *testing.T) {
	setIntentSecrets(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	dbPath := filepath.Join(dir, "simpul.db")
	bin := writeSwanctlStub(t)

	var applyOut, applyErr bytes.Buffer
	if code := run([]string{
		"apply", intentPath,
		"--config", configPath,
		"--db", dbPath,
		"--swanctl-bin", bin,
		"--reason", "seed",
	}, &applyOut, &applyErr); code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", code, applyErr.String())
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"observe", "--config", configPath, "--db", dbPath, "--vici-socket", filepath.Join(dir, "missing.vici")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("observe exit = %d, stderr:\n%s", code, stderr.String())
	}
	output := stdout.String()
	for _, want := range []string{
		"connections: 2",
		"hq-branch-primary",
		"secrets: 2",
		"ref=env:SIMPUL_PSK_HQ_BRANCH",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("observe output should contain %q, got:\n%s", want, output)
		}
	}
}

func TestRunObserveWithoutConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "missing.conf")
	var stdout, stderr bytes.Buffer

	code := run([]string{"observe", "--config", configPath, "--db", filepath.Join(dir, "simpul.db"), "--vici-socket", filepath.Join(dir, "missing.vici")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("observe exit = %d, stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "no configuration: the device enforces nothing yet") {
		t.Fatalf("observe should report empty state, got:\n%s", stdout.String())
	}
}

// TestRunApplyKeepsValidateBehaviour guards the promise that the P0 validate
// output did not change when plan and apply arrived.
func TestRunValidateOutputUnchanged(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", intentPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate exit = %d, stderr:\n%s", code, stderr.String())
	}
	output := stdout.String()
	if !strings.Contains(output, "devices=3 prefixes=7 groups=3 tunnels=2 policies=3") {
		t.Fatalf("validate summary changed:\n%s", output)
	}
	if !strings.Contains(output, "OK: intent is valid") || stderr.Len() != 0 {
		t.Fatalf("validate output changed:\nstdout:%s\nstderr:%s", output, stderr.String())
	}
}
