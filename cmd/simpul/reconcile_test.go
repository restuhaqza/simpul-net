package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/backoff"
	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/driver/strongswan"
	"github.com/restuhaqza/simpul-net/internal/store"
)

func TestAssessReconcileDecisionTable(t *testing.T) {
	baseline := driver.Config{Connections: []driver.Connection{
		{Name: "primary"}, {Name: "backup"},
	}}
	oneConnection := driver.Config{Connections: []driver.Connection{{Name: "primary"}}}
	healthErr := fmt.Errorf("vici socket unavailable")

	tests := []struct {
		name       string
		baseline   driver.Config
		diff       driver.Diff
		health     driver.Health
		healthErr  error
		wantAction reconcileAction
		wantReason string
	}{
		{
			name:       "daemon loaded nothing is repaired",
			baseline:   baseline,
			health:     driver.Health{},
			wantAction: reconcileRepair,
			wantReason: repairReasonNoLoadedState,
		},
		{
			name:       "empty baseline and empty daemon is clean",
			baseline:   driver.Config{},
			health:     driver.Health{},
			wantAction: reconcileClean,
		},
		{
			name:       "empty baseline with an extra loaded connection is drift",
			baseline:   driver.Config{},
			health:     driver.Health{Connections: []driver.ConnectionHealth{{Name: "extra", Loaded: true}}},
			wantAction: reconcileReport,
		},
		{
			name:     "a changed field is never repaired",
			baseline: baseline,
			diff: driver.Diff{Changes: []driver.Change{
				{Kind: driver.ChangeUpdate, Object: "connection primary"},
			}},
			health:     driver.Health{},
			wantAction: reconcileReport,
		},
		{
			name:     "one missing connection among several is never repaired",
			baseline: baseline,
			health: driver.Health{Connections: []driver.ConnectionHealth{
				{Name: "primary", Loaded: true, State: driver.SAInstalled},
			}},
			wantAction: reconcileReport,
		},
		{
			name:     "extra loaded connection is never repaired",
			baseline: baseline,
			health: driver.Health{Connections: []driver.ConnectionHealth{
				{Name: "primary", Loaded: true, State: driver.SAAbsent},
				{Name: "backup", Loaded: true, State: driver.SAAbsent},
				{Name: "other", Loaded: true, State: driver.SAInstalled},
			}},
			wantAction: reconcileReport,
		},
		{
			name:     "an idle loaded trap is not repaired",
			baseline: baseline,
			health: driver.Health{Connections: []driver.ConnectionHealth{
				{Name: "primary", Loaded: true, State: driver.SAAbsent},
				{Name: "backup", Loaded: true, State: driver.SAAbsent},
			}},
			wantAction: reconcileClean,
		},
		{
			name:       "a health error is never repaired",
			baseline:   baseline,
			healthErr:  healthErr,
			wantAction: reconcileReport,
		},
		{
			name:       "one connection baseline with no loaded state is repaired",
			baseline:   oneConnection,
			health:     driver.Health{},
			wantAction: reconcileRepair,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assessment := assessReconcile(test.baseline, test.diff, test.health, test.healthErr)
			if assessment.Action != test.wantAction {
				t.Fatalf("action = %v, want %v (reason %q)", assessment.Action, test.wantAction, assessment.Reason)
			}
			if assessment.Reason == "" {
				t.Fatal("every assessment needs a reason for the audit row")
			}
			if test.wantReason != "" && assessment.Reason != test.wantReason {
				t.Fatalf("reason = %q, want %q", assessment.Reason, test.wantReason)
			}
			if test.wantAction == reconcileReport && !strings.Contains(assessment.Reason, "automatically") {
				t.Fatalf("a reported drift must say why it is not written: %q", assessment.Reason)
			}
		})
	}
}

// swanctlStub is a stand-in swanctl that records each call and, on a load,
// writes the connection names the daemon would then have loaded.
type swanctlStub struct {
	bin   string
	log   string
	state string
}

func writeReconcileSwanctlStub(t *testing.T) swanctlStub {
	t.Helper()
	dir := t.TempDir()
	stub := swanctlStub{
		bin:   filepath.Join(dir, "swanctl"),
		log:   filepath.Join(dir, "calls.log"),
		state: filepath.Join(dir, "conns.state"),
	}
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >> '%s'
if [ "$1" = "--load-all" ]; then
  printf 'hq-branch-primary\nhq-branch-backup\n' > '%s'
fi
exit 0
`, stub.log, stub.state)
	if err := os.WriteFile(stub.bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write swanctl stub: %v", err)
	}
	return stub
}

func (s swanctlStub) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(s.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read swanctl calls: %v", err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (s swanctlStub) setLoaded(t *testing.T, connections ...string) {
	t.Helper()
	content := ""
	if len(connections) > 0 {
		content = strings.Join(connections, "\n") + "\n"
	}
	if err := os.WriteFile(s.state, []byte(content), 0o600); err != nil {
		t.Fatalf("write daemon state: %v", err)
	}
}

// serveStateVici serves health from a file so a test can change what the
// daemon reports between two calls. Each line is "name" or "name STATE".
func serveStateVici(t *testing.T, socket, statePath string) {
	t.Helper()
	serveViciListener(t, socket, func() fakeVici {
		data, err := os.ReadFile(statePath)
		if err != nil {
			return fakeVici{}
		}
		daemon := fakeVici{sas: make(map[string]string)}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			daemon.conns = append(daemon.conns, fields[0])
			if len(fields) > 1 {
				daemon.sas[fields[0]] = fields[1]
			}
		}
		return daemon
	})
}

// reconcileRun is the shared setup: a temp database, a managed file, a stub
// swanctl, and a vici socket fed from the stub's loaded state.
type reconcileRun struct {
	dir        string
	configPath string
	dbPath     string
	socket     string
	stub       swanctlStub
}

func newReconcileRun(t *testing.T) reconcileRun {
	t.Helper()
	setIntentSecrets(t)
	run := reconcileRun{dir: t.TempDir()}
	run.configPath = filepath.Join(run.dir, "swanctl.conf")
	run.dbPath = filepath.Join(run.dir, "simpul.db")
	run.socket = filepath.Join(run.dir, "charon.vici")
	run.stub = writeReconcileSwanctlStub(t)
	serveStateVici(t, run.socket, run.stub.state)
	return run
}

func (r reconcileRun) applyBaseline(t *testing.T) {
	t.Helper()
	result := runCommand(t, "apply", intentPath,
		"--config", r.configPath,
		"--db", r.dbPath,
		"--swanctl-bin", r.stub.bin,
		"--reason", "seed the baseline")
	if result.code != 0 {
		t.Fatalf("apply exit = %d, stderr:\n%s", result.code, result.stderr)
	}
}

func (r reconcileRun) reconcile(t *testing.T, extra ...string) runResult {
	t.Helper()
	args := append([]string{
		"reconcile", "--once",
		"--config", r.configPath,
		"--db", r.dbPath,
		"--swanctl-bin", r.stub.bin,
		"--vici-socket", r.socket,
	}, extra...)
	return runCommand(t, args...)
}

func TestReconcileRepairsLostDaemonStateWithAudit(t *testing.T) {
	run := newReconcileRun(t)
	run.applyBaseline(t)
	// The stub wrote the connections on apply. Then the daemon loses them.
	run.stub.setLoaded(t)
	before := len(run.stub.calls(t))

	result := run.reconcile(t, "--apply")
	if result.code != 0 {
		t.Fatalf("reconcile exit = %d\nstdout:\n%s\nstderr:\n%s", result.code, result.stdout, result.stderr)
	}
	for _, want := range []string{
		"daemon: no connections loaded",
		"repair: " + repairReasonNoLoadedState,
		"reason: " + repairReasonNoLoadedState,
		"(repairing)",
		"(repaired)",
		"OK: repaired and the device matches the last applied plan",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("reconcile output missing %q:\n%s", want, result.stdout)
		}
	}

	calls := run.stub.calls(t)
	if len(calls) != before+1 || !strings.Contains(calls[len(calls)-1], "--load-all") {
		t.Fatalf("repair must reload exactly once through swanctl, calls: %v", calls[before:])
	}

	ctx := context.Background()
	s, err := store.Open(ctx, run.dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()

	var (
		count              int
		planID, summary    string
		reason, resultText string
		baselinePlan       string
	)
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'reconcile'`).Scan(&count); err != nil {
		t.Fatalf("count reconcile rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("a repaired round must leave one audit row, got %d", count)
	}
	if err := s.DB().QueryRowContext(ctx, `
		SELECT plan_id, summary, reason, result FROM audit_log
		WHERE action = 'reconcile' ORDER BY id DESC LIMIT 1`).
		Scan(&planID, &summary, &reason, &resultText); err != nil {
		t.Fatalf("read reconcile audit row: %v", err)
	}
	if reason != repairReasonNoLoadedState {
		t.Fatalf("repair reason = %q, want %q", reason, repairReasonNoLoadedState)
	}
	if resultText != "repaired" {
		t.Fatalf("repair result = %q, want repaired", resultText)
	}
	if !strings.Contains(summary, "add connection hq-branch-primary") ||
		!strings.Contains(summary, "add secret ike-hq-branch-primary") {
		t.Fatalf("repair summary should describe the reloaded plan, got %q", summary)
	}
	if err := s.DB().QueryRowContext(ctx, `SELECT plan_id FROM applied_plans LIMIT 1`).Scan(&baselinePlan); err != nil {
		t.Fatalf("read applied plan: %v", err)
	}
	if planID != baselinePlan {
		t.Fatalf("audit plan id = %q, want the baseline %q", planID, baselinePlan)
	}
}

func TestReconcileWithoutApplyReportsAndWritesNothing(t *testing.T) {
	run := newReconcileRun(t)
	run.applyBaseline(t)
	managed, err := os.ReadFile(run.configPath)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	run.stub.setLoaded(t)
	before := len(run.stub.calls(t))

	result := run.reconcile(t)
	if result.code == 0 {
		t.Fatalf("report-only reconcile must exit non-zero, stdout:\n%s", result.stdout)
	}
	for _, want := range []string{
		"daemon: no connections loaded",
		"daemon drift:",
		"daemon has no loaded state",
		"DRIFT: 1 deviation from the last applied plan",
		"apply: off; a daemon with no loaded state is repaired only with --apply",
		"reason: reconcile: --apply not set, repair not attempted",
		"(drift)",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("report-only output missing %q:\n%s", want, result.stdout)
		}
	}
	if calls := run.stub.calls(t); len(calls) != before {
		t.Fatalf("report-only reconcile must not reload, calls: %v", calls[before:])
	}
	after, err := os.ReadFile(run.configPath)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	if string(after) != string(managed) {
		t.Fatal("report-only reconcile must not write the managed file")
	}

	ctx := context.Background()
	s, err := store.Open(ctx, run.dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var reason, resultText string
	if err := s.DB().QueryRowContext(ctx, `
		SELECT reason, result FROM audit_log WHERE action = 'reconcile' ORDER BY id DESC LIMIT 1`).
		Scan(&reason, &resultText); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if resultText != "drift" || !strings.Contains(reason, "--apply not set") {
		t.Fatalf("audit row = %q / %q", reason, resultText)
	}
}

func TestReconcileReportsOutOfBandFileChangeAndWritesNothing(t *testing.T) {
	run := newReconcileRun(t)
	run.applyBaseline(t)
	managed, err := os.ReadFile(run.configPath)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	changed := strings.Replace(string(managed), "198.51.100.20", "198.51.100.21", -1)
	if changed == string(managed) {
		t.Fatal("test did not change the managed config")
	}
	if err := os.WriteFile(run.configPath, []byte(changed), 0o600); err != nil {
		t.Fatalf("write changed config: %v", err)
	}
	before := len(run.stub.calls(t))

	result := run.reconcile(t, "--apply")
	if result.code == 0 {
		t.Fatalf("drift must exit non-zero, stdout:\n%s", result.stdout)
	}
	for _, want := range []string{
		"config drift:",
		"update connection hq-branch-backup",
		"apply: this drift is never repaired automatically",
		"reason: reconcile: the managed file differs from the applied plan",
		"(drift)",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("file-drift output missing %q:\n%s", want, result.stdout)
		}
	}
	if calls := run.stub.calls(t); len(calls) != before {
		t.Fatalf("out-of-band file drift must not reload, calls: %v", calls[before:])
	}
	after, err := os.ReadFile(run.configPath)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	if string(after) != changed {
		t.Fatal("out-of-band file drift must never be written automatically")
	}
}

func TestReconcileLeavesIdleTrapAlone(t *testing.T) {
	run := newReconcileRun(t)
	run.applyBaseline(t)
	run.stub.setLoaded(t, "hq-branch-primary", "hq-branch-backup")
	before := len(run.stub.calls(t))

	result := run.reconcile(t, "--apply")
	if result.code != 0 {
		t.Fatalf("an idle trap is clean, exit = %d\nstdout:\n%s\nstderr:\n%s", result.code, result.stdout, result.stderr)
	}
	for _, want := range []string{
		"daemon:",
		"hq-branch-primary  absent (loaded)",
		"OK: no drift from the last applied plan",
		"(clean)",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("idle output missing %q:\n%s", want, result.stdout)
		}
	}
	if calls := run.stub.calls(t); len(calls) != before {
		t.Fatalf("an idle trap must not be repaired, calls: %v", calls[before:])
	}
}

func TestReconcileRefusesDeviceWithoutBaseline(t *testing.T) {
	run := newReconcileRun(t)
	run.stub.setLoaded(t, "hq-branch-primary", "hq-branch-backup")
	before := len(run.stub.calls(t))

	result := run.reconcile(t, "--apply", "--device", "fresh-device")
	if result.code == 0 {
		t.Fatalf("a device without a baseline must exit non-zero, stdout:\n%s", result.stdout)
	}
	for _, want := range []string{
		"baseline: none",
		`NO BASELINE: device "fresh-device" has no applied plan; reconcile never repairs it`,
		"(no-baseline)",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Fatalf("no-baseline output missing %q:\n%s", want, result.stdout)
		}
	}
	if calls := run.stub.calls(t); len(calls) != before {
		t.Fatalf("a device without a baseline must never be written, calls: %v", calls[before:])
	}

	ctx := context.Background()
	s, err := store.Open(ctx, run.dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var reason, resultText string
	if err := s.DB().QueryRowContext(ctx, `
		SELECT reason, result FROM audit_log WHERE action = 'reconcile'`).
		Scan(&reason, &resultText); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if resultText != "no-baseline" || !strings.Contains(reason, "no applied plan baseline") {
		t.Fatalf("audit row = %q / %q", reason, resultText)
	}
}

// countingRunner proves a refused repair never reaches swanctl.
type countingRunner struct{ calls int }

func (r *countingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.calls++
	return nil, nil
}

func TestReconcileDoesNotRepairWhenTheAuditRowCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "swanctl.conf")
	ctx := context.Background()
	s, err := store.Open(ctx, filepath.Join(dir, "simpul.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	runner := &countingRunner{}
	target := strongswan.New(configPath)
	target.Runner = runner
	flags := reconcileOptions{
		deviceFlags: deviceFlags{config: configPath, bin: "swanctl", device: "hq-fw"},
		apply:       true,
		actor:       "unit-test",
	}
	applied := store.AppliedPlan{
		Device: "hq-fw",
		PlanID: "0123456789abcdef",
		Config: driver.Config{Connections: []driver.Connection{{Name: "hq-branch"}}},
	}

	var stdout, stderr bytes.Buffer
	outcome := reconcileRepairNow(ctx, s, target, flags, applied,
		reconcileAssessment{Action: reconcileRepair, Reason: repairReasonNoLoadedState}, &stdout, &stderr)
	if outcome.code == 0 {
		t.Fatal("a repair without an audit row must fail")
	}
	if runner.calls != 0 {
		t.Fatalf("the driver was called %d times without an audit row", runner.calls)
	}
	if !strings.Contains(stderr.String(), "refusing to repair") {
		t.Fatalf("stderr should explain the refusal, got:\n%s", stderr.String())
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("no config may be written, stat: %v", err)
	}
}

func TestReconcileLoopBacksOffTransientErrorsAndResets(t *testing.T) {
	tracker := backoff.NewTracker(backoff.Policy{Initial: time.Second, Max: 4 * time.Second})
	outcomes := []roundOutcome{
		roundResult(1, roundTransient),
		roundResult(1, roundTransient),
		roundResult(1, roundTransient),
		roundResult(0, roundOK),
		roundResult(1, roundTransient),
	}
	index := 0
	round := func(context.Context) roundOutcome {
		outcome := outcomes[index]
		index++
		return outcome
	}

	var waits []time.Duration
	sleep := func(_ context.Context, delay time.Duration) bool {
		waits = append(waits, delay)
		return len(waits) < len(outcomes)
	}

	code := reconcileLoop(context.Background(), round, 10*time.Second, tracker, "hq-fw", sleep, io.Discard, io.Discard)
	if code != 0 {
		t.Fatalf("loop exit = %d, want 0", code)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 10 * time.Second, time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("wait %d = %s, want %s; all waits %v", i, waits[i], want[i], waits)
		}
		if waits[i] <= 0 {
			t.Fatalf("wait %d is not positive: %v", i, waits)
		}
	}
}

func TestReconcileLoopStopsOnFatalError(t *testing.T) {
	tracker := backoff.NewTracker(backoff.Policy{Initial: time.Second, Max: time.Minute})
	slept := false
	round := func(context.Context) roundOutcome {
		return roundResult(1, roundFatal)
	}
	code := reconcileLoop(context.Background(), round, 30*time.Second, tracker, "hq-fw",
		func(context.Context, time.Duration) bool {
			slept = true
			return true
		}, io.Discard, io.Discard)
	if code != 1 {
		t.Fatalf("fatal loop exit = %d, want 1", code)
	}
	if slept {
		t.Fatal("a fatal error must stop the loop without another wait")
	}
}

func TestReconcileRoundClassifiesFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("vici failure is transient", func(t *testing.T) {
		run := newReconcileRun(t)
		run.applyBaseline(t)
		flags := reconcileOptions{
			deviceFlags: deviceFlags{
				config: run.configPath,
				bin:    run.stub.bin,
				vici:   filepath.Join(run.dir, "missing.vici"),
				device: "localhost",
				db:     run.dbPath,
			},
			actor: "unit-test",
		}
		s, err := store.Open(ctx, run.dbPath)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		defer s.Close()
		outcome := reconcileRound(ctx, s, newDriver(flags.deviceFlags), flags, io.Discard, io.Discard)
		if outcome.code != 1 || outcome.state != roundTransient {
			t.Fatalf("vici failure outcome = %+v, want transient", outcome)
		}
	})

	t.Run("invalid managed config is fatal", func(t *testing.T) {
		run := newReconcileRun(t)
		run.applyBaseline(t)
		if err := os.WriteFile(run.configPath, []byte("connections {\n"), 0o600); err != nil {
			t.Fatalf("write invalid config: %v", err)
		}
		flags := reconcileOptions{
			deviceFlags: deviceFlags{
				config: run.configPath,
				bin:    run.stub.bin,
				vici:   run.socket,
				device: "localhost",
				db:     run.dbPath,
			},
			actor: "unit-test",
		}
		s, err := store.Open(ctx, run.dbPath)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		defer s.Close()
		outcome := reconcileRound(ctx, s, newDriver(flags.deviceFlags), flags, io.Discard, io.Discard)
		if outcome.code != 1 || outcome.state != roundFatal {
			t.Fatalf("config failure outcome = %+v, want fatal", outcome)
		}
	})

	t.Run("closed store is fatal", func(t *testing.T) {
		run := newReconcileRun(t)
		run.applyBaseline(t)
		flags := reconcileOptions{
			deviceFlags: deviceFlags{
				config: run.configPath,
				bin:    run.stub.bin,
				vici:   run.socket,
				device: "localhost",
				db:     run.dbPath,
			},
			actor: "unit-test",
		}
		s, err := store.Open(ctx, run.dbPath)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		s.Close()
		outcome := reconcileRound(ctx, s, newDriver(flags.deviceFlags), flags, io.Discard, io.Discard)
		if outcome.code != 1 || outcome.state != roundFatal {
			t.Fatalf("store failure outcome = %+v, want fatal", outcome)
		}
	})
}
