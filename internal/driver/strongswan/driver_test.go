package strongswan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/render"
)

type fakeRunner struct {
	calls  [][]string
	output string
	err    error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return []byte(f.output), f.err
}

func desiredConfig(t *testing.T) driver.Config {
	t.Helper()
	in, err := intent.Load("../../../testdata/intent.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	config, err := render.Render(in)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return config
}

func newTestDriver(t *testing.T, path string, runner Runner) *Driver {
	t.Helper()
	d := New(path)
	d.Runner = runner
	return d
}

func TestReadTreatsMissingFileAsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	d := newTestDriver(t, path, &fakeRunner{})

	observed, err := d.Read(context.Background(), driver.Device{Name: "localhost"})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(observed.Connections) != 0 || len(observed.Secrets) != 0 {
		t.Fatalf("missing file should read as empty state, got %+v", observed)
	}
}

func TestPlanApplyAndPlanAgain(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	runner := &fakeRunner{}
	d := newTestDriver(t, path, runner)
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	plan, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 4 {
		t.Fatalf("want 4 adds (2 connections, 2 secrets), got %d: %s", len(plan.Changes), plan.Summary())
	}
	for _, change := range plan.Changes {
		if change.Kind != driver.ChangeAdd {
			t.Fatalf("want only adds, got %s %s", change.Kind, change.Object)
		}
	}

	if err := d.Apply(ctx, device, plan, driver.ApplyOpts{Reason: "test"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read written config: %v", err)
	}
	if !strings.Contains(string(written), "hq-branch-primary") {
		t.Fatalf("written config is missing the primary connection:\n%s", written)
	}
	if !strings.Contains(string(written), `secret = "%env:SIMPUL_PSK_HQ_BRANCH%"`) {
		t.Fatalf("written config must reference the secret, got:\n%s", written)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("want one reload, got %v", runner.calls)
	}
	reload := runner.calls[0]
	if reload[0] != "swanctl" || reload[1] != "--load-all" || reload[2] != "--file" || reload[3] != path {
		t.Fatalf("unexpected reload command: %v", reload)
	}

	again, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !again.Empty() {
		t.Fatalf("config on disk should already match intent, got: %s", again.Summary())
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	runner := &fakeRunner{}
	d := newTestDriver(t, path, runner)
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	plan, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if err := d.Apply(ctx, device, plan, driver.ApplyOpts{Reason: "first"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	beforeData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	callsBefore := len(runner.calls)

	second, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !second.Empty() {
		t.Fatalf("second plan must be empty, got: %s", second.Summary())
	}

	if err := d.Apply(ctx, device, second, driver.ApplyOpts{Reason: "second"}); err != nil {
		t.Fatalf("second Apply: %v", err)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	afterData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(beforeData) != string(afterData) {
		t.Fatal("a second apply must not rewrite the config")
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("a second apply must not touch the file")
	}
	if len(runner.calls) != callsBefore {
		t.Fatalf("a second apply must not reload, calls went from %d to %d", callsBefore, len(runner.calls))
	}
}

func TestApplyWritesBackup(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	original := "# previous configuration\nconnections {\n}\n\nsecrets {\n}\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	runner := &fakeRunner{}
	d := newTestDriver(t, path, runner)
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	plan, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if err := d.Apply(ctx, device, plan, driver.ApplyOpts{Reason: "test"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(backup) != original {
		t.Fatalf("backup should hold the previous config, got:\n%s", backup)
	}
}

func TestApplyRestoresConfigWhenReloadFails(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	original := "# previous configuration\nconnections {\n}\n\nsecrets {\n}\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	runner := &fakeRunner{err: errors.New("charon not running"), output: "connecting to 'unix:///var/run/charon.vici' failed"}
	d := newTestDriver(t, path, runner)
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	plan, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	err = d.Apply(ctx, device, plan, driver.ApplyOpts{Reason: "test"})
	if err == nil {
		t.Fatal("expected Apply to fail when reload fails")
	}
	if !strings.Contains(err.Error(), "charon not running") {
		t.Fatalf("error should include the reload failure, got: %v", err)
	}
	if !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("error should say the previous config came back, got: %v", err)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(restored) != original {
		t.Fatalf("failed apply must restore the previous config, got:\n%s", restored)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("want a reload attempt before and after restoring, got %v", runner.calls)
	}
}

func TestApplyDryRunChangesNothing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	runner := &fakeRunner{}
	d := newTestDriver(t, path, runner)
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	plan, err := d.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if err := d.Apply(ctx, device, plan, driver.ApplyOpts{DryRun: true}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run must not write the config, stat returned: %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry run must not reload, got %v", runner.calls)
	}
}

func TestPlanReportsStructuredUpdate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "swanctl.conf")
	d := newTestDriver(t, path, &fakeRunner{})
	device := driver.Device{Name: "localhost"}
	want := desiredConfig(t)

	text, err := render.Text(want)
	if err != nil {
		t.Fatalf("Text: %v", err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Change one traffic selector: the plan must name that field, not print a
	// text diff.
	changed := want
	changed.Connections = append([]driver.Connection(nil), want.Connections...)
	first := changed.Connections[0]
	first.Children = append([]driver.Child(nil), first.Children...)
	first.Children[0].LocalTS = append(append([]string(nil), first.Children[0].LocalTS...), "10.250.0.0/24")
	changed.Connections[0] = first

	plan, err := d.Plan(ctx, device, changed)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != driver.ChangeUpdate {
		t.Fatalf("want one update, got: %s", plan.Summary())
	}
	if plan.Changes[0].Object != "connection "+first.Name {
		t.Fatalf("unexpected object: %s", plan.Changes[0].Object)
	}
	fields := plan.Changes[0].Fields
	if len(fields) != 1 || !strings.HasSuffix(fields[0].Field, ".local_ts") {
		t.Fatalf("want a local_ts field diff, got %+v", fields)
	}
	if !strings.Contains(fields[0].After, "10.250.0.0/24") || strings.Contains(fields[0].Before, "10.250.0.0/24") {
		t.Fatalf("field diff should show the added prefix, got %+v", fields[0])
	}
}
