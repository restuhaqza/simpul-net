package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunValidateExampleIntent(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", filepath.Join("..", "..", "testdata", "intent.yaml")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit = %d, stderr:\n%s", code, stderr.String())
	}

	output := stdout.String()
	for _, want := range []string{
		"devices=3 prefixes=7 groups=3 tunnels=2 policies=3",
		"resolved groups:",
		"site:hq AND tag:prod -> 3 prefixes",
		"branch-jkt AND tag:prod -> 2 prefixes",
		"OK: intent is valid",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output should contain %q, got:\n%s", want, output)
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("expected empty stderr, got:\n%s", stderr.String())
	}
}

func TestRunValidateReportsGroupThatMatchesNothing(t *testing.T) {
	path := writeIntent(t, `
prefixes:
  - name: hq-web
    cidr: 10.10.0.0/24
    site: hq
    tags: [prod]
groups:
  - name: retired
    owner: network-team
    selector: tag:decommissioned
`)

	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", path}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout:\n%s", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), "matched no prefixes") {
		t.Errorf("stderr should explain the empty group, got:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), `group "retired"`) {
		t.Errorf("stderr should name the group, got:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "FAILED") {
		t.Errorf("stderr should report failure, got:\n%s", stderr.String())
	}
}

func TestRunValidateReportsPolicyProblem(t *testing.T) {
	path := writeIntent(t, `
groups:
  - name: hq-prod
    owner: network-team
    selector: tag:prod
policies:
  - name: open-door
    order: 10
    action: allow
    source: any
    destination: any
    services: [tcp/443]
`)

	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", path}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "policy.allow_any_any") {
		t.Errorf("stderr should include the rule code, got:\n%s", stderr.String())
	}
}

func TestRunValidateMissingFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", filepath.Join(t.TempDir(), "absent.yaml")}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "simpul validate:") {
		t.Errorf("stderr should explain the failure, got:\n%s", stderr.String())
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got, want := stdout.String(), "simpul version "+version+"\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"apply-everything"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("stderr should reject the command, got:\n%s", stderr.String())
	}
}

func TestRunValidateWithoutFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "usage: simpul validate") {
		t.Fatalf("stderr should print usage, got:\n%s", stderr.String())
	}
}

func writeIntent(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write intent: %v", err)
	}
	return path
}
