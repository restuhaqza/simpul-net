package resolve

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

// TestResolveGroupsGolden resolves the example intent and compares the result
// with the checked-in golden file, so a change in selector behaviour shows up
// as a reviewable diff.
func TestResolveGroupsGolden(t *testing.T) {
	in, err := intent.Load(filepath.Join("..", "..", "testdata", "intent.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	resolutions, err := ResolveGroups(in)
	if err != nil {
		t.Fatalf("ResolveGroups: %v", err)
	}

	var output strings.Builder
	for _, resolution := range resolutions {
		parts := make([]string, len(resolution.Prefixes))
		for i, prefix := range resolution.Prefixes {
			parts[i] = fmt.Sprintf("%s %s", prefix.CIDR, prefix.Name)
		}
		fmt.Fprintf(&output, "%s | %s | %s\n",
			resolution.Group.Name, resolution.Group.Selector, strings.Join(parts, ", "))
	}

	goldenPath := filepath.Join("..", "..", "testdata", "resolve.golden")
	if *updateGolden {
		if err := os.WriteFile(goldenPath, []byte(output.String()), 0o644); err != nil {
			t.Fatalf("update golden: %v", err)
		}
	}

	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if output.String() != string(want) {
		t.Fatalf("resolved groups differ from golden file\n--- got ---\n%s\n--- want ---\n%s", output.String(), want)
	}
}

func TestResolveGroupsRejectsEmptyGroup(t *testing.T) {
	in := &intent.Intent{
		Prefixes: []intent.Prefix{{Name: "hq-web", CIDR: "10.10.0.0/24", Site: "hq", Tags: []string{"prod"}}},
		Groups: []intent.Group{
			{Name: "hq-prod", Owner: "net", Selector: "tag:prod"},
			{Name: "empty", Owner: "net", Selector: "tag:decommissioned"},
		},
	}

	resolutions, err := ResolveGroups(in)
	if err == nil {
		t.Fatal("an empty group must be an error")
	}
	if !errors.Is(err, ErrEmptySelection) {
		t.Fatalf("want ErrEmptySelection, got: %v", err)
	}
	if len(resolutions) != 1 || resolutions[0].Group.Name != "hq-prod" {
		t.Fatalf("the resolvable group should still be returned, got %v", resolutions)
	}

	var groupErr *Error
	if !errors.As(err, &groupErr) || len(groupErr.Problems) != 1 {
		t.Fatalf("want one resolution problem, got: %v", err)
	}
	if !strings.Contains(groupErr.Problems[0].Error(), `group "empty"`) {
		t.Fatalf("problem should name the group, got: %v", groupErr.Problems[0])
	}
}

func TestResolveGroupsSortsByNetwork(t *testing.T) {
	in := &intent.Intent{
		Prefixes: []intent.Prefix{
			{Name: "later", CIDR: "10.99.0.0/28", Site: "hq", Tags: []string{"prod"}},
			{Name: "earlier", CIDR: "10.10.0.0/24", Site: "hq", Tags: []string{"prod"}},
		},
		Groups: []intent.Group{{Name: "hq-prod", Owner: "net", Selector: "tag:prod"}},
	}

	resolutions, err := ResolveGroups(in)
	if err != nil {
		t.Fatalf("ResolveGroups: %v", err)
	}
	if got := resolutions[0].Prefixes[0].Name; got != "earlier" {
		t.Fatalf("prefixes should be ordered by network, got %q first", got)
	}
}
