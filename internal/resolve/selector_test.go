package resolve

import (
	"errors"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

func testPrefixes() []intent.Prefix {
	return []intent.Prefix{
		{Name: "db", CIDR: "10.0.0.0/24", Site: "hq", Tags: []string{"prod", "db"}},
		{Name: "web", CIDR: "10.0.1.0/24", Site: "hq", Tags: []string{"prod", "web"}},
		{Name: "office", CIDR: "10.0.2.0/24", Site: "hq", Tags: []string{"office"}},
		{Name: "branch", CIDR: "10.1.0.0/24", Site: "branch", Tags: []string{"prod", "web"}},
	}
}

func TestSelectMatchesSelector(t *testing.T) {
	tests := []struct {
		expr string
		want []string
	}{
		{"tag:prod", []string{"db", "web", "branch"}},
		{"tag:prod AND tag:web", []string{"web", "branch"}},
		{"tag:web AND site:branch", []string{"branch"}},
		{"NOT tag:prod", []string{"office"}},
		{"tag:db OR tag:office", []string{"db", "office"}},
		{"(tag:db OR tag:web) AND site:hq", []string{"db", "web"}},
		{"tag:prod AND NOT tag:web", []string{"db"}},
		{"tag:prod and tag:web", []string{"web", "branch"}},
		{"tag:OFFICE", []string{"office"}},
	}

	for _, test := range tests {
		t.Run(test.expr, func(t *testing.T) {
			selector, err := ParseSelector(test.expr)
			if err != nil {
				t.Fatalf("ParseSelector: %v", err)
			}
			selected, err := selector.Select(testPrefixes())
			if err != nil {
				t.Fatalf("Select: %v", err)
			}

			var got []string
			for _, prefix := range selected {
				got = append(got, prefix.Name)
			}
			if strings.Join(got, ",") != strings.Join(test.want, ",") {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestParseSelectorRejectsBadExpressions(t *testing.T) {
	tests := []struct {
		expr string
		want string
	}{
		{"", "empty"},
		{"prod", "must look like"},
		{"tag:", "needs a value"},
		{"tag:prod AND", "ends early"},
		{"tag:prod tag:web", "unexpected"},
		{"(tag:prod", "missing closing parenthesis"},
		{"foo:bar", "unknown prefix"},
		{"AND tag:prod", "must look like"},
	}

	for _, test := range tests {
		t.Run(test.expr, func(t *testing.T) {
			_, err := ParseSelector(test.expr)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q should contain %q", err, test.want)
			}
		})
	}
}

func TestSelectTreatsEmptyResultAsError(t *testing.T) {
	selector, err := ParseSelector("tag:does-not-exist")
	if err != nil {
		t.Fatalf("ParseSelector: %v", err)
	}

	selected, err := selector.Select(testPrefixes())
	if selected != nil {
		t.Fatalf("expected no prefixes, got %v", selected)
	}
	if !errors.Is(err, ErrEmptySelection) {
		t.Fatalf("want ErrEmptySelection, got: %v", err)
	}
}
