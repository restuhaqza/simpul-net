package policy

import (
	"testing"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

// baseIntent is a valid intent. hq-prod and branch-prod deliberately share the
// selector "tag:prod" so duplicate detection can be tested by selector rather
// than by group name.
func baseIntent() *intent.Intent {
	return &intent.Intent{
		Groups: []intent.Group{
			{Name: "hq-prod", Owner: "network-team", Selector: "tag:prod"},
			{Name: "branch-prod", Owner: "branch-it", Selector: "tag:prod"},
			{Name: "office", Owner: "branch-it", Selector: "tag:office"},
		},
		Policies: []intent.Policy{
			{
				Name: "allow-web", Order: 10, Action: intent.ActionAllow,
				Source: "hq-prod", Destination: "office", Services: []string{"tcp/443"},
			},
			{
				Name: "deny-default", Order: 30, Action: intent.ActionDeny,
				Source: intent.Any, Destination: intent.Any,
			},
		},
	}
}

func TestCheckAcceptsValidIntent(t *testing.T) {
	if problems := Check(baseIntent()); len(problems) != 0 {
		t.Fatalf("expected no problems, got: %v", problems)
	}
}

func TestCheckRules(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*intent.Intent)
		code   string
		want   bool // true when the rule should fire
	}{
		{
			name: "allow any to any is rejected",
			mutate: func(in *intent.Intent) {
				in.Policies = append(in.Policies, intent.Policy{
					Name: "open", Order: 40, Action: intent.ActionAllow,
					Source: intent.Any, Destination: intent.Any, Services: []string{"tcp/443"},
				})
			},
			code: "policy.allow_any_any",
			want: true,
		},
		{
			name: "deny any to any is allowed",
			mutate: func(in *intent.Intent) {
				// baseline already contains this policy
			},
			code: "policy.allow_any_any",
			want: false,
		},
		{
			name: "allow without services is rejected",
			mutate: func(in *intent.Intent) {
				in.Policies[0].Services = nil
			},
			code: "policy.allow_services_required",
			want: true,
		},
		{
			name: "allow with service any is rejected",
			mutate: func(in *intent.Intent) {
				in.Policies[0].Services = []string{"tcp/443", "any"}
			},
			code: "policy.allow_services_required",
			want: true,
		},
		{
			name: "allow with explicit services passes",
			mutate: func(in *intent.Intent) {
				in.Policies[0].Services = []string{"tcp/443", "udp/53"}
			},
			code: "policy.allow_services_required",
			want: false,
		},
		{
			name: "group without owner is rejected",
			mutate: func(in *intent.Intent) {
				in.Groups[2].Owner = " "
			},
			code: "group.owner_required",
			want: true,
		},
		{
			name: "second allow with same order and selectors is rejected",
			mutate: func(in *intent.Intent) {
				in.Policies = append(in.Policies, intent.Policy{
					Name: "allow-web-again", Order: 10, Action: intent.ActionAllow,
					Source: "branch-prod", Destination: "office", Services: []string{"tcp/80"},
				})
			},
			code: "policy.duplicate_allow",
			want: true,
		},
		{
			name: "same selectors with another order is allowed",
			mutate: func(in *intent.Intent) {
				in.Policies = append(in.Policies, intent.Policy{
					Name: "allow-web-later", Order: 20, Action: intent.ActionAllow,
					Source: "branch-prod", Destination: "office", Services: []string{"tcp/80"},
				})
			},
			code: "policy.duplicate_allow",
			want: false,
		},
		{
			name: "same order with different selectors is allowed",
			mutate: func(in *intent.Intent) {
				in.Policies = append(in.Policies, intent.Policy{
					Name: "allow-office", Order: 10, Action: intent.ActionAllow,
					Source: "office", Destination: "hq-prod", Services: []string{"tcp/80"},
				})
			},
			code: "policy.duplicate_allow",
			want: false,
		},
		{
			name: "duplicate deny policies are allowed",
			mutate: func(in *intent.Intent) {
				in.Policies = append(in.Policies, intent.Policy{
					Name: "deny-default-copy", Order: 30, Action: intent.ActionDeny,
					Source: intent.Any, Destination: intent.Any,
				})
			},
			code: "policy.duplicate_allow",
			want: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := baseIntent()
			if problems := Check(in); len(problems) != 0 {
				t.Fatalf("baseline intent should pass, got: %v", problems)
			}

			test.mutate(in)
			found := false
			for _, problem := range Check(in) {
				if problem.Code == test.code {
					found = true
					break
				}
			}
			if found != test.want {
				t.Fatalf("rule %q fired=%v, want %v", test.code, found, test.want)
			}
		})
	}
}
