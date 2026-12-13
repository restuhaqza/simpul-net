// Package policy holds Simpul's built-in policy rules. They are written so
// they can be checked without a device: they only look at the intent document.
package policy

import (
	"fmt"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

// Check applies Simpul's built-in policy rules and returns every violation.
//
// The rules are:
//   - an allow policy must not use any as both source and destination;
//   - an allow policy must name explicit services, not rely on any;
//   - every group needs an owner;
//   - no two allow policies may share the same order and the same selectors.
//
// Two policies share a selector when the groups they name have the same
// selector text (or both name any). Comparing selectors rather than group
// names catches two groups that happen to select the same prefixes.
func Check(in *intent.Intent) []intent.Problem {
	groups := make(map[string]intent.Group, len(in.Groups))
	for _, g := range in.Groups {
		groups[g.Name] = g
	}

	var problems []intent.Problem
	add := func(code, object, detail string) {
		problems = append(problems, intent.Problem{Code: code, Object: object, Detail: detail})
	}

	for _, g := range in.Groups {
		if strings.TrimSpace(g.Owner) == "" {
			add("group.owner_required", "group "+g.Name, "every group needs an owner")
		}
	}

	seen := make(map[string]string, len(in.Policies))
	for _, p := range in.Policies {
		if p.Action != intent.ActionAllow {
			continue
		}
		if p.Source == intent.Any && p.Destination == intent.Any {
			add("policy.allow_any_any", "policy "+p.Name,
				"allow policies must not use any as both source and destination")
		}
		if !hasExplicitServices(p.Services) {
			add("policy.allow_services_required", "policy "+p.Name,
				"allow policies must list explicit services such as tcp/443")
		}

		key := fmt.Sprintf("%d|%s|%s", p.Order, selectorKey(p.Source, groups), selectorKey(p.Destination, groups))
		if other, duplicate := seen[key]; duplicate {
			add("policy.duplicate_allow", "policy "+p.Name,
				fmt.Sprintf("allow policy repeats order %d and the selectors of %q", p.Order, other))
			continue
		}
		seen[key] = p.Name
	}

	intent.SortProblems(problems)
	return problems
}

// selectorKey describes what a policy source or destination selects.
func selectorKey(ref string, groups map[string]intent.Group) string {
	if ref == intent.Any {
		return intent.Any
	}
	group, ok := groups[ref]
	if !ok {
		return "group:" + ref
	}
	return "group:" + strings.Join(strings.Fields(group.Selector), " ")
}

// hasExplicitServices reports whether services names at least one concrete
// service and does not fall back to a wildcard.
func hasExplicitServices(services []string) bool {
	if len(services) == 0 {
		return false
	}
	for _, service := range services {
		service = strings.TrimSpace(service)
		if service == "" || strings.EqualFold(service, intent.Any) {
			return false
		}
	}
	return true
}
