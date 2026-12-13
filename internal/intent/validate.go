package intent

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Problem is one reason an intent was rejected. Code is a stable identifier
// tests and tooling can match on, Object names the offending item, and Detail
// explains the fix.
type Problem struct {
	Code   string
	Object string
	Detail string
}

func (p Problem) String() string {
	if p.Object == "" {
		return p.Code + ": " + p.Detail
	}
	return p.Code + ": " + p.Object + ": " + p.Detail
}

// SortProblems orders problems so that validate output is stable.
func SortProblems(problems []Problem) {
	sort.SliceStable(problems, func(i, j int) bool {
		if problems[i].Code != problems[j].Code {
			return problems[i].Code < problems[j].Code
		}
		if problems[i].Object != problems[j].Object {
			return problems[i].Object < problems[j].Object
		}
		return problems[i].Detail < problems[j].Detail
	})
}

// Validate checks the referential integrity of an intent: names are unique,
// policies point at groups that exist, tunnels have exactly two terminations,
// and every termination names a known device.
//
// Selector resolution (a group must derive at least one prefix) is enforced by
// package resolve, which owns the selector language, and reported by
// "simpul validate" alongside these problems.
func Validate(in *Intent) []Problem {
	var problems []Problem
	add := func(code, object, detail string) {
		problems = append(problems, Problem{Code: code, Object: object, Detail: detail})
	}

	devices := make(map[string]struct{}, len(in.Devices))
	for _, d := range in.Devices {
		if d.Name == "" {
			add("device.missing_name", "", "device entries need a name")
			continue
		}
		if _, dup := devices[d.Name]; dup {
			add("intent.duplicate_name", "device "+d.Name, "device names must be unique")
		}
		devices[d.Name] = struct{}{}
		if d.Site == "" {
			add("device.missing_site", d.Name, "device needs a site")
		}
	}

	prefixes := make(map[string]struct{}, len(in.Prefixes))
	for _, p := range in.Prefixes {
		if p.Name == "" {
			add("prefix.missing_name", "", "prefix entries need a name")
			continue
		}
		if _, dup := prefixes[p.Name]; dup {
			add("intent.duplicate_name", "prefix "+p.Name, "prefix names must be unique")
		}
		prefixes[p.Name] = struct{}{}
		if _, err := netip.ParsePrefix(p.CIDR); err != nil {
			add("prefix.invalid_cidr", p.Name, fmt.Sprintf("%q is not a CIDR prefix", p.CIDR))
		}
	}

	groups := make(map[string]struct{}, len(in.Groups))
	for _, g := range in.Groups {
		if g.Name == "" {
			add("group.missing_name", "", "group entries need a name")
			continue
		}
		if _, dup := groups[g.Name]; dup {
			add("intent.duplicate_name", "group "+g.Name, "group names must be unique")
		}
		groups[g.Name] = struct{}{}
		if strings.TrimSpace(g.Selector) == "" {
			add("group.missing_selector", g.Name, "group needs a selector such as tag:prod")
		}
	}

	tunnels := make(map[string]struct{}, len(in.Tunnels))
	for _, t := range in.Tunnels {
		if t.Name == "" {
			add("tunnel.missing_name", "", "tunnel entries need a name")
			continue
		}
		if _, dup := tunnels[t.Name]; dup {
			add("intent.duplicate_name", "tunnel "+t.Name, "tunnel names must be unique")
		}
		tunnels[t.Name] = struct{}{}
		if len(t.Terminations) != 2 {
			add("tunnel.termination_count", t.Name,
				fmt.Sprintf("tunnel needs exactly two terminations, found %d", len(t.Terminations)))
		}
		for _, term := range t.Terminations {
			if _, ok := devices[term.Device]; !ok {
				add("tunnel.unknown_device", t.Name,
					fmt.Sprintf("termination references unknown device %q", term.Device))
			}
			if strings.TrimSpace(term.Address) == "" {
				add("tunnel.missing_address", t.Name,
					fmt.Sprintf("termination on device %q needs an address", term.Device))
			}
		}
	}

	policies := make(map[string]struct{}, len(in.Policies))
	for _, p := range in.Policies {
		if p.Name == "" {
			add("policy.missing_name", "", "policy entries need a name")
			continue
		}
		if _, dup := policies[p.Name]; dup {
			add("intent.duplicate_name", "policy "+p.Name, "policy names must be unique")
		}
		policies[p.Name] = struct{}{}
		switch p.Action {
		case ActionAllow, ActionDeny:
		default:
			add("policy.invalid_action", p.Name,
				fmt.Sprintf("%q is not a supported action, use %q or %q", p.Action, ActionAllow, ActionDeny))
		}
		if p.Source != Any {
			if _, ok := groups[p.Source]; !ok {
				add("policy.unknown_group", p.Name,
					fmt.Sprintf("source references unknown group %q", p.Source))
			}
		}
		if p.Destination != Any {
			if _, ok := groups[p.Destination]; !ok {
				add("policy.unknown_group", p.Name,
					fmt.Sprintf("destination references unknown group %q", p.Destination))
			}
		}
		if p.Tunnel != "" {
			if _, ok := tunnels[p.Tunnel]; !ok {
				add("policy.unknown_tunnel", p.Name,
					fmt.Sprintf("references unknown tunnel %q", p.Tunnel))
			}
		}
	}

	SortProblems(problems)
	return problems
}
