package resolve

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

// GroupResolution is one group with the prefixes its selector derived.
type GroupResolution struct {
	Group    intent.Group
	Prefixes []intent.Prefix
}

// Error lists every group whose selector failed to parse or matched nothing.
type Error struct {
	Problems []error
}

func (e *Error) Error() string {
	messages := make([]string, len(e.Problems))
	for i, problem := range e.Problems {
		messages[i] = problem.Error()
	}
	return strings.Join(messages, "\n")
}

// Unwrap exposes the individual problems to errors.Is and errors.As.
func (e *Error) Unwrap() []error { return e.Problems }

// ResolveGroups compiles every group selector and derives its prefixes.
// Groups come back ordered by name. Any selector that fails to parse or
// matches no prefix is reported; a group that covers nothing is never treated
// as an empty group.
func ResolveGroups(in *intent.Intent) ([]GroupResolution, error) {
	resolutions := make([]GroupResolution, 0, len(in.Groups))
	var problems []error

	for _, group := range in.Groups {
		selector, err := ParseSelector(group.Selector)
		if err != nil {
			problems = append(problems, fmt.Errorf("group %q: %w", group.Name, err))
			continue
		}
		prefixes, err := selector.Select(in.Prefixes)
		if err != nil {
			problems = append(problems, fmt.Errorf("group %q: %w", group.Name, err))
			continue
		}
		resolutions = append(resolutions, GroupResolution{Group: group, Prefixes: prefixes})
	}

	sort.SliceStable(resolutions, func(i, j int) bool {
		return resolutions[i].Group.Name < resolutions[j].Group.Name
	})
	if len(problems) > 0 {
		return resolutions, &Error{Problems: problems}
	}
	return resolutions, nil
}

// sortPrefixes orders prefixes by network and then by name.
func sortPrefixes(prefixes []intent.Prefix) {
	sort.SliceStable(prefixes, func(i, j int) bool {
		a, aErr := netip.ParsePrefix(prefixes[i].CIDR)
		b, bErr := netip.ParsePrefix(prefixes[j].CIDR)
		switch {
		case aErr == nil && bErr == nil && a != b:
			return a.Addr().Compare(b.Addr()) < 0
		case aErr == nil && bErr != nil:
			return true
		case aErr != nil && bErr == nil:
			return false
		}
		return prefixes[i].Name < prefixes[j].Name
	})
}
