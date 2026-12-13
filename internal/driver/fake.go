package driver

import (
	"context"
	"fmt"
	"sync"
)

// Fake is an in-memory Driver for tests. It keeps a state, computes plans
// against it, and remembers the plans it applied.
type Fake struct {
	mu      sync.Mutex
	state   State
	applied []Plan
	failErr error
}

// NewFake returns a driver that starts with the given state.
func NewFake(initial State) *Fake {
	return &Fake{state: cloneState(initial)}
}

// FailWith makes every subsequent call return err, to exercise error paths.
func (f *Fake) FailWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failErr = err
}

// Read returns a copy of the current state.
func (f *Fake) Read(ctx context.Context) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return State{}, f.failErr
	}
	return cloneState(f.state), nil
}

// Plan lists the removals and additions that turn the current state into the
// desired one. A policy whose definition changed is planned as a removal
// followed by an addition.
func (f *Fake) Plan(ctx context.Context, desired State) (Plan, error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return Plan{}, f.failErr
	}

	current := make(map[string]Policy, len(f.state.Policies))
	for _, policy := range f.state.Policies {
		current[policy.Name] = policy
	}

	var plan Plan
	for _, policy := range f.state.Policies {
		wanted, ok := findPolicy(desired.Policies, policy.Name)
		if !ok || !samePolicy(policy, wanted) {
			plan.Changes = append(plan.Changes, Change{Kind: ChangeRemove, Policy: policy})
		}
	}
	for _, policy := range desired.Policies {
		existing, ok := current[policy.Name]
		if !ok || !samePolicy(existing, policy) {
			plan.Changes = append(plan.Changes, Change{Kind: ChangeAdd, Policy: policy})
		}
	}
	return plan, nil
}

// Apply records the plan and updates the state. It refuses a change it cannot
// apply rather than silently ignoring it.
func (f *Fake) Apply(ctx context.Context, plan Plan) (State, error) {
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return State{}, f.failErr
	}

	for _, change := range plan.Changes {
		switch change.Kind {
		case ChangeAdd:
			f.state.Policies = upsertPolicy(f.state.Policies, clonePolicy(change.Policy))
		case ChangeRemove:
			f.state.Policies = deletePolicy(f.state.Policies, change.Policy.Name)
		default:
			return State{}, fmt.Errorf("fake driver: unknown change kind %q", change.Kind)
		}
	}

	f.applied = append(f.applied, ClonePlan(plan))
	return cloneState(f.state), nil
}

// Applied returns copies of the plans applied so far.
func (f *Fake) Applied() []Plan {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Plan, len(f.applied))
	for i, plan := range f.applied {
		out[i] = ClonePlan(plan)
	}
	return out
}

// ClonePlan deep copies a plan so callers cannot mutate driver history.
func ClonePlan(plan Plan) Plan {
	cloned := Plan{Changes: make([]Change, len(plan.Changes))}
	for i, change := range plan.Changes {
		cloned.Changes[i] = change
		cloned.Changes[i].Policy = clonePolicy(change.Policy)
	}
	return cloned
}

func clonePolicy(policy Policy) Policy {
	cloned := policy
	cloned.Services = append([]string(nil), policy.Services...)
	return cloned
}

func cloneState(state State) State {
	cloned := State{Policies: make([]Policy, len(state.Policies))}
	for i, policy := range state.Policies {
		cloned.Policies[i] = clonePolicy(policy)
	}
	return cloned
}

func findPolicy(policies []Policy, name string) (Policy, bool) {
	for _, policy := range policies {
		if policy.Name == name {
			return policy, true
		}
	}
	return Policy{}, false
}

func samePolicy(a, b Policy) bool {
	if a.Name != b.Name || a.Source != b.Source || a.Destination != b.Destination {
		return false
	}
	if len(a.Services) != len(b.Services) {
		return false
	}
	for i := range a.Services {
		if a.Services[i] != b.Services[i] {
			return false
		}
	}
	return true
}

func upsertPolicy(policies []Policy, policy Policy) []Policy {
	for i := range policies {
		if policies[i].Name == policy.Name {
			policies[i] = policy
			return policies
		}
	}
	return append(policies, policy)
}

func deletePolicy(policies []Policy, name string) []Policy {
	out := policies[:0]
	for _, policy := range policies {
		if policy.Name != name {
			out = append(out, policy)
		}
	}
	return out
}
