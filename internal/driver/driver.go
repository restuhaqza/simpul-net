// Package driver defines how Simpul talks to the device that enforces a
// policy: read what is there, plan the difference, then apply it.
package driver

import "context"

// Policy is one rendered policy rule as the device sees it.
type Policy struct {
	Name        string
	Source      string
	Destination string
	Services    []string
}

// State is what a device currently enforces.
type State struct {
	Policies []Policy
}

// ChangeKind is why a change appears in a plan.
type ChangeKind string

const (
	ChangeAdd    ChangeKind = "add"
	ChangeRemove ChangeKind = "remove"
)

// Change is one unit of work for a device.
type Change struct {
	Kind   ChangeKind
	Policy Policy
}

// Plan is the difference between the device and the desired state.
type Plan struct {
	Changes []Change
}

// Empty reports whether applying the plan would change nothing.
func (p Plan) Empty() bool { return len(p.Changes) == 0 }

// Driver is implemented once per supported device family. Every method takes a
// context so callers can cancel a slow device.
type Driver interface {
	// Read returns what the device currently enforces.
	Read(ctx context.Context) (State, error)
	// Plan compares the device with desired and returns the changes needed.
	Plan(ctx context.Context, desired State) (Plan, error)
	// Apply sends the plan and returns the resulting state.
	Apply(ctx context.Context, plan Plan) (State, error)
}
