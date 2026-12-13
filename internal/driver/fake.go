package driver

import (
	"context"
	"sync"
)

// Fake is an in-memory driver that stands in for a device, so the whole plan
// and apply flow can be tested without hardware. It holds state only because
// it plays the part of the device; a real driver keeps none.
type Fake struct {
	mu      sync.Mutex
	state   Config
	failErr error
	applied []Diff
}

// NewFake returns a fake device that starts in the given state.
func NewFake(initial Config) *Fake {
	return &Fake{state: cloneConfig(initial)}
}

// Name implements Driver.
func (f *Fake) Name() string { return "fake" }

// FailWith makes every call return err, to exercise error paths.
func (f *Fake) FailWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failErr = err
}

// Read returns a copy of the fake device's state.
func (f *Fake) Read(ctx context.Context, _ Device) (Observed, error) {
	if err := ctx.Err(); err != nil {
		return Observed{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return Observed{}, f.failErr
	}
	return cloneConfig(f.state), nil
}

// Plan diffs the fake device's state against want.
func (f *Fake) Plan(ctx context.Context, device Device, want Desired) (Diff, error) {
	observed, err := f.Read(ctx, device)
	if err != nil {
		return Diff{}, err
	}
	diff := Compare(observed, want)
	diff.Device = device
	return diff, nil
}

// Health reports every fake connection as loaded and installed, which is the
// steady state a test wants unless it supplies its own health report.
func (f *Fake) Health(ctx context.Context, _ Device) (Health, error) {
	if err := ctx.Err(); err != nil {
		return Health{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return Health{}, f.failErr
	}
	health := Health{Connections: make([]ConnectionHealth, 0, len(f.state.Connections))}
	for _, connection := range f.state.Connections {
		health.Connections = append(health.Connections, ConnectionHealth{
			Name:   connection.Name,
			Loaded: true,
			State:  SAInstalled,
		})
	}
	return health, nil
}

// Apply stores the desired state when the diff is not empty. An empty diff or
// a dry run changes nothing.
func (f *Fake) Apply(ctx context.Context, _ Device, diff Diff, opts ApplyOpts) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if opts.DryRun || diff.Empty() {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return f.failErr
	}
	f.state = diff.Want()
	f.applied = append(f.applied, diff)
	return nil
}

// Applied returns the diffs the fake device has applied.
func (f *Fake) Applied() []Diff {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Diff(nil), f.applied...)
}
