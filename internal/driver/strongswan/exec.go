package strongswan

import (
	"context"
	"os/exec"
)

// Runner runs an external command and returns its combined output. Tests
// replace it to exercise the driver without strongSwan installed.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// OSRunner runs commands on the host.
type OSRunner struct{}

// Run implements Runner with os/exec.
func (OSRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}
