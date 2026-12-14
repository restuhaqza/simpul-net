// Package backoff provides exponential backoff with per-device jitter for
// transient device failures.
package backoff

import (
	"errors"
	"math/rand"
	"sync"
	"time"
)

// Policy describes one device's retry curve. Initial is the first delay, Max
// caps every delay, and Jitter is the fraction of the delay that may be
// randomly added or removed (0.2 means plus or minus 20 percent).
type Policy struct {
	Initial time.Duration
	Max     time.Duration
	Jitter  float64
	// Random returns a value in [0,1). It is replaceable for deterministic
	// tests; the default uses math/rand.
	Random func() float64
}

// Validate rejects a policy that could produce a zero or inverted delay.
func (p Policy) Validate() error {
	if p.Initial <= 0 {
		return errors.New("backoff initial must be greater than zero")
	}
	if p.Max < p.Initial {
		return errors.New("backoff max must be at least the initial delay")
	}
	if p.Jitter < 0 || p.Jitter >= 1 {
		return errors.New("backoff jitter must be in [0, 1)")
	}
	return nil
}

// Delay returns the delay for a zero-based attempt. It doubles Initial up to
// Max and then applies jitter, still capped at Max.
func (p Policy) Delay(attempt int) time.Duration {
	delay := p.Initial
	for i := 0; i < attempt && delay < p.Max; i++ {
		delay *= 2
		if delay > p.Max {
			delay = p.Max
		}
	}
	if delay > p.Max {
		delay = p.Max
	}
	if p.Jitter > 0 {
		random := p.Random
		if random == nil {
			random = rand.Float64
		}
		factor := 1 + (random()*2-1)*p.Jitter
		delay = time.Duration(float64(delay) * factor)
	}
	if delay < 0 {
		return 0
	}
	if delay > p.Max {
		return p.Max
	}
	return delay
}

// State remembers the attempt count for one device.
type State struct {
	policy  Policy
	attempt int
}

// NewState returns a fresh state that starts at the initial delay.
func NewState(policy Policy) *State {
	return &State{policy: policy}
}

// Failure returns the next delay and advances the attempt.
func (s *State) Failure() time.Duration {
	delay := s.policy.Delay(s.attempt)
	s.attempt++
	return delay
}

// Success resets the device to the initial delay.
func (s *State) Success() {
	s.attempt = 0
}

// Tracker keeps one State per device, so a failing device cannot consume
// another device's retry budget.
type Tracker struct {
	mu     sync.Mutex
	policy Policy
	states map[string]*State
}

// NewTracker returns a tracker with the given policy.
func NewTracker(policy Policy) *Tracker {
	return &Tracker{policy: policy, states: make(map[string]*State)}
}

// Failure returns the next delay for the device.
func (t *Tracker) Failure(device string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	state := t.states[device]
	if state == nil {
		state = NewState(t.policy)
		t.states[device] = state
	}
	return state.Failure()
}

// Success resets the device's delay.
func (t *Tracker) Success(device string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	state := t.states[device]
	if state == nil {
		state = NewState(t.policy)
		t.states[device] = state
	}
	state.Success()
}
