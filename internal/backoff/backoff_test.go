package backoff

import (
	"testing"
	"time"
)

func TestPolicyDelayDoublesAndCaps(t *testing.T) {
	policy := Policy{Initial: time.Second, Max: 8 * time.Second}
	if err := policy.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	for attempt, expected := range want {
		if got := policy.Delay(attempt); got != expected {
			t.Fatalf("Delay(%d) = %s, want %s", attempt, got, expected)
		}
	}
}

func TestPolicyJitterStaysWithinBounds(t *testing.T) {
	policy := Policy{Initial: time.Second, Max: 10 * time.Second, Jitter: 0.2}
	policy.Random = func() float64 { return 0 }
	if got := policy.Delay(0); got != 800*time.Millisecond {
		t.Fatalf("low jitter delay = %s, want 800ms", got)
	}
	policy.Random = func() float64 { return 1 }
	if got := policy.Delay(0); got != 1200*time.Millisecond {
		t.Fatalf("high jitter delay = %s, want 1.2s", got)
	}
}

func TestPolicyRejectsInvalidValues(t *testing.T) {
	for _, policy := range []Policy{
		{Initial: 0, Max: time.Second},
		{Initial: 2 * time.Second, Max: time.Second},
		{Initial: time.Second, Max: time.Second, Jitter: 1},
		{Initial: time.Second, Max: time.Second, Jitter: -0.1},
	} {
		if err := policy.Validate(); err == nil {
			t.Fatalf("policy %+v should be rejected", policy)
		}
	}
}

func TestTrackerIsPerDeviceAndResetsOnSuccess(t *testing.T) {
	policy := Policy{Initial: time.Second, Max: 4 * time.Second}
	tracker := NewTracker(policy)

	if got := tracker.Failure("a"); got != time.Second {
		t.Fatalf("a first failure = %s", got)
	}
	if got := tracker.Failure("a"); got != 2*time.Second {
		t.Fatalf("a second failure = %s", got)
	}
	if got := tracker.Failure("b"); got != time.Second {
		t.Fatalf("b first failure = %s, want its own state", got)
	}
	tracker.Success("a")
	if got := tracker.Failure("a"); got != time.Second {
		t.Fatalf("a after success = %s, want reset", got)
	}
}
