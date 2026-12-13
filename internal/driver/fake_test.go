package driver

import (
	"context"
	"testing"
)

func TestFakeRunsTheWholeFlow(t *testing.T) {
	ctx := context.Background()
	fake := NewFake(Config{})
	device := Device{Name: "test"}

	want := Config{
		Connections: []Connection{{
			Name:        "tunnel",
			Version:     2,
			Proposals:   []string{"aes256-sha256-modp2048"},
			LocalAddrs:  []string{"192.0.2.1"},
			RemoteAddrs: []string{"192.0.2.2"},
			Local:       Auth{Method: "psk", ID: "192.0.2.1"},
			Remote:      Auth{Method: "psk", ID: "192.0.2.2"},
			Children: []Child{{
				Name:         "tunnel",
				LocalTS:      []string{"10.1.0.0/24"},
				RemoteTS:     []string{"10.2.0.0/24"},
				ESPProposals: []string{"aes256-sha256-modp2048"},
				StartAction:  "trap",
				DPDAction:    "restart",
			}},
		}},
		Secrets: []Secret{{Name: "ike-tunnel", ID: "192.0.2.1", Ref: "TUNNEL_PSK"}},
	}

	plan, err := fake.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("want 2 adds, got %s", plan.Summary())
	}

	if err := fake.Apply(ctx, device, plan, ApplyOpts{Reason: "test"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	observed, err := fake.Read(ctx, device)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if remaining := Compare(observed, want); !remaining.Empty() {
		t.Fatalf("fake should match desired after apply, got %s", remaining.Summary())
	}

	again, err := fake.Plan(ctx, device, want)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !again.Empty() {
		t.Fatalf("second plan should be empty, got %s", again.Summary())
	}
	if again.PlanID != plan.PlanID {
		t.Fatalf("the same desired config should keep its plan id, got %q then %q", plan.PlanID, again.PlanID)
	}
	if err := fake.Apply(ctx, device, again, ApplyOpts{}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fake.Applied()) != 1 {
		t.Fatalf("an empty diff must not be applied, got %d applied diffs", len(fake.Applied()))
	}
}
