package driver

import (
	"context"
	"testing"
)

func TestFakePlanAndApply(t *testing.T) {
	ctx := context.Background()
	fake := NewFake(State{})

	desired := State{Policies: []Policy{
		{Name: "allow-web", Source: "hq-prod", Destination: "branch-prod", Services: []string{"tcp/443"}},
	}}

	plan, err := fake.Plan(ctx, desired)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 1 || plan.Changes[0].Kind != ChangeAdd {
		t.Fatalf("want one add, got %+v", plan.Changes)
	}

	state, err := fake.Apply(ctx, plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(state.Policies) != 1 || state.Policies[0].Name != "allow-web" {
		t.Fatalf("state after apply = %+v", state)
	}

	plan, err = fake.Plan(ctx, desired)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !plan.Empty() {
		t.Fatalf("state already matches desired, got plan %+v", plan)
	}

	// Changing a service must show up as a removal followed by an addition.
	changed := State{Policies: []Policy{
		{Name: "allow-web", Source: "hq-prod", Destination: "branch-prod", Services: []string{"tcp/443", "tcp/8443"}},
	}}
	plan, err = fake.Plan(ctx, changed)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 2 || plan.Changes[0].Kind != ChangeRemove || plan.Changes[1].Kind != ChangeAdd {
		t.Fatalf("want remove then add, got %+v", plan.Changes)
	}

	if _, err := fake.Apply(ctx, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(fake.Applied()) != 2 {
		t.Fatalf("applied plans = %d, want 2", len(fake.Applied()))
	}

	// Removing everything leaves the device empty.
	plan, err = fake.Plan(ctx, State{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	state, err = fake.Apply(ctx, plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(state.Policies) != 0 {
		t.Fatalf("state should be empty, got %+v", state)
	}
}

func TestFakeReportsFailure(t *testing.T) {
	ctx := context.Background()
	fake := NewFake(State{})
	fake.FailWith(context.DeadlineExceeded)

	if _, err := fake.Read(ctx); err == nil {
		t.Fatal("expected Read to fail")
	}
	if _, err := fake.Plan(ctx, State{}); err == nil {
		t.Fatal("expected Plan to fail")
	}
	if _, err := fake.Apply(ctx, Plan{}); err == nil {
		t.Fatal("expected Apply to fail")
	}
}

func TestFakeRespectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := NewFake(State{}).Read(ctx); err == nil {
		t.Fatal("expected a cancelled context to fail Read")
	}
}
