package intent

import (
	"strings"
	"testing"
)

func TestLoadAndValidateExampleIntent(t *testing.T) {
	in, err := Load("../../testdata/intent.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	counts := map[string][2]int{
		"devices":  {len(in.Devices), 3},
		"prefixes": {len(in.Prefixes), 7},
		"groups":   {len(in.Groups), 3},
		"tunnels":  {len(in.Tunnels), 2},
		"policies": {len(in.Policies), 3},
	}
	for section, gotWant := range counts {
		if gotWant[0] != gotWant[1] {
			t.Errorf("%s: got %d, want %d", section, gotWant[0], gotWant[1])
		}
	}

	if problems := Validate(in); len(problems) != 0 {
		t.Fatalf("example intent should be valid, got: %v", problems)
	}
}

func TestDecodeRejectsUnknownField(t *testing.T) {
	_, err := Decode(strings.NewReader(`
devices:
  - name: hq-fw-01
    site: hq
    mgmt_ip: 10.0.0.1
`))
	if err == nil {
		t.Fatal("expected an error for the unknown field mgmt_ip")
	}
	if !strings.Contains(err.Error(), "mgmt_ip") {
		t.Fatalf("error should name the unknown field, got: %v", err)
	}
}

func TestValidateReportsCrossReferenceProblems(t *testing.T) {
	valid := func() *Intent {
		return &Intent{
			Devices:  []Device{{Name: "hq-fw-01", Site: "hq"}, {Name: "branch-fw-01", Site: "branch"}},
			Prefixes: []Prefix{{Name: "hq-web", CIDR: "10.10.0.0/24", Site: "hq", Tags: []string{"prod"}}},
			Groups:   []Group{{Name: "hq-prod", Owner: "net", Selector: "tag:prod"}},
			Tunnels: []Tunnel{{
				Name: "hq-branch",
				Terminations: []Termination{
					{Device: "hq-fw-01", Address: "203.0.113.10"},
					{Device: "branch-fw-01", Address: "198.51.100.20"},
				},
			}},
			Policies: []Policy{{
				Name: "allow-web", Order: 10, Action: ActionAllow,
				Source: "hq-prod", Destination: "hq-prod", Services: []string{"tcp/443"},
			}},
		}
	}

	tests := []struct {
		name   string
		mutate func(*Intent)
		code   string
	}{
		{"policy names unknown source group", func(in *Intent) {
			in.Policies[0].Source = "missing"
		}, "policy.unknown_group"},
		{"policy names unknown destination group", func(in *Intent) {
			in.Policies[0].Destination = "missing"
		}, "policy.unknown_group"},
		{"tunnel with one termination", func(in *Intent) {
			in.Tunnels[0].Terminations = in.Tunnels[0].Terminations[:1]
		}, "tunnel.termination_count"},
		{"tunnel with three terminations", func(in *Intent) {
			in.Tunnels[0].Terminations = append(in.Tunnels[0].Terminations,
				Termination{Device: "hq-fw-01", Address: "203.0.113.12"})
		}, "tunnel.termination_count"},
		{"termination names unknown device", func(in *Intent) {
			in.Tunnels[0].Terminations[1].Device = "ghost-fw"
		}, "tunnel.unknown_device"},
		{"duplicate device name", func(in *Intent) {
			in.Devices[1].Name = in.Devices[0].Name
		}, "intent.duplicate_name"},
		{"prefix without valid cidr", func(in *Intent) {
			in.Prefixes[0].CIDR = "10.10.0.0"
		}, "prefix.invalid_cidr"},
		{"group without selector", func(in *Intent) {
			in.Groups[0].Selector = "  "
		}, "group.missing_selector"},
		{"policy with unknown action", func(in *Intent) {
			in.Policies[0].Action = "permit"
		}, "policy.invalid_action"},
		{"duplicate policy name", func(in *Intent) {
			in.Policies = append(in.Policies, in.Policies[0])
		}, "intent.duplicate_name"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := valid()
			if problems := Validate(in); len(problems) != 0 {
				t.Fatalf("baseline intent should be valid, got: %v", problems)
			}

			test.mutate(in)
			problems := Validate(in)
			if !hasCode(problems, test.code) {
				t.Fatalf("want problem %q, got: %v", test.code, problems)
			}
		})
	}
}

func hasCode(problems []Problem, code string) bool {
	for _, problem := range problems {
		if problem.Code == code {
			return true
		}
	}
	return false
}
