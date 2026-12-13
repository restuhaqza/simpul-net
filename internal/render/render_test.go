package render

import (
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/intent"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

func TestRenderGolden(t *testing.T) {
	cases := []struct {
		name   string
		intent string
		golden string
	}{
		{"two-sites", "../../testdata/intent.yaml", "../../testdata/render/two-sites.golden"},
		{"minimal", "../../testdata/render/minimal.yaml", "../../testdata/render/minimal.golden"},
		{"custom-proposals", "../../testdata/render/custom-proposals.yaml", "../../testdata/render/custom-proposals.golden"},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			in, err := intent.Load(test.intent)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			config, err := Render(in)
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			text, err := Text(config)
			if err != nil {
				t.Fatalf("Text: %v", err)
			}

			if *updateGolden {
				if err := os.WriteFile(test.golden, []byte(text), 0o644); err != nil {
					t.Fatalf("update golden: %v", err)
				}
			}
			want, err := os.ReadFile(test.golden)
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			if text != string(want) {
				t.Fatalf("rendered config differs from %s\n--- got ---\n%s\n--- want ---\n%s", test.golden, text, want)
			}
		})
	}
}

// TestRenderEmitsOnlySecretReferences guards the rule that a rendered file can
// be committed: every secret line must point at an environment variable.
func TestRenderEmitsOnlySecretReferences(t *testing.T) {
	in, err := intent.Load("../../testdata/intent.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	config, err := Render(in)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	text, err := Text(config)
	if err != nil {
		t.Fatalf("Text: %v", err)
	}

	secretLines := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "secret =") {
			continue
		}
		secretLines++
		if !strings.HasPrefix(line, `secret = "%env:`) || !strings.HasSuffix(line, `%"`) {
			t.Errorf("secret line must reference an environment variable, got %q", line)
		}
	}
	if secretLines == 0 {
		t.Fatal("expected at least one secret reference in the rendered config")
	}
}

func TestRenderRejectsInvalidIntent(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*intent.Intent)
		want   string
	}{
		{
			name: "tunnel without policy",
			mutate: func(in *intent.Intent) {
				in.Policies = nil
			},
			want: "no policy references it",
		},
		{
			name: "policy uses any",
			mutate: func(in *intent.Intent) {
				in.Policies[0].Source = intent.Any
			},
			want: "cannot become a traffic selector",
		},
		{
			name: "literal secret",
			mutate: func(in *intent.Intent) {
				in.Tunnels[0].PSKRef = "s3cr3t-value"
			},
			want: "must look like env:NAME",
		},
		{
			name: "terminations at the same site",
			mutate: func(in *intent.Intent) {
				in.Devices[1].Site = in.Devices[0].Site
			},
			want: "both terminations are at site",
		},
		{
			name: "prefix outside both sites",
			mutate: func(in *intent.Intent) {
				in.Prefixes = append(in.Prefixes, intent.Prefix{
					Name: "far-net", CIDR: "10.3.0.0/24", Site: "site-c", Tags: []string{"prod"},
				})
				in.Groups = append(in.Groups, intent.Group{Name: "far", Owner: "net", Selector: "site:site-c"})
				in.Policies = append(in.Policies, intent.Policy{
					Name: "p2", Order: 20, Action: intent.ActionAllow,
					Source: "far", Destination: "b", Services: []string{"tcp/443"}, Tunnel: "t",
				})
			},
			want: "neither termination covers",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			in := renderBaseIntent()
			if _, err := Render(in); err != nil {
				t.Fatalf("baseline should render, got: %v", err)
			}

			test.mutate(in)
			_, err := Render(in)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q should contain %q", err, test.want)
			}
		})
	}
}

func TestTextIsDeterministic(t *testing.T) {
	in := renderBaseIntent()
	in.Tunnels = append(in.Tunnels, intent.Tunnel{
		Name:   "another",
		PSKRef: "env:OTHER_PSK",
		Terminations: []intent.Termination{
			{Device: "b", Address: "192.0.2.2"},
			{Device: "a", Address: "192.0.2.1"},
		},
	})
	in.Policies = append(in.Policies, intent.Policy{
		Name: "p2", Order: 20, Action: intent.ActionAllow,
		Source: "b", Destination: "a", Services: []string{"tcp/443"}, Tunnel: "another",
	})

	config, err := Render(in)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	first, err := Text(config)
	if err != nil {
		t.Fatalf("Text: %v", err)
	}
	second, err := Text(config)
	if err != nil {
		t.Fatalf("Text: %v", err)
	}
	if first != second {
		t.Fatal("rendering the same config twice must produce identical text")
	}
	if !strings.Contains(first, "another {") || !strings.Contains(first, "t {") {
		t.Fatalf("expected both connections in output:\n%s", first)
	}
	if strings.Index(first, "another {") > strings.Index(first, "t {") {
		t.Fatal("connections should be ordered by name")
	}
}

func renderBaseIntent() *intent.Intent {
	return &intent.Intent{
		Devices: []intent.Device{
			{Name: "a", Site: "site-a", Address: "192.0.2.1"},
			{Name: "b", Site: "site-b", Address: "192.0.2.2"},
		},
		Prefixes: []intent.Prefix{
			{Name: "a-net", CIDR: "10.1.0.0/24", Site: "site-a", Tags: []string{"prod"}},
			{Name: "b-net", CIDR: "10.2.0.0/24", Site: "site-b", Tags: []string{"prod"}},
		},
		Groups: []intent.Group{
			{Name: "a", Owner: "net", Selector: "site:site-a"},
			{Name: "b", Owner: "net", Selector: "site:site-b"},
		},
		Tunnels: []intent.Tunnel{{
			Name:   "t",
			PSKRef: "env:PSK",
			Terminations: []intent.Termination{
				{Device: "a", Address: "192.0.2.1"},
				{Device: "b", Address: "192.0.2.2"},
			},
		}},
		Policies: []intent.Policy{{
			Name: "p", Order: 10, Action: intent.ActionAllow,
			Source: "a", Destination: "b", Services: []string{"tcp/443"}, Tunnel: "t",
		}},
	}
}
