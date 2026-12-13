package strongswan

import (
	"strings"
	"testing"
)

func TestParseIgnoresUnknownKeysAndComments(t *testing.T) {
	config := `
# generated elsewhere
connections {
    tunnel-a {
        version = 2
        proposals = aes256-sha256-modp2048
        local_addrs = 203.0.113.5
        remote_addrs = 198.51.100.9
        local {
            auth = psk
            id = 203.0.113.5
        }
        remote {
            auth = psk
            id = 198.51.100.9
        }
        children {
            tunnel-a {
                local_ts = 10.1.0.0/24, 10.2.0.0/24
                remote_ts = 10.9.0.0/24
                esp_proposals = aes256gcm16-sha256-ecp256
                start_action = trap
                dpd_action = restart
                some_future_option = yes
            }
        }
        extra_block {
            ignored = true
        }
    }
}

secrets {
    ike-tunnel-a {
        id = 203.0.113.5
        secret = "%env:TUNNEL_A_PSK%"
    }
}
`
	parsed, err := parseConfig([]byte(config))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if len(parsed.Connections) != 1 {
		t.Fatalf("want one connection, got %d", len(parsed.Connections))
	}
	connection := parsed.Connections[0]
	if connection.Name != "tunnel-a" || connection.Version != 2 {
		t.Fatalf("unexpected connection header: %+v", connection)
	}
	if connection.Local.ID != "203.0.113.5" || connection.Remote.ID != "198.51.100.9" {
		t.Fatalf("unexpected identities: %+v", connection)
	}
	if len(connection.Children) != 1 {
		t.Fatalf("want one child, got %d", len(connection.Children))
	}
	child := connection.Children[0]
	if strings.Join(child.LocalTS, ",") != "10.1.0.0/24,10.2.0.0/24" {
		t.Fatalf("unexpected local_ts: %v", child.LocalTS)
	}
	if len(parsed.Secrets) != 1 || parsed.Secrets[0].Ref != "TUNNEL_A_PSK" {
		t.Fatalf("secret reference should be unwrapped, got %+v", parsed.Secrets)
	}
}

func TestParseRejectsUnbalancedBraces(t *testing.T) {
	if _, err := parseConfig([]byte("connections {\n    tunnel-a {\n")); err == nil {
		t.Fatal("expected an error for an unclosed block")
	}
	if _, err := parseConfig([]byte("}\n")); err == nil {
		t.Fatal("expected an error for a stray closing brace")
	}
}

func TestParseKeepsLiteralSecretForDiff(t *testing.T) {
	parsed, err := parseConfig([]byte("secrets {\n    s {\n        id = 1.2.3.4\n        secret = \"plain-text-psk\"\n    }\n}\n"))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if len(parsed.Secrets) != 1 {
		t.Fatalf("want one secret, got %d", len(parsed.Secrets))
	}
	if parsed.Secrets[0].Ref != "plain-text-psk" {
		t.Fatalf("a literal secret should be kept as written so it shows as a diff, got %q", parsed.Secrets[0].Ref)
	}
}
