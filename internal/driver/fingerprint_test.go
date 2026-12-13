package driver

import (
	"strings"
	"testing"
)

func fingerprintConfig() Config {
	return Config{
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
}

func TestFingerprintWithSecretsChangesOnlyWhenAValueHashChanges(t *testing.T) {
	config := fingerprintConfig()
	base := Fingerprint(config)
	first := FingerprintWithSecrets(config, map[string]string{"ike-tunnel": "aaaa"})
	second := FingerprintWithSecrets(config, map[string]string{"ike-tunnel": "bbbb"})

	if base == first || base == second {
		t.Fatalf("a secret fingerprint must change the plan id; base=%s first=%s second=%s", base, first, second)
	}
	if first == second {
		t.Fatalf("different secret hashes must produce different plan ids: %s", first)
	}
	if again := FingerprintWithSecrets(config, map[string]string{"ike-tunnel": "aaaa"}); again != first {
		t.Fatalf("the same fingerprint must be stable: %s != %s", again, first)
	}
	if got := FingerprintWithSecrets(config, nil); got != base {
		t.Fatalf("an empty fingerprint must fall back to the config id: %s != %s", got, base)
	}
}

func TestSecretRotationsShowsOnlyChangedHashPrefixes(t *testing.T) {
	applied := map[string]string{
		"ike-a": strings.Repeat("a", 64),
		"ike-b": strings.Repeat("b", 64),
	}
	current := map[string]string{
		"ike-a": strings.Repeat("c", 64),
		"ike-b": strings.Repeat("b", 64),
		"ike-c": strings.Repeat("d", 64),
	}

	changes := SecretRotations(applied, current)
	if len(changes) != 1 {
		t.Fatalf("want one rotation, got %+v", changes)
	}
	change := changes[0]
	if change.Kind != ChangeUpdate || change.Object != "secret ike-a" {
		t.Fatalf("unexpected change: %+v", change)
	}
	if len(change.Fields) != 1 || change.Fields[0].Field != "value hash" {
		t.Fatalf("unexpected field: %+v", change.Fields)
	}
	if change.Fields[0].Before != strings.Repeat("a", 12) || change.Fields[0].After != strings.Repeat("c", 12) {
		t.Fatalf("field should carry hash prefixes, got %+v", change.Fields[0])
	}
	if strings.Contains(change.Fields[0].Before, strings.Repeat("a", 13)) {
		t.Fatal("the field must not carry a full hash")
	}
}
