package strongswan

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/restuhaqza/simpul-net/internal/driver"
)

func TestSecretFingerprintHashesValues(t *testing.T) {
	t.Setenv("SIMPUL_TEST_PSK", "a secret value")
	first, err := SecretFingerprint([]driver.Secret{{Name: "ike-a", ID: "192.0.2.1", Ref: "SIMPUL_TEST_PSK"}})
	if err != nil {
		t.Fatalf("SecretFingerprint: %v", err)
	}
	second, err := SecretFingerprint([]driver.Secret{{Name: "ike-a", ID: "192.0.2.1", Ref: "SIMPUL_TEST_PSK"}})
	if err != nil {
		t.Fatalf("SecretFingerprint: %v", err)
	}
	if first["ike-a"] == "" || first["ike-a"] != second["ike-a"] {
		t.Fatalf("fingerprint must be stable, got %v and %v", first, second)
	}
	if strings.Contains(first["ike-a"], "a secret value") {
		t.Fatal("the fingerprint must not contain the value")
	}
	t.Setenv("SIMPUL_TEST_PSK", "another secret value")
	changed, err := SecretFingerprint([]driver.Secret{{Name: "ike-a", ID: "192.0.2.1", Ref: "SIMPUL_TEST_PSK"}})
	if err != nil {
		t.Fatalf("SecretFingerprint: %v", err)
	}
	if changed["ike-a"] == first["ike-a"] {
		t.Fatal("a changed value must change the fingerprint")
	}
}

func TestSecretFingerprintRejectsMissingValue(t *testing.T) {
	os.Unsetenv("SIMPUL_TEST_MISSING")
	_, err := SecretFingerprint([]driver.Secret{{Name: "ike-a", Ref: "SIMPUL_TEST_MISSING"}})
	if err == nil || !strings.Contains(err.Error(), "SIMPUL_TEST_MISSING") {
		t.Fatalf("expected an error naming the variable, got %v", err)
	}
}

func TestHealthUsesViciSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "charon.vici")
	serveFakeVici(t, socket, fakeViciState{
		conns: []string{"hq-branch"},
		saEvent: section("hq-branch",
			kv("state", "ESTABLISHED"),
			section("child-sas",
				section("hq-branch-2",
					kv("name", "hq-branch"),
					kv("state", "INSTALLED"),
				),
			),
		),
	})

	d := New(filepath.Join(t.TempDir(), "swanctl.conf"))
	d.ViciSocket = socket
	health, err := d.Health(context.Background(), driver.Device{Name: "test"})
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	entry, found := health.ByName()["hq-branch"]
	if !found {
		t.Fatalf("health should report hq-branch, got %+v", health)
	}
	if !entry.Loaded || entry.State != driver.SAInstalled {
		t.Fatalf("unexpected health entry: %+v", entry)
	}
}

func TestHealthReportsAbsentSAAndMissingSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "charon.vici")
	serveFakeVici(t, socket, fakeViciState{conns: []string{"hq-branch"}})

	d := New(filepath.Join(t.TempDir(), "swanctl.conf"))
	d.ViciSocket = socket
	health, err := d.Health(context.Background(), driver.Device{})
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if entry := health.ByName()["hq-branch"]; !entry.Loaded || entry.State != driver.SAAbsent {
		t.Fatalf("a loaded connection without an SA should be absent, got %+v", entry)
	}

	d.ViciSocket = filepath.Join(t.TempDir(), "missing.vici")
	if _, err := d.Health(context.Background(), driver.Device{}); err == nil {
		t.Fatal("expected Health to fail without a vici socket")
	}
}

func TestBuildHealthCombinesLoadedAndSAs(t *testing.T) {
	health := buildHealth(
		[]string{"installed", "idle"},
		[]SAInfo{
			{Name: "installed", State: "ESTABLISHED", Children: []ChildSAInfo{{Name: "installed", State: "INSTALLED"}}},
			{Name: "ike-only", State: "ESTABLISHED"},
		},
	)
	got := health.ByName()
	if entry := got["installed"]; !entry.Loaded || entry.State != driver.SAInstalled {
		t.Fatalf("installed entry = %+v", entry)
	}
	if entry := got["idle"]; !entry.Loaded || entry.State != driver.SAAbsent {
		t.Fatalf("idle entry = %+v", entry)
	}
	if entry := got["ike-only"]; entry.Loaded || entry.State != driver.SAEstablished {
		t.Fatalf("an SA without a loaded config must still report not loaded: %+v", entry)
	}
}

// fakeViciState is the reply a test daemon serves.
type fakeViciState struct {
	conns   []string
	saEvent []byte
}

// serveFakeVici runs a unix socket that speaks just enough vici for Health.
func serveFakeVici(t *testing.T, socket string, state fakeViciState) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				for {
					packetType, name, _, err := readPacket(conn)
					if err != nil {
						return
					}
					switch packetType {
					case viciEventRegister:
						if err := writeFrame(conn, []byte{viciEventConfirm}); err != nil {
							return
						}
					case viciCommand:
						switch name {
						case "list-conns":
							var body []byte
							for _, name := range state.conns {
								body = append(body, section(name)...)
							}
							event := append([]byte{viciEventMessage, byte(len("list-conn"))}, "list-conn"...)
							event = append(event, body...)
							if err := writeFrame(conn, event); err != nil {
								return
							}
							if err := writeFrame(conn, []byte{viciResponse}); err != nil {
								return
							}
						case "list-sas":
							if state.saEvent != nil {
								event := append([]byte{viciEventMessage, byte(len("list-sa"))}, "list-sa"...)
								event = append(event, state.saEvent...)
								if err := writeFrame(conn, event); err != nil {
									return
								}
							}
							if err := writeFrame(conn, []byte{viciResponse}); err != nil {
								return
							}
						}
					}
				}
			}()
		}
	}()
}

func section(name string, body ...[]byte) []byte {
	encoded := []byte{viciSectionStart, byte(len(name))}
	encoded = append(encoded, name...)
	for _, part := range body {
		encoded = append(encoded, part...)
	}
	return append(encoded, viciSectionEnd)
}

func kv(name, value string) []byte {
	encoded := []byte{viciKeyValue, byte(len(name))}
	encoded = append(encoded, name...)
	encoded = append(encoded, byte(len(value)>>8), byte(len(value)))
	return append(encoded, value...)
}
