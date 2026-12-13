package strongswan

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/restuhaqza/simpul-net/internal/driver"
	"github.com/restuhaqza/simpul-net/internal/intent"
	"github.com/restuhaqza/simpul-net/internal/render"
)

// TestIntegrationDockerTunnel drives the driver against a real charon. It is
// opt-in because it builds an image and starts privileged containers:
//
//	SIMPUL_DOCKER_TESTS=1 go test ./internal/driver/strongswan -run Integration -v
//
// The two peers run strongSwan's userland IPsec backend so the test also works
// on kernels that do not build ESP in (CONFIG_INET_ESP=n), which includes the
// sandbox this was developed in. IKE, ESP, and swanctl still run for real.
func TestIntegrationDockerTunnel(t *testing.T) {
	if os.Getenv("SIMPUL_DOCKER_TESTS") != "1" {
		t.Skip("set SIMPUL_DOCKER_TESTS=1 to run the Docker integration test")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is required: %v", err)
	}
	if out, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		t.Fatalf("docker is not usable: %v\n%s", err, out)
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Fatalf("/dev/net/tun is required by the libipsec backend: %v", err)
	}

	const (
		secretName  = "SIMPUL_IT_PSK"
		secretValue = "simpul-integration-secret"
	)
	t.Setenv(secretName, secretValue)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	network := "simpul-it-" + suffix
	peerA := "simpul-it-a-" + suffix
	peerB := "simpul-it-b-" + suffix

	// A random /24 inside the benchmarking range keeps parallel checkouts from
	// colliding on a fixed Docker subnet.
	octet := 1 + rand.Intn(254)
	subnet := fmt.Sprintf("198.18.%d.0/24", octet)
	addrA := fmt.Sprintf("198.18.%d.10", octet)
	addrB := fmt.Sprintf("198.18.%d.20", octet)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	t.Cleanup(func() {
		dockerIgnore("rm", "-f", peerA, peerB)
		dockerIgnore("network", "rm", network)
	})

	build := filepath.Join("testdata", "docker")
	docker(t, "build", "-q", "-t", integrationImage, build)
	docker(t, "network", "create", "--subnet", subnet, network)

	// Each peer gets its own directory mounted at the same absolute path, so
	// a --file argument is valid both on the host and inside the container.
	dirA := t.TempDir()
	dirB := t.TempDir()
	// The vici socket is created inside the container's /run. Mounting a host
	// directory there lets this test dial it directly from the host.
	runA := t.TempDir()
	for _, peer := range []struct{ name, ip, dir, run string }{
		{peerA, addrA, dirA, runA},
		{peerB, addrB, dirB, ""},
	} {
		args := []string{"run", "-d",
			"--name", peer.name,
			"--network", network,
			"--ip", peer.ip,
			"--cap-add", "NET_ADMIN",
			"--device", "/dev/net/tun",
			"-v", peer.dir + ":" + peer.dir}
		if peer.run != "" {
			args = append(args, "-v", peer.run+":/run")
		}
		args = append(args, integrationImage)
		docker(t, args...)
	}
	waitFor(t, "charon on peer A", func() error { return swanctlStats(peerA) })
	waitFor(t, "charon on peer B", func() error { return swanctlStats(peerB) })
	// The socket is owned by root inside the container. The test process runs
	// as the host user, so it needs read access to connect.
	docker(t, "exec", peerA, "chmod", "777", "/run/charon.vici")

	// Addresses inside each traffic selector give the ping a source and a
	// destination that must cross the tunnel.
	docker(t, "exec", peerA, "ip", "addr", "replace", "10.10.0.1/24", "dev", "lo")
	docker(t, "exec", peerB, "ip", "addr", "replace", "10.20.0.1/24", "dev", "lo")

	addresses := map[string]string{"hq-fw": addrA, "branch-fw": addrB}
	configA := renderIntent(t, filepath.Join(build, "intent-a.yaml"), addresses)
	configB := renderIntent(t, filepath.Join(build, "intent-b.yaml"), addresses)

	// Peer B is the far end Simpul does not manage in this test. Load its
	// mirror image so peer A has a real responder.
	seedPeer(t, peerB, dirB, configB, secretValue)

	// Peer A is the device under test. Its managed file lives in a host
	// directory mounted at the same absolute path into the container, so the
	// same --file argument is valid on both sides.
	pathA := filepath.Join(dirA, "swanctl.conf")
	runner := &dockerRunner{container: peerA}
	d := New(pathA)
	d.Runner = runner
	d.ViciSocket = filepath.Join(runA, "charon.vici")
	device := driver.Device{Name: peerA}

	observed, err := d.Read(ctx, device)
	if err != nil {
		t.Fatalf("Read before apply: %v", err)
	}
	if len(observed.Connections) != 0 {
		t.Fatalf("a fresh daemon should enforce nothing, got %+v", observed)
	}

	plan, err := d.Plan(ctx, device, configA)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("want an add for the connection and one for its secret, got: %s", plan.Summary())
	}
	if plan.Changes[0].Kind != driver.ChangeAdd || plan.Changes[0].Object != "connection hq-branch" {
		t.Fatalf("unexpected first change: %+v", plan.Changes[0])
	}
	if plan.Changes[1].Kind != driver.ChangeAdd || plan.Changes[1].Object != "secret ike-hq-branch" {
		t.Fatalf("unexpected second change: %+v", plan.Changes[1])
	}

	if err := d.Apply(ctx, device, plan, driver.ApplyOpts{Reason: "integration test"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// The file Simpul owns keeps the reference; the value only went to a
	// temporary file that swanctl consumed.
	managed, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	if !strings.Contains(string(managed), `secret = "%env:`+secretName+`%"`) {
		t.Fatalf("managed config should keep the secret reference, got:\n%s", managed)
	}
	if strings.Contains(string(managed), secretValue) {
		t.Fatalf("managed config must not contain the secret value:\n%s", managed)
	}
	if leaks, err := filepath.Glob(filepath.Join(dirA, ".simpul-load-*")); err != nil || len(leaks) != 0 {
		t.Fatalf("temporary load files must be removed, found %v (err %v)", leaks, err)
	}

	// The daemon must have the connection Simpul wrote, not merely the file.
	conns := swanctl(t, ctx, peerA, "--list-conns")
	for _, want := range []string{"hq-branch", addrA, addrB, "10.10.0.0/24", "10.20.0.0/24"} {
		if !strings.Contains(conns, want) {
			t.Fatalf("swanctl --list-conns should contain %q, got:\n%s", want, conns)
		}
	}

	// observe reads the same state the daemon loaded.
	observed, err = d.Read(ctx, device)
	if err != nil {
		t.Fatalf("Read after apply: %v", err)
	}
	if len(observed.Connections) != 1 || len(observed.Secrets) != 1 {
		t.Fatalf("want one connection and one secret, got %+v", observed)
	}
	connection := observed.Connections[0]
	if connection.Name != "hq-branch" || len(connection.Children) != 1 {
		t.Fatalf("unexpected observed connection: %+v", connection)
	}
	if got := strings.Join(connection.LocalAddrs, ","); got != addrA {
		t.Fatalf("observed local address = %q, want %q", got, addrA)
	}
	child := connection.Children[0]
	if got := strings.Join(child.LocalTS, ","); got != "10.10.0.0/24" {
		t.Fatalf("observed local_ts = %q", got)
	}
	if got := strings.Join(child.RemoteTS, ","); got != "10.20.0.0/24" {
		t.Fatalf("observed remote_ts = %q", got)
	}
	for _, want := range append(connection.LocalAddrs, child.LocalTS...) {
		if !strings.Contains(conns, want) {
			t.Fatalf("observe reported %q but the daemon does not list it:\n%s", want, conns)
		}
	}

	// Traffic must trigger the trap policy and bring the SA up.
	pingUntilTunnel(t, ctx, peerA)
	sas := waitForSAs(t, ctx, peerA)
	if !strings.Contains(sas, "ESTABLISHED") {
		t.Fatalf("expected an ESTABLISHED IKE_SA, got:\n%s", sas)
	}
	if !strings.Contains(sas, "INSTALLED") {
		t.Fatalf("expected an INSTALLED CHILD_SA, got:\n%s", sas)
	}
	if packets := maxPackets(sas); packets == 0 {
		t.Fatalf("the SA carried no packets, so traffic did not cross the tunnel:\n%s", sas)
	}

	// A plan against the live state is now empty, and applying it must not
	// touch the file or ask the daemon to reload.
	again, err := d.Plan(ctx, device, configA)
	if err != nil {
		t.Fatalf("Plan after apply: %v", err)
	}
	if !again.Empty() {
		t.Fatalf("the second plan must be empty, got: %s", again.Summary())
	}
	before, err := os.Stat(pathA)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	calls := runner.calls
	if err := d.Apply(ctx, device, again, driver.ApplyOpts{Reason: "integration test"}); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	after, err := os.Stat(pathA)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("a no-op apply must not rewrite the managed file")
	}
	if runner.calls != calls {
		t.Fatalf("a no-op apply must not reload, calls went from %d to %d", calls, runner.calls)
	}

	// Plan must describe a field-level update, not just adds and deletes.
	changed := cloneForPlan(configA)
	changed.Connections[0].Children[0].LocalTS = append(changed.Connections[0].Children[0].LocalTS, "10.10.1.0/24")
	update, err := d.Plan(ctx, device, changed)
	if err != nil {
		t.Fatalf("Plan update: %v", err)
	}
	if len(update.Changes) != 1 || update.Changes[0].Kind != driver.ChangeUpdate {
		t.Fatalf("want one update, got: %s", update.Summary())
	}
	if len(update.Changes[0].Fields) != 1 || !strings.HasSuffix(update.Changes[0].Fields[0].Field, ".local_ts") {
		t.Fatalf("want a local_ts field diff, got %+v", update.Changes[0].Fields)
	}
	if !strings.Contains(update.Changes[0].Fields[0].After, "10.10.1.0/24") {
		t.Fatalf("update should show the added prefix, got %+v", update.Changes[0].Fields[0])
	}

	// Health comes from vici, separately from Read and the plan.
	health, err := d.Health(ctx, device)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	entry, found := health.ByName()["hq-branch"]
	if !found || !entry.Loaded || entry.State != driver.SAInstalled {
		t.Fatalf("want hq-branch installed, got %+v", health)
	}

	// Rotating the PSK leaves the file untouched but must change the plan id
	// and the value fingerprint.
	beforeRotation := again.PlanID
	t.Setenv(secretName, secretValue+"-rotated")
	rotated, err := d.Plan(ctx, device, configA)
	if err != nil {
		t.Fatalf("Plan after rotation: %v", err)
	}
	if !rotated.Empty() {
		t.Fatalf("the file still matches; the driver diff stays empty here: %s", rotated.Summary())
	}
	if rotated.PlanID == beforeRotation {
		t.Fatalf("a rotated secret must change the plan id, got %s both times", rotated.PlanID)
	}
	if rotated.SecretFingerprint["ike-hq-branch"] == again.SecretFingerprint["ike-hq-branch"] {
		t.Fatal("a rotated secret must change its fingerprint")
	}

	// File intact, daemon unloaded by hand: Read still sees the config, while
	// Health reports the lost connection. This is the gap drift closes.
	// swanctl 6 has no --unload-conn, but loading a config without the
	// connection unloads everything the daemon no longer sees.
	empty := filepath.Join(dirA, "empty.conf")
	if err := os.WriteFile(empty, []byte("connections {\n}\n\nsecrets {\n}\n"), 0o600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	docker(t, "exec", peerA, "swanctl", "--load-all", "--file", empty)
	observedAfterLoss, err := d.Read(ctx, device)
	if err != nil {
		t.Fatalf("Read after unload: %v", err)
	}
	if len(observedAfterLoss.Connections) != 1 {
		t.Fatalf("the managed file should still describe hq-branch, got %+v", observedAfterLoss)
	}
	health, err = d.Health(ctx, device)
	if err != nil {
		t.Fatalf("Health after unload: %v", err)
	}
	entry, found = health.ByName()["hq-branch"]
	if found && entry.Loaded {
		t.Fatalf("health should report hq-branch as not loaded, got %+v", health)
	}
}

const integrationImage = "simpul-strongswan-integration:latest"

// dockerRunner makes the driver's swanctl calls run inside a peer container.
type dockerRunner struct {
	container string
	calls     int
}

func (r *dockerRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.calls++
	command := append([]string{"exec", r.container, name}, args...)
	return exec.CommandContext(ctx, "docker", command...).CombinedOutput()
}

func renderIntent(t *testing.T, path string, addresses map[string]string) driver.Config {
	t.Helper()
	in, err := intent.Load(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	for i := range in.Devices {
		if address, ok := addresses[in.Devices[i].Name]; ok {
			in.Devices[i].Address = address
		}
	}
	for i := range in.Tunnels {
		for j := range in.Tunnels[i].Terminations {
			termination := &in.Tunnels[i].Terminations[j]
			if address, ok := addresses[termination.Device]; ok {
				termination.Address = address
			}
		}
	}
	config, err := render.Render(in)
	if err != nil {
		t.Fatalf("render %s: %v", path, err)
	}
	return config
}

// seedPeer writes a resolved config and loads it into a peer. The far end is
// not managed by Simpul in this test, so a file in its mounted directory is
// enough.
func seedPeer(t *testing.T, container, dir string, config driver.Config, value string) {
	t.Helper()
	text, err := render.Text(config)
	if err != nil {
		t.Fatalf("render peer config: %v", err)
	}
	expanded, err := expandSecrets(text, func(string) (string, bool) { return value, true })
	if err != nil {
		t.Fatalf("expand peer secret: %v", err)
	}
	path := filepath.Join(dir, "swanctl.conf")
	if err := os.WriteFile(path, []byte(expanded), 0o600); err != nil {
		t.Fatalf("write peer config: %v", err)
	}
	out := docker(t, "exec", container, "swanctl", "--load-all", "--file", path)
	if !strings.Contains(out, "successfully loaded 1 connections") {
		t.Fatalf("peer %s did not load its config:\n%s", container, out)
	}
}

func swanctlStats(container string) error {
	out, err := exec.Command("docker", "exec", container, "swanctl", "--stats").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func swanctl(t *testing.T, ctx context.Context, container string, args ...string) string {
	t.Helper()
	command := append([]string{"exec", container, "swanctl"}, args...)
	out, err := exec.CommandContext(ctx, "docker", command...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(command, " "), err, out)
	}
	return string(out)
}

// pingUntilTunnel sends traffic until the trap policy negotiates the SA. The
// first packet is expected to be lost while IKE runs.
func pingUntilTunnel(t *testing.T, ctx context.Context, container string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		out, err := exec.CommandContext(ctx, "docker", "exec", container,
			"ping", "-c", "1", "-W", "2", "-I", "10.10.0.1", "10.20.0.1").CombinedOutput()
		if err == nil {
			return
		}
		last = string(out)
		time.Sleep(time.Second)
	}
	t.Fatalf("traffic never brought the tunnel up; last ping:\n%s", last)
}

func waitForSAs(t *testing.T, ctx context.Context, container string) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		last = swanctl(t, ctx, container, "--list-sas")
		if strings.Contains(last, "ESTABLISHED") && strings.Contains(last, "INSTALLED") {
			return last
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("no ESTABLISHED IKE_SA with an INSTALLED CHILD_SA:\n%s", last)
	return ""
}

var packetCount = regexp.MustCompile(`(\d+) packets`)

func maxPackets(sas string) int {
	max := 0
	for _, match := range packetCount.FindAllStringSubmatch(sas, -1) {
		if count, err := strconv.Atoi(match[1]); err == nil && count > max {
			max = count
		}
	}
	return max
}

func waitFor(t *testing.T, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if last = check(); last == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready: %v", what, last)
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func dockerIgnore(args ...string) {
	exec.Command("docker", args...).Run()
}

// cloneForPlan deep-copies a config so a test can edit it without touching the
// config that was applied.
func cloneForPlan(config driver.Config) driver.Config {
	cloned := driver.Config{
		Connections: make([]driver.Connection, len(config.Connections)),
		Secrets:     append([]driver.Secret(nil), config.Secrets...),
	}
	for i, connection := range config.Connections {
		cloned.Connections[i] = connection
		cloned.Connections[i].Proposals = append([]string(nil), connection.Proposals...)
		cloned.Connections[i].LocalAddrs = append([]string(nil), connection.LocalAddrs...)
		cloned.Connections[i].RemoteAddrs = append([]string(nil), connection.RemoteAddrs...)
		cloned.Connections[i].Children = make([]driver.Child, len(connection.Children))
		for j, child := range connection.Children {
			cloned.Connections[i].Children[j] = child
			cloned.Connections[i].Children[j].LocalTS = append([]string(nil), child.LocalTS...)
			cloned.Connections[i].Children[j].RemoteTS = append([]string(nil), child.RemoteTS...)
			cloned.Connections[i].Children[j].ESPProposals = append([]string(nil), child.ESPProposals...)
		}
	}
	return cloned
}
