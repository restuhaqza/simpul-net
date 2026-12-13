package strongswan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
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
	"github.com/restuhaqza/simpul-net/internal/store"
)

// TestIntegrationDockerTunnel drives the driver against a real charon. It is
// opt-in because it builds an image and starts containers with NET_ADMIN:
//
//	SIMPUL_DOCKER_TESTS=1 go test ./internal/driver/strongswan -run Integration -v
//
// The two peers use strongSwan's kernel-netlink backend, so the host kernel
// must support ESP (the esp4 module, loaded on demand, or ESP built in). IKE,
// ESP, and swanctl run for real; ESP encryption happens in the kernel.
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
	image := defaultIntegrationImage
	if custom := os.Getenv("SIMPUL_DOCKER_IMAGE"); custom != "" {
		image = custom
		t.Logf("using prebuilt peer image %s", image)
	} else {
		docker(t, "build", "-q", "-t", image, build)
	}
	libipsec := os.Getenv("SIMPUL_DOCKER_IPSEC") == "libipsec"
	if libipsec {
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			t.Fatalf("SIMPUL_DOCKER_IPSEC=libipsec needs /dev/net/tun on the host: %v", err)
		}
	}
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
			"-v", peer.dir + ":" + peer.dir}
		if libipsec {
			args = append(args, "--device", "/dev/net/tun")
		}
		if peer.run != "" {
			args = append(args, "-v", peer.run+":/run")
		}
		args = append(args, image)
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

	// --- reconcile and retention proof ------------------------------------
	//
	// At this point the managed file still matches the applied config but the
	// daemon has lost every loaded connection. That is the only state
	// reconcile repairs. The CLI runs on the host; --swanctl-bin is a wrapper
	// so its swanctl calls land in the peer container.
	socketPath := d.ViciSocket
	dbPath := filepath.Join(dirA, "simpul.db")
	wrapper := writeSwanctlWrapper(t, peerA)
	binary := buildSimpul(t)
	intentA := writeAdjustedIntent(t, filepath.Join(build, "intent-a.yaml"),
		filepath.Join(dirA, "intent-a.yaml"), addrA, addrB)

	runCLI := func(expect int, args ...string) string {
		t.Helper()
		out, code := execCLI(t, ctx, binary, secretName+"="+secretValue, args...)
		if code != expect {
			t.Fatalf("simpul %s exit = %d, want %d:\n%s", strings.Join(args, " "), code, expect, out)
		}
		return out
	}

	baselineOut := runCLI(0, "apply", intentA,
		"--config", pathA, "--db", dbPath, "--swanctl-bin", wrapper,
		"--vici-socket", socketPath, "--device", peerA,
		"--reason", "record the baseline for the reconcile proof")
	t.Logf("baseline apply (noop, records the applied plan):\n%s", baselineOut)
	if !strings.Contains(baselineOut, "no changes: nothing written") {
		t.Fatalf("the baseline apply should be a no-op against the intact file:\n%s", baselineOut)
	}

	repairOut := runCLI(0, "reconcile", "--once", "--apply",
		"--config", pathA, "--db", dbPath, "--swanctl-bin", wrapper,
		"--vici-socket", socketPath, "--device", peerA)
	t.Logf("reconcile --once --apply (repair):\n%s", repairOut)
	if !strings.Contains(repairOut, "no connections loaded") && !strings.Contains(repairOut, "not loaded") {
		t.Fatalf("the repair should start from zero loaded connections:\n%s", repairOut)
	}
	for _, want := range []string{
		"reason: reconcile: daemon has no loaded state",
		"(repairing)",
		"(repaired)",
		"OK: repaired and the device matches the last applied plan",
	} {
		if !strings.Contains(repairOut, want) {
			t.Fatalf("repair output should contain %q:\n%s", want, repairOut)
		}
	}
	if conns := swanctl(t, ctx, peerA, "--list-conns"); !strings.Contains(conns, "hq-branch") {
		t.Fatalf("the repair should reload hq-branch into the daemon:\n%s", conns)
	}
	repairedRow := lastReconcileAudit(t, ctx, dbPath)
	if repairedRow.Result != "repaired" {
		t.Fatalf("repair audit result = %q, want repaired", repairedRow.Result)
	}
	if repairedRow.Reason != "reconcile: daemon has no loaded state" {
		t.Fatalf("repair audit reason = %q", repairedRow.Reason)
	}
	if repairedRow.PlanID == "" || repairedRow.PlanID != appliedPlanID(t, ctx, dbPath, peerA) {
		t.Fatalf("repair audit plan id = %q, want the baseline plan id", repairedRow.PlanID)
	}
	t.Logf("repair audit row: plan_id=%s result=%s reason=%q summary=%q",
		repairedRow.PlanID, repairedRow.Result, repairedRow.Reason, repairedRow.Summary)

	// Traffic must bring the reloaded connection to ESTABLISHED.
	pingUntilTunnel(t, ctx, peerA)
	sas = waitForSAs(t, ctx, peerA)
	t.Logf("swanctl --list-sas after repair and ping:\n%s", sas)

	// A field changed out of band is reported and never written, even with
	// --apply on.
	original, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	edited := strings.Replace(string(original), addrB, "198.18.250.250", 1)
	if edited == string(original) {
		t.Fatal("test did not change the managed config")
	}
	if err := os.WriteFile(pathA, []byte(edited), 0o600); err != nil {
		t.Fatalf("write changed config: %v", err)
	}
	changedStat, err := os.Stat(pathA)
	if err != nil {
		t.Fatalf("stat changed config: %v", err)
	}
	driftOut, driftCode := execCLI(t, ctx, binary, secretName+"="+secretValue,
		"reconcile", "--once", "--apply",
		"--config", pathA, "--db", dbPath, "--swanctl-bin", wrapper,
		"--vici-socket", socketPath, "--device", peerA)
	if driftCode == 0 {
		t.Fatalf("file drift must exit non-zero:\n%s", driftOut)
	}
	t.Logf("reconcile --once --apply (file drift):\n%s", driftOut)
	for _, want := range []string{
		"config drift:",
		"update connection hq-branch",
		"apply: this drift is never repaired automatically",
	} {
		if !strings.Contains(driftOut, want) {
			t.Fatalf("file-drift output should contain %q:\n%s", want, driftOut)
		}
	}
	afterEdit, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("read managed config after drift: %v", err)
	}
	if string(afterEdit) != edited {
		t.Fatal("reconcile wrote an out-of-band file change")
	}
	afterStat, err := os.Stat(pathA)
	if err != nil {
		t.Fatalf("stat managed config after drift: %v", err)
	}
	if !afterStat.ModTime().Equal(changedStat.ModTime()) {
		t.Fatal("reconcile rewrote the managed file although the drift is not repairable")
	}
	if conns := swanctl(t, ctx, peerA, "--list-conns"); !strings.Contains(conns, addrB) ||
		strings.Contains(conns, "198.18.250.250") {
		t.Fatalf("the daemon should still run the baseline, not the edited file:\n%s", conns)
	}
	if row := lastReconcileAudit(t, ctx, dbPath); row.Result != "drift" {
		t.Fatalf("file-drift audit result = %q, want drift", row.Result)
	}
	if err := os.WriteFile(pathA, original, 0o600); err != nil {
		t.Fatalf("restore managed config: %v", err)
	}

	// An idle trap is loaded with no SA, which is normal and must not be
	// repaired. Terminate the SA, then reconcile with --apply.
	terminateOut := swanctl(t, ctx, peerA, "--terminate", "--ike", "hq-branch")
	t.Logf("swanctl --terminate:\n%s", terminateOut)
	waitFor(t, "hq-branch SA termination", func() error {
		out := swanctl(t, ctx, peerA, "--list-sas")
		if strings.Contains(out, "ESTABLISHED") {
			return fmt.Errorf("an SA is still established:\n%s", out)
		}
		return nil
	})
	idleOut := runCLI(0, "reconcile", "--once", "--apply",
		"--config", pathA, "--db", dbPath, "--swanctl-bin", wrapper,
		"--vici-socket", socketPath, "--device", peerA)
	t.Logf("reconcile --once --apply (idle trap):\n%s", idleOut)
	for _, want := range []string{"absent (loaded)", "OK: no drift from the last applied plan"} {
		if !strings.Contains(idleOut, want) {
			t.Fatalf("idle output should contain %q:\n%s", want, idleOut)
		}
	}
	if row := lastReconcileAudit(t, ctx, dbPath); row.Result != "clean" {
		t.Fatalf("idle audit result = %q, want clean", row.Result)
	}

	// A device label without a baseline is reported and never written.
	noBaselineOut, noBaselineCode := execCLI(t, ctx, binary, secretName+"="+secretValue,
		"reconcile", "--once", "--apply",
		"--config", pathA, "--db", dbPath, "--swanctl-bin", wrapper,
		"--vici-socket", socketPath, "--device", peerA+"-fresh")
	if noBaselineCode == 0 {
		t.Fatalf("a device without a baseline must exit non-zero:\n%s", noBaselineOut)
	}
	t.Logf("reconcile --once --apply (no baseline):\n%s", noBaselineOut)
	if !strings.Contains(noBaselineOut, "NO BASELINE") {
		t.Fatalf("no-baseline output should say so:\n%s", noBaselineOut)
	}
	if conns := swanctl(t, ctx, peerA, "--list-conns"); !strings.Contains(conns, "hq-branch") {
		t.Fatalf("a device without a baseline must not be written:\n%s", conns)
	}
	if row := lastReconcileAudit(t, ctx, dbPath); row.Result != "no-baseline" {
		t.Fatalf("no-baseline audit result = %q, want no-baseline", row.Result)
	}

	// Retention: observe with a small keep value, then show a max-age prune.
	// The applied plan is a separate table and must survive both.
	var observeOut string
	for i := 0; i < 4; i++ {
		observeOut = runCLI(0, "observe",
			"--config", pathA, "--db", dbPath, "--vici-socket", socketPath,
			"--device", peerA, "--keep", "2", "--max-age", "0")
	}
	t.Logf("last observe with --keep 2:\n%s", observeOut)
	if got := snapshotCount(t, ctx, dbPath, peerA); got != 2 {
		t.Fatalf("snapshots after observe with --keep 2 = %d, want 2", got)
	}
	planBefore := appliedPlanID(t, ctx, dbPath, peerA)
	if planBefore == "" {
		t.Fatal("the applied plan disappeared during observe retention")
	}

	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := s.RecordSnapshot(ctx, store.Snapshot{
		Device: peerA,
		At:     time.Now().Add(-48 * time.Hour),
	}); err != nil {
		t.Fatalf("seed a backdated snapshot: %v", err)
	}
	s.Close()
	seeded := snapshotCount(t, ctx, dbPath, peerA)
	pruneOut := runCLI(0, "prune",
		"--db", dbPath, "--device", peerA, "--keep", "0", "--max-age", "24h")
	t.Logf("prune --keep 0 --max-age 24h:\n%s", pruneOut)
	pruned := snapshotCount(t, ctx, dbPath, peerA)
	if pruned != seeded-1 {
		t.Fatalf("max-age prune left %d snapshots, want %d", pruned, seeded-1)
	}
	if planAfter := appliedPlanID(t, ctx, dbPath, peerA); planAfter != planBefore {
		t.Fatalf("the applied plan changed across pruning: %q -> %q", planBefore, planAfter)
	}
	t.Logf("retention: seeded=%d after prune=%d; applied plan %s survived", seeded, pruned, planBefore)

	// --- HTTP API proof ---------------------------------------------------
	//
	// Run the real serve binary against this device and read drift through
	// the API. An out-of-band file change must show as drift without moving
	// the applied-plan baseline.
	apiPort, err := freePort()
	if err != nil {
		t.Fatalf("find a port for simpul serve: %v", err)
	}
	tokenHash := func(token string) string {
		sum := sha256.Sum256([]byte(token))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	serveConfig := filepath.Join(dirA, "serve.yaml")
	serveYAML := fmt.Sprintf(`listen: "127.0.0.1:%s"
intent: %s
device: %s
swanctl_config: %s
swanctl_bin: %s
vici_socket: %s
db: %s
tokens:
  - name: integration-reader
    scope: read
    hash: %s
  - name: integration-apply
    scope: apply
    hash: %s
`, apiPort, intentA, peerA, pathA, wrapper, socketPath, dbPath,
		tokenHash("integration-read-token"), tokenHash("integration-apply-token"))
	if err := os.WriteFile(serveConfig, []byte(serveYAML), 0o600); err != nil {
		t.Fatalf("write serve config: %v", err)
	}

	var serveLog bytes.Buffer
	serve := exec.CommandContext(ctx, binary, "serve", "--config", serveConfig)
	serve.Env = append(os.Environ(), secretName+"="+secretValue)
	serve.Stdout = &serveLog
	serve.Stderr = &serveLog
	if err := serve.Start(); err != nil {
		t.Fatalf("start simpul serve: %v", err)
	}
	t.Cleanup(func() {
		serve.Process.Kill()
		serve.Wait()
	})
	baseURL := "http://127.0.0.1:" + apiPort
	waitFor(t, "simpul serve readiness", func() error {
		response, err := http.Get(baseURL + "/readyz")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("readiness = %d", response.StatusCode)
		}
		return nil
	})
	if !strings.Contains(serveLog.String(), "apply path uses bearer token only because mTLS is disabled") {
		t.Fatalf("startup should say the apply path has no mTLS:\n%s", serveLog.String())
	}

	apiCall := func(method, path, token string, body any) (int, []byte) {
		t.Helper()
		var reader *bytes.Reader
		if body == nil {
			reader = bytes.NewReader(nil)
		} else {
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal API body: %v", err)
			}
			reader = bytes.NewReader(encoded)
		}
		request, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
		if err != nil {
			t.Fatalf("build API request: %v", err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("API %s %s: %v", method, path, err)
		}
		defer response.Body.Close()
		payload := new(bytes.Buffer)
		if _, err := payload.ReadFrom(response.Body); err != nil {
			t.Fatalf("read API response: %v", err)
		}
		return response.StatusCode, payload.Bytes()
	}

	baseline := appliedPlanID(t, ctx, dbPath, peerA)
	code, body := apiCall(http.MethodGet, "/v1/drift", "integration-read-token", nil)
	if code != http.StatusOK {
		t.Fatalf("API drift = %d: %s", code, body)
	}
	var drift struct {
		Baseline bool   `json:"baseline"`
		Drift    bool   `json:"drift"`
		PlanID   string `json:"plan_id"`
	}
	if err := json.Unmarshal(body, &drift); err != nil {
		t.Fatalf("decode API drift: %v", err)
	}
	if !drift.Baseline || drift.Drift || drift.PlanID != baseline {
		t.Fatalf("API drift before the change = %+v, baseline %s", drift, baseline)
	}

	// Change the managed file behind the API's back.
	apiManaged, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	apiEdited := strings.Replace(string(apiManaged), addrB, "198.18.250.252", 1)
	if apiEdited == string(apiManaged) {
		t.Fatal("test did not change the managed config")
	}
	if err := os.WriteFile(pathA, []byte(apiEdited), 0o600); err != nil {
		t.Fatalf("write changed config: %v", err)
	}

	code, body = apiCall(http.MethodGet, "/v1/drift", "integration-read-token", nil)
	if code != http.StatusOK {
		t.Fatalf("API drift after change = %d: %s", code, body)
	}
	if err := json.Unmarshal(body, &drift); err != nil {
		t.Fatalf("decode API drift: %v", err)
	}
	if !drift.Drift || drift.PlanID != baseline {
		t.Fatalf("API drift after the change = %+v, baseline %s", drift, baseline)
	}
	if !strings.Contains(string(body), `"kind":"update"`) ||
		!strings.Contains(string(body), `"object":"connection hq-branch"`) {
		t.Fatalf("API drift should describe the edited connection: %s", body)
	}

	// A plan through the API sees the same drift but must not move the
	// baseline; only an apply does.
	code, body = apiCall(http.MethodPost, "/v1/plan", "integration-read-token", nil)
	if code != http.StatusOK {
		t.Fatalf("API plan = %d: %s", code, body)
	}
	if !strings.Contains(string(body), `"kind":"update"`) ||
		!strings.Contains(string(body), `"object":"connection hq-branch"`) {
		t.Fatalf("API plan should describe the drift: %s", body)
	}
	if got := appliedPlanID(t, ctx, dbPath, peerA); got != baseline {
		t.Fatalf("planning or reading drift moved the baseline: %s -> %s", baseline, got)
	}

	if err := os.WriteFile(pathA, apiManaged, 0o600); err != nil {
		t.Fatalf("restore managed config: %v", err)
	}
	code, body = apiCall(http.MethodGet, "/v1/drift", "integration-read-token", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"drift":false`) {
		t.Fatalf("API drift after restore = %d: %s", code, body)
	}
	t.Logf("API drift proof: baseline %s stayed in place while file drift was detected and cleared", baseline)
}

const defaultIntegrationImage = "simpul-strongswan-integration:latest"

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

// buildSimpul builds the CLI so the proof exercises the real command surface,
// not just the driver. The test runs in the strongswan package directory.
func buildSimpul(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "simpul")
	cmd := exec.Command("go", "build", "-o", path, "./cmd/simpul")
	cmd.Dir = filepath.Join("..", "..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build simpul: %v\n%s", err, out)
	}
	return path
}

func execCLI(t *testing.T, ctx context.Context, binary, envKV string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), envKV)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("run simpul %s: %v", strings.Join(args, " "), err)
	return "", 0
}

// writeSwanctlWrapper makes the CLI's swanctl calls run inside the peer.
func freePort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	return port, err
}

func writeSwanctlWrapper(t *testing.T, container string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "swanctl")
	script := fmt.Sprintf("#!/bin/sh\nexec docker exec %s swanctl \"$@\"\n", container)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write swanctl wrapper: %v", err)
	}
	return path
}

// writeAdjustedIntent copies an intent with the test network's addresses.
func writeAdjustedIntent(t *testing.T, source, target, addrA, addrB string) string {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatalf("read %s: %v", source, err)
	}
	text := strings.ReplaceAll(string(data), "198.18.0.10", addrA)
	text = strings.ReplaceAll(text, "198.18.0.20", addrB)
	if err := os.WriteFile(target, []byte(text), 0o644); err != nil {
		t.Fatalf("write %s: %v", target, err)
	}
	return target
}

type auditRow struct {
	PlanID  string
	Summary string
	Reason  string
	Result  string
}

func lastReconcileAudit(t *testing.T, ctx context.Context, dbPath string) auditRow {
	t.Helper()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var row auditRow
	if err := s.DB().QueryRowContext(ctx, `
		SELECT plan_id, summary, reason, result FROM audit_log
		WHERE action = 'reconcile' ORDER BY id DESC LIMIT 1`).
		Scan(&row.PlanID, &row.Summary, &row.Reason, &row.Result); err != nil {
		t.Fatalf("read reconcile audit row: %v", err)
	}
	return row
}

func appliedPlanID(t *testing.T, ctx context.Context, dbPath, device string) string {
	t.Helper()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	applied, found, err := s.LastAppliedPlan(ctx, device)
	if err != nil {
		t.Fatalf("read applied plan: %v", err)
	}
	if !found {
		return ""
	}
	return applied.PlanID
}

func snapshotCount(t *testing.T, ctx context.Context, dbPath, device string) int {
	t.Helper()
	s, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer s.Close()
	var count int
	if err := s.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM device_snapshots WHERE device = ?`, device).Scan(&count); err != nil {
		t.Fatalf("count snapshots: %v", err)
	}
	return count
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
