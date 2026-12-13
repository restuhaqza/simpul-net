# simpul

Simpul manages IPsec VPN policy as code. An operator writes the intent in one YAML file, reviews and versions it, and a single binary renders and applies it to the device. The project is early: P1 covered intent validation, strongSwan rendering, `plan`/`apply`/`observe`, and an audit log; P2 added device snapshots, `drift`, secret fingerprints, and daemon health; P3 adds an automatic `reconcile` loop and snapshot retention.

## Build and test

```sh
go build ./...
go test ./...
```

The binary is `./simpul` after `go build -o simpul ./cmd/simpul`.

`go test ./...` is hermetic. The strongSwan driver also has an opt-in test that runs against a real charon in Docker:

```sh
SIMPUL_DOCKER_TESTS=1 go test ./internal/driver/strongswan -run Integration -v
```

It builds two strongSwan peers, loads an intent on each side, applies one through the driver, and checks the SA, daemon health over vici, secret fingerprinting, and the no-op second apply. The same run proves reconcile: it wipes the daemon's loaded state, repairs it, pings the tunnel to `ESTABLISHED`, and checks that file drift, idle traps, and missing baselines behave as specified. The peers use strongSwan's kernel-netlink backend, so the host kernel needs ESP support (`esp4` or built in); the test needs `NET_ADMIN` containers but not `/dev/net/tun`. See [docs/spec.md](docs/spec.md#integration-test) for details.

## Commands

```sh
simpul validate testdata/intent.yaml                    # check the intent, print group resolution
simpul plan testdata/intent.yaml --config ./swanctl.conf # show what apply would change
simpul apply testdata/intent.yaml --reason "..." --config ./swanctl.conf
simpul observe --config ./swanctl.conf                   # read the device, print health, snapshot it
simpul drift --config ./swanctl.conf                     # compare with the last applied plan
simpul reconcile --once --apply --config ./swanctl.conf  # observe/drift, repair only a lost daemon state
simpul prune --keep 50 --max-age 720h                    # delete old snapshots for one device
simpul version
```

`validate` reports dangling references (a policy to a missing group, a tunnel without exactly two terminations, a termination to a missing device), the built-in policy rules, and any group whose selector matches no prefix. It exits 0 when the intent is valid, 1 when it is not, and 2 on wrong usage.

`apply` requires `--reason`, writes the rendered `swanctl.conf`, keeps the previous file as `<path>.bak`, loads it with `swanctl --load-all`, and verifies the result. Applying the same intent twice changes nothing the second time and is recorded as `noop` in the audit log. Use `--dry-run` to stop after the plan. Every successful apply, including a no-op, records the desired config as the device's drift baseline.

Secrets never enter the repository or a rendered file: `psk_ref: env:NAME` is emitted as `secret = "%env:NAME%"`, and the value stays in the environment. swanctl itself has no environment-reference syntax, so `apply` resolves the references into a mode-`0600` temporary file, hands that to `swanctl --load-all`, and removes it immediately. The managed file and its backup keep only the references. A missing variable fails the apply before anything is written. Load the managed file through `simpul apply`: passing it to `swanctl` directly would install the reference text as the PSK.

`plan` also hashes each resolved secret value and folds that fingerprint into the plan id. Rotating a value therefore changes the plan id and shows one `update secret ...` change whose field is only a hash prefix; the database stores that hash, never the value. After the rotation apply, the next plan is empty and the next apply is a `noop`. Both `plan` and `apply` need the referenced environment variables; `observe` does not.

## Drift, snapshots, and health

`simpul observe` records a snapshot of the parsed config and daemon health on every run. Snapshots are history; `simpul drift` compares the device with the **last successfully applied plan**, not with the last observation, so a manual change cannot become the new baseline.

```sh
$ simpul drift
device: hq-fw (strongswan)
config: /etc/swanctl/swanctl.conf
baseline: plan 8f85707a1b2c3d4e applied 2026-12-13T09:47:26Z

config: matches the last applied plan

daemon:
  hq-branch  installed (loaded)

OK: no drift from the last applied plan
```

Health comes from charon's vici socket directly (`--vici-socket`, default `/run/charon.vici`), not from `swanctl`. It reports `installed`, `established`, or `absent` per connection and whether the connection is still loaded. A daemon that lost a connection while the file stayed intact makes drift fail:

```sh
config: matches the last applied plan

daemon: no connections loaded

daemon drift:
  - connection hq-branch is not loaded by the daemon

DRIFT: 1 deviation from the last applied plan
```

Drift also fails when the managed file was edited or deleted out of band, and reports any connection the daemon loaded that is not in the baseline. An idle `trap` connection with no SA is reported as `absent` but is not itself drift.

## Reconcile and retention

`simpul reconcile` repeats observe, drift, and repair. Without `--once` it runs every `--interval` (default 30s) until interrupted; `--once` runs one round and returns its result. `--apply` is off by default, so a plain run only reports.

Automatic repair is intentionally narrow. Reconcile writes to the device only when health is available, the managed file matches the applied plan, the baseline expects at least one connection, and the daemon has loaded no connection at all. Changed fields, a file edited or deleted out of band, one missing connection among several, extra loaded connections, and any health error are reported and never written. A device without an applied-plan baseline is reported as having no baseline; an idle trap with no SA is clean.

The repair reloads the applied config and its credentials through the driver, not by hand-editing the file. Every round is audited. A repair first writes an audit row with result `repairing` and the generated reason `reconcile: daemon has no loaded state`, then finalizes it to `repaired` or `failed: ...`; if that row cannot be written, reconcile refuses to repair. `--once` exits 0 when clean or repaired with a clean post-repair inspection, and 1 when drift remains, there is no baseline, or an error occurred.

Snapshots no longer grow without bound. `observe` applies retention after every snapshot, and `simpul prune` applies it on demand, both with `--keep N` (default 100 per device, 0 keeps all) and `--max-age DURATION` (default 720h, 0 disables). Negative values are rejected. Retention deletes only rows in `device_snapshots`; the applied-plan baseline in `applied_plans` survives every prune, which the tests check explicitly.

## Layout

```
cmd/simpul                   CLI: validate, plan, apply, observe, drift, reconcile, prune, version
internal/intent              intent types, YAML loader, cross-reference checks
internal/resolve             group selector language and prefix resolution
internal/policy              built-in rules that need no device
internal/render              intent to swanctl.conf, with golden-file tests
internal/driver              Driver contract, structural diff, health types, fake driver
internal/driver/strongswan   swanctl.conf parser, vici client, secret fingerprint, integration test
internal/store               SQLite schema, migrations, audit, snapshots, retention, applied plans
internal/api                 HTTP API skeleton (TODO)
internal/audit               audit event types (TODO)
testdata                     intent examples, render goldens, resolution golden
internal/driver/strongswan/testdata/docker  strongSwan image and intents for the opt-in test
docs/spec.md                 specification summary
```

The full specification summary is in [docs/spec.md](docs/spec.md).
