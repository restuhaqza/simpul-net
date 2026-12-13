# Simpul specification (summary)

Simpul manages IPsec VPN policy as code. An operator describes the desired state in one YAML intent, `simpul validate` checks it, `simpul plan` shows the difference against a device, and `simpul apply` makes the device match. The tool runs as a single binary with no server and no required environment variables.

## Intent model

| Section | Holds | Rules |
| --- | --- | --- |
| `devices` | firewall or VPN gateway: `name`, `site`, `vendor`, `address` | unique names, `site` required |
| `prefixes` | subnet: `name`, `cidr`, `site`, `tags` | unique names, valid CIDR |
| `groups` | prefix set: `name`, `owner`, `selector`, `description` | `owner` required, `selector` required and must not resolve to nothing |
| `tunnels` | IPsec tunnel: `name`, `psk_ref`, `terminations`, optional `ike_proposals`, `esp_proposals` | exactly two terminations, each naming a known device |
| `policies` | ordered rule: `name`, `order`, `action`, `source`, `destination`, `services`, `tunnel` | `action` is `allow` or `deny`; source and destination are group names or `any` |

A complete example lives in `testdata/intent.yaml`.

## Selector language

```
expression := or
or         := and { "OR" and }
and        := not { "AND" not }
not        := "NOT" not | primary
primary    := ("tag:" | "site:") value | "(" expression ")"
```

Keywords are case insensitive, and matching ignores case in tag and site values. Examples: `tag:prod AND tag:app-tier`, `site:hq AND NOT tag:office`, `(tag:db OR tag:web) AND site:hq`.

An empty result is an **error**, not an empty group. A group that covers nothing would quietly widen or narrow a policy, so Simpul refuses it.

## Built-in rules

These run without a device (`internal/policy`), so they work in CI:

| Code | Rule |
| --- | --- |
| `policy.allow_any_any` | an `allow` policy must not use `any` as both source and destination |
| `policy.allow_services_required` | an `allow` policy must name explicit services (`tcp/443`), not `any` |
| `group.owner_required` | every group needs an `owner` |
| `policy.duplicate_allow` | two `allow` policies must not share both `order` and selector text |

Cross-reference checks (`internal/intent`) use the codes `intent.duplicate_name`, `device.missing_site`, `prefix.invalid_cidr`, `group.missing_selector`, `tunnel.termination_count`, `tunnel.unknown_device`, `policy.unknown_group`, `policy.unknown_tunnel`, and `policy.invalid_action`.

## Rendering

One tunnel becomes one strongSwan connection. The first termination is the local end, the second is the remote end. Each termination's device gives the site that decides which prefixes are local and which are remote.

Traffic selectors come from the prefixes of the policies bound to the tunnel: prefixes at the local termination's site become `local_ts`, prefixes at the remote site become `remote_ts`. A tunnel whose policies cover only one site, a policy that uses `any`, or a prefix at a site neither termination covers is an error. Every tunnel must have at least one policy, otherwise it would render a connection with no traffic selectors.

IKE proposals default to `aes256gcm16-prfsha256-ecp256, aes256-sha256-modp2048` and ESP proposals to `aes256gcm16-ecp256, aes256-sha256-modp2048`; both can be overridden per tunnel. An AEAD cipher has no separate integrity algorithm, so its proposal names none: strongSwan silently drops an integrity algorithm such as `sha256` from `aes256gcm16-...` instead of rejecting the file, which would hide the mistake. Authentication is PSK throughout: the intent stores `psk_ref: env:NAME`, and the renderer writes `secret = "%env:NAME%"`. A literal secret cannot pass rendering, so rendered files and the repository never contain one.

## Driver contract

```go
type Driver interface {
	Name() string
	Read(ctx context.Context, d Device) (Observed, error)
	Health(ctx context.Context, d Device) (Health, error)
	Plan(ctx context.Context, d Device, want Desired) (Diff, error)
	Apply(ctx context.Context, d Device, diff Diff, opts ApplyOpts) error
}
```

A driver keeps no state of its own: every call starts from the device. `Plan` returns a structured diff of add, update, and delete changes with field-level before and after values, not a text diff. `Apply` consumes the diff and must be idempotent; an empty diff changes nothing.

`Observed` is the configuration a device enforces. `Health` is whether that configuration is alive: per connection, whether the daemon has it loaded and whether its SAs are `installed`, `established`, or `absent`. The two are separate so a down tunnel can never change a plan.

The strongSwan driver owns one `swanctl.conf`. `Read` parses that file; a missing file means the device enforces nothing yet. `Apply` renders the file, keeps the previous version as `<path>.bak`, writes atomically, then loads the result with `swanctl --load-all` and re-reads the file to confirm it matches the plan. If reloading fails, the previous file is restored and reloaded, and the apply reports the failure.

`Read` deliberately parses the managed file rather than `swanctl --list-conns`. A live daemon reports which connections are loaded, their addresses, authentication identities, and traffic selectors, but it does not report proposals, `start_action`, or any secret, and it normalizes values (for example, a configured `dpd_action = restart` is reported as `dpd_action = start`). Building `Observed` from that output would lose fields Simpul manages and make every plan show phantom updates, so the file stays the source of truth.

`Health` reads the vici socket directly, not the `swanctl` CLI. `list-conns` supplies the loaded connection set and `list-sas` supplies the IKE and CHILD SA states. Using the socket keeps health independent of the managed file and of the swanctl binary. A connection whose config was unloaded still counts as not loaded even if an old SA survives, because that is exactly the state loss the report must reveal. Requiring a loaded connection to be present, rather than requiring an SA, also avoids flagging a correctly idle `trap` policy.

swanctl has no syntax for environment references, so the renderer's `secret = "%env:NAME%"` is a reference only the driver understands. `Apply` resolves each reference from the environment and base64-encodes the value behind swanctl's `0s` prefix, writes that resolved copy to a mode-`0600` temporary file beside the managed file, and passes that file to `swanctl --load-all`. The temporary file is removed before `Apply` returns. The managed file and its backup keep only references. A missing or empty variable fails the apply before anything is written.

`Plan` also returns a secret fingerprint: a map from secret name to the SHA-256 of its resolved value. The plan id hashes the canonical config together with that fingerprint, so rotating a value changes the plan id and produces an explicit `update secret ...` change even though the rendered file is unchanged. Only hashes travel to the store or output; a value never does. The CLI compares the fingerprint with the last applied plan to decide whether a change is a rotation.

Every driver ships with a fake implementation, so the plan and apply flow can be tested without a device.

### Observations and drift

`simpul observe` writes a row to `device_snapshots` after every read: the parsed config, the health report, and any health error. Snapshots are history, not a baseline.

`simpul drift` reads the device and compares it with the last successfully applied plan for that device. Comparing with the last observation would be wrong: a manual change would become the new baseline and stop looking like drift. The last applied plan is stored in `applied_plans` after every successful apply, including a no-op, so a device whose file already matched still gets a baseline. Drift reports both configuration changes and daemon deviations: a connection in the baseline that the daemon no longer has loaded, or a loaded connection that is not in the baseline. An SA that is merely absent is reported in the health section but is not drift, because a trap connection is idle until traffic arrives.

## Integration test

`go test ./...` stays hermetic: it never builds an image or starts a daemon. The strongSwan driver has an opt-in test that runs against a real charon:

```sh
SIMPUL_DOCKER_TESTS=1 go test ./internal/driver/strongswan -run Integration -v
```

It builds two peers from `internal/driver/strongswan/testdata/docker`, connects them over a Docker bridge, loads a Simpul-rendered intent on each side, applies peer A's intent through the driver, and checks that the connection reaches the daemon, that traffic brings the tunnel to `ESTABLISHED` with an `INSTALLED` CHILD_SA carrying packets, and that a second apply writes nothing and does not reload. It also dials peer A's vici socket directly to check health, rotates the PSK to check that the plan id and fingerprint change, and unloads the connection behind Simpul's back to check that `Read` still sees the file while `Health` reports the loss. Prerequisites are a working Docker daemon, permission to run `NET_ADMIN` containers, and `/dev/net/tun`. The peers use strongSwan's userland `kernel-libipsec` backend because test kernels often do not build ESP in (`CONFIG_INET_ESP=n`); IKE, ESP, and swanctl still run for real. The test chooses a random `198.18.x.0/24` subnet, mounts a host directory at `/run` to reach the vici socket, and removes its containers and network afterwards.

## CLI

```
simpul validate <intent.yaml>             check the intent, print group resolution
simpul plan <intent.yaml>                 show the diff against the device
simpul apply <intent.yaml> --reason TEXT  apply, audit, and record the drift baseline
simpul observe                            read the device, print health, record a snapshot
simpul drift                              compare the device with the last applied plan
simpul version
```

Device flags are `--config` (default `/etc/swanctl/swanctl.conf`), `--swanctl-bin` (default `swanctl`), `--vici-socket` (default `/run/charon.vici`, also `SIMPUL_VICI_SOCKET`), `--device` (label, default `localhost`), and `--db` (history and audit database, default `simpul.db`). `apply` also takes `--actor` (default `$SIMPUL_ACTOR`, then `$USER`) and `--dry-run`.

`observe` prints the parsed configuration, the daemon health, and the id of the snapshot it recorded. A health failure is printed as `daemon: unavailable: ...` and still recorded in the snapshot; only a failed read or a failed snapshot write exits non-zero.

`drift` prints the baseline plan id and time, configuration changes with field-level before and after values, and the daemon health. It exits 0 only when the configuration matches the last applied plan, every baseline connection is loaded by the daemon, and the daemon has loaded no extra connection. It exits 1 on any deviation, no baseline, an unreadable device, or an unverifiable daemon. A clean run looks like:

```
config: matches the last applied plan

daemon:
  hq-branch  installed (loaded)

OK: no drift from the last applied plan
```

A daemon that lost a connection while the file stayed intact produces:

```
config: matches the last applied plan

daemon: no connections loaded

daemon drift:
  - connection hq-branch is not loaded by the daemon

DRIFT: 1 deviation from the last applied plan
```

Rotating a secret value without changing the intent changes the plan id and yields one change whose field shows only hash prefixes:

```
changes:
  update secret ike-hq-branch
      value hash: e7148253a8fb -> 478259a11c3b
```

The rotation apply reloads the credential; the next plan is empty and the next apply is a `noop`.

Exit codes: 0 success, 1 intent, device, or drift failure, 2 wrong usage. `apply` refuses to run without `--reason`.

## Audit

Every apply writes a row to `audit_log`: who (`actor`), when (`at`), the `plan_id`, the diff `summary`, the operator's `reason`, and the `result` (`applied`, `noop`, or `failed: ...`). A no-op apply is still audited.

The `plan_id` now hashes the canonical desired config together with the secret-value fingerprint, so rotating a credential produces a new plan id even when the rendered file is unchanged. The audit row and the applied-plan baseline contain only that hash-derived id and per-secret hashes; no secret value is written to the database or printed.

## Storage

SQLite through `modernc.org/sqlite`, so the build stays free of CGO. Tables: `devices`, `prefixes`, `groups`, `group_members`, `tunnels`, `terminations`, `policies`, `snapshots`, `audit_log`, `device_snapshots`, and `applied_plans`. Migrations are numbered and tracked with `PRAGMA user_version`; each migration and its version bump commit in one transaction. Add schema changes as a new entry in `internal/store/schema.go`.

`device_snapshots` appends one row per `observe`: device label, config path, time, the parsed config as JSON, the health report as JSON, and any health error. `applied_plans` keeps one row per device, replaced by the next successful apply: plan id, time, config path, the desired config as JSON, and the secret-value fingerprint as JSON. Both configs contain secret references, never values, and the fingerprint holds only SHA-256 hashes. Snapshot history currently grows without a retention policy.

## Phases

- **P0 (done):** intent model, validation, selector resolution, policy rules, initial schema, driver contract, `validate`.
- **P1 (done):** strongSwan renderer, strongSwan driver, `plan`/`apply`/`observe`, audit log, live Docker verification.
- **P2 (in progress):** device snapshots, `drift` against the last applied plan, secret fingerprints, direct-vici health. Still to come: the HTTP API, the panel, and an automated reconcile loop.

## Known limitations

- Only strongSwan is implemented; rendering assumes PSK authentication and one child SA per tunnel.
- `Read` parses the `swanctl.conf` Simpul manages. `Health` fills part of the old gap, but loaded connection *field values* are not compared: an out-of-band change that unloads and reloads a connection under the same name, with different proposals or traffic selectors, is invisible if the file is intact. Detecting that means diffing `list-conns` against the file, which is not implemented.
- Health compares the loaded connection set and SA states. A connection that is loaded and idle because its `trap` policy has seen no traffic is reported as `absent` but is not drift. An IKE_SA without an installed CHILD_SA is reported as `established` and is also not drift.
- Rendered connections use `start_action = trap`, so `apply` installs a trap policy rather than establishing an SA; the SA comes up when traffic matches. Verification after apply confirms the file matches the plan and that `swanctl --load-all` succeeded, not that every SA came up. The integration test proves the tunnel reaches `ESTABLISHED` once traffic flows.
- Drift compares against the last applied plan, keyed by the `--device` label. Using different labels for one device creates separate baselines, and a plain `apply` of an unchanged file is a no-op, so it does not repair a daemon that lost its loaded state; that needs a change or an explicit reload until a reconcile loop exists.
- Secret rotation is detected only when the referenced environment variable holds a different value at plan time. Drift does not compare secret values (it cannot see the daemon's credentials), so a rotated value is visible through `plan`/`apply`, not `drift`.
- A secret whose value changes in the environment, with an unchanged intent, produces a plan diff only while a baseline exists from a prior apply. The value itself is never stored; only its SHA-256 hash is kept for comparison.
- `device_snapshots` grows on every observe; there is no retention or pruning command yet.
- `Health` needs read access to charon's vici socket (`--vici-socket`, default `/run/charon.vici`). A container or non-root user without access reports `daemon: unavailable`; drift then exits non-zero because health cannot be verified.
