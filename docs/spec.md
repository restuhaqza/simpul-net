# Simpul specification (summary)

Simpul manages IPsec VPN policy as code. An operator describes the desired state in one YAML intent, `simpul validate` checks it, `simpul plan` shows the difference against a device, and `simpul apply` makes the device match. The tool is a single binary; `simpul serve` adds an optional HTTP API and browser control panel.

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

It builds two peers from `internal/driver/strongswan/testdata/docker`, connects them over a Docker bridge, loads a Simpul-rendered intent on each side, applies peer A's intent through the driver, and checks that the connection reaches the daemon, that traffic brings the tunnel to `ESTABLISHED` with an `INSTALLED` CHILD_SA carrying packets, and that a second apply writes nothing and does not reload. It also dials peer A's vici socket directly to check health, rotates the PSK to check that the plan id and fingerprint change, and unloads the connection behind Simpul's back to check that `Read` still sees the file while `Health` reports the loss.

From there the same test proves the reconcile and retention behavior end to end. It records a baseline with `simpul apply`, runs `simpul reconcile --once --apply` against the daemon that lost its loaded state, and checks the audit row, the reloaded connection, and an `ESTABLISHED`/`INSTALLED` SA after a ping. It then edits the managed file out of band and confirms reconcile reports the drift without rewriting the file or reloading the daemon, terminates the SA and confirms an idle `trap` is clean, and checks that a device label without a baseline is never repaired. Finally it observes with `--keep 2`, seeds a backdated snapshot, runs `prune --keep 0 --max-age 24h`, and checks that only snapshots were deleted while the applied plan survived.

The peers use strongSwan's kernel-netlink backend, so the host kernel must support ESP: the `esp4` module (loaded on demand) or ESP built in. The test needs a working Docker daemon and permission to run containers with `NET_ADMIN`; it does not need `/dev/net/tun`. IKE, ESP, and swanctl run for real, and ESP encryption happens in the kernel. The test chooses a random `198.18.x.0/24` subnet, mounts a host directory at `/run` to reach the vici socket, and removes its containers and network afterwards.

CI deliberately does not run this test. `.github/workflows/ci.yml` runs only build, vet, gofmt, and the hermetic tests, because a hosted runner is not guaranteed to have kernel ESP.

When the host has no kernel ESP but does have `/dev/net/tun`, build the test-only libipsec variant and point the test at it:

```sh
docker build --build-arg STRONGSWAN_CONF=strongswan-libipsec.conf \
  -t simpul-strongswan-integration:libipsec \
  internal/driver/strongswan/testdata/docker

SIMPUL_DOCKER_TESTS=1 \
SIMPUL_DOCKER_IMAGE=simpul-strongswan-integration:libipsec \
SIMPUL_DOCKER_IPSEC=libipsec \
go test ./internal/driver/strongswan -run Integration -v
```

This variant loads strongSwan's userland `kernel-libipsec` plugin, so ESP encryption happens in user space and the peers need a TUN device. It exists only to run the test on an ESP-less host; it is not the production configuration and it is not the default test image.

## End-to-end acceptance script

`scripts/e2e.sh` is the rerunnable acceptance matrix. It builds the real `simpul` binary in a temporary directory, starts the same two-peer strongSwan image on its own Docker network, and drives the CLI and a real `simpul serve` process. It prints one PASS/FAIL line per behavior and exits non-zero if any executed check fails. It is manual, not a CI job, because it needs Docker with `NET_ADMIN` and kernel ESP support.

The matrix covers:

| Area | Checks |
| --- | --- |
| CLI | valid and invalid `validate` exit codes, `plan`, first `apply`, no-op second apply, `observe`, `prune`, and `token-rotate` |
| Driver and drift | SA reaches `ESTABLISHED` with an `INSTALLED` CHILD_SA after ping; out-of-band unload; edited and deleted managed file; idle trap is clean |
| Reconcile | default report-only, automatic repair of an empty daemon, pre/post audit row, post-repair ping, file drift, deleted file, one missing connection, an extra loaded connection, no baseline, and unavailable vici |
| API | read and apply scopes, identical 401 bodies, 403 for a read-token apply, 400 without a reason, 404 unknown plan, 409 stale plan, drift, group members, webhook signatures, metrics, and readiness |
| Retention | snapshot `--keep`, max age, negative values, 180-day audit prune, and survival of `applied_plans` |
| SIGHUP | token rotation in the same PID, revocation of the old panel session, and invalid configuration keeping the old runtime alive |
| Panel | read and apply logins, all five pages against real data, read-only apply rejection, CSRF rejection, and an apply audited under the token name |

The two tunnels use distinct IKE endpoints so the unmanaged mirror can match the correct connection; sharing endpoints makes strongSwan select the wrong connection and leaves the CHILD_SA uninstalled. Fixtures loaded to simulate one missing or one extra connection use a separate managed path and database, so the tested baseline file is never rewritten by the fixture.

The script starts its own network, containers, database, and temporary directory, and removes them on exit. `SIMPUL_E2E_KEEP=1` keeps the artifacts and peer containers for diagnosis.

`/readyz` is proven both `200` and `503` on vici failure. The store-failure probe is best effort: the script removes and chmods the SQLite file behind a live server, but `modernc.org/sqlite` implements `Ping` as `SELECT 1` on the already-open handle, so an external file change may not fail it. When that happens the script prints `SKIP` with that reason instead of claiming a `503` it did not observe. The store-failure branch remains unit-testable inside the process; the external E2E cannot force it without an in-process hook. The panel is checked through real HTTP cookies and forms, not a browser accessibility or visual matrix.

## CLI

```
simpul validate <intent.yaml>             check the intent, print group resolution
simpul plan <intent.yaml>                 show the diff against the device
simpul apply <intent.yaml> --reason TEXT  apply, audit, and record the drift baseline
simpul observe                            read the device, print health, record a snapshot
simpul drift                              compare the device with the last applied plan
simpul reconcile [--once] [--apply]       loop observe and drift; repair only a daemon with no loaded state
simpul prune                              delete old snapshots and audit rows
simpul serve                              serve the HTTP API
simpul token-rotate --name NAME            rotate a serve token; print it once
simpul version
```

Device flags are `--config` (default `/etc/swanctl/swanctl.conf`), `--swanctl-bin` (default `swanctl`), `--vici-socket` (default `/run/charon.vici`, also `SIMPUL_VICI_SOCKET`), `--device` (label, default `localhost`), and `--db` (history and audit database, default `simpul.db`). `apply` also takes `--actor` (default `$SIMPUL_ACTOR`, then `$USER`) and `--dry-run`. `reconcile` also takes `--actor`.

Snapshot retention flags are shared by `observe`, `reconcile`, and `prune`: `--keep` (default 100 snapshots per device, 0 keeps all) and `--max-age` (default 720h, 0 disables the age limit). A negative value is rejected with exit 2. `observe` applies the policy after every snapshot and prints the number pruned; `prune` applies it on demand without reading the device and prints the same count.

`prune` also takes `--audit-max-age` (default 180 days, 0 disables). It removes old `audit_log` rows except any row whose `plan_id` is still the `applied_plans` baseline. `token-rotate` takes `--config`, `--name`, and `--expires` (default 720h, 0 means no expiry).

`observe` prints the parsed configuration, the daemon health, the id of the snapshot it recorded, and the retention result. A health failure is printed as `daemon: unavailable: ...` and still recorded in the snapshot; only a failed read, snapshot write, or prune exits non-zero.

`drift` prints the baseline plan id and time, configuration changes with field-level before and after values, and the daemon health. It exits 0 only when the configuration matches the last applied plan, every baseline connection is loaded by the daemon, and the daemon has loaded no extra connection. It exits 1 on any deviation, no baseline, an unreadable device, or an unverifiable daemon. A clean run looks like:

```
config: matches the last applied plan

daemon:
  hq-branch  installed (loaded)

OK: no drift from the last applied plan
```

A daemon that lost its loaded state while the file stayed intact produces:

```
config: matches the last applied plan

daemon: no connections loaded
daemon drift:
  - connection hq-branch is not loaded by the daemon

DRIFT: 1 deviation from the last applied plan
```

### Reconcile

`simpul reconcile` repeats observe, drift, and repair-if-permitted. Without `--once` it runs a round, sleeps `--interval` (default 30s), and repeats until interrupted. `--once` runs one round and returns the result as an exit code.

Automatic repair is deliberately narrow. A round repairs only when all of these hold: health is available, the managed config matches the applied plan, the baseline expects at least one connection, and the daemon has loaded no connection at all. Every other drift class is reported and never written: changed fields, a file edited or deleted out of band, one missing connection among several, extra loaded connections, and any health error. A device with no applied-plan baseline is reported as having no baseline and is never repaired. An idle `trap` connection that is loaded with no SA is normal and is reported clean.

The repair builds a diff from empty observed state to the applied baseline config and hands it to the driver, so the config and its credentials are reloaded through the same apply path as a normal apply. The generated reason `reconcile: daemon has no loaded state` is written to the audit log with result `repairing` before the device is touched; the row is then finalized to `repaired` or `failed: ...`. If that row cannot be written, reconcile refuses to repair. A repair must also pass a post-repair inspection; if drift remains, the round exits 1.

```
$ simpul reconcile --once --apply
device: hq-fw (strongswan)
config: /etc/swanctl/swanctl.conf
apply: on
baseline: plan 8f85707a1b2c3d4e applied 2026-12-13T09:47:26Z

config: matches the last applied plan

daemon:
  hq-branch  installed (not loaded)

repair: reconcile: daemon has no loaded state
reason: reconcile: daemon has no loaded state
audit: recorded as 12 (repairing)
repair: reloaded /etc/swanctl/swanctl.conf through swanctl

post-repair:
config: matches the last applied plan

daemon:
  hq-branch  installed (loaded)
audit: finalized as 12 (repaired)
OK: repaired and the device matches the last applied plan
```

An idle trap is clean, so `--apply` does nothing:

```
config: matches the last applied plan

daemon:
  hq-branch  absent (loaded)

OK: no drift from the last applied plan
audit: recorded as 13 (clean)
```

A file changed out of band, with `--apply` on, is reported only:

```
config drift:
  update connection hq-branch
      remote_addrs: 198.18.250.250 -> 198.18.5.20

daemon:
  hq-branch  installed (loaded)

DRIFT: 1 deviation from the last applied plan
apply: this drift is never repaired automatically
reason: reconcile: the managed file differs from the applied plan; it is reported and never written automatically
audit: recorded as 14 (drift)
```

`reconcile --once` exits 0 when the round is clean, or when a repair succeeds and the post-repair inspection is clean. It exits 1 when drift remains, there is no baseline, health cannot be verified, the audit row cannot be written, or the repair fails. The interval loop keeps running after a failed round; interrupts exit 0.

`prune` deletes snapshots only. The applied-plan baseline lives in `applied_plans`, a separate table, and survives every prune; `prune` reports the number of snapshot rows removed.

Rotating a secret value without changing the intent changes the plan id and yields one change whose field shows only hash prefixes:

```
changes:
  update secret ike-hq-branch
      value hash: e7148253a8fb -> 478259a11c3b
```

The rotation apply reloads the credential; the next plan is empty and the next apply is a `noop`.

Exit codes: 0 success, 1 intent, device, drift, or reconcile failure, 2 wrong usage. `apply` refuses to run without `--reason`.

## HTTP API

`simpul serve --config simpul-serve.yaml` exposes the same intent, plan, apply, drift, and baseline machinery over HTTP. One process serves one intent and one device; the configuration names both. The machine-readable contract is [openapi.yaml](openapi.yaml) (OpenAPI 3.1); `TestOpenAPIDocumentsEveryRoute` compares the router's registered methods, paths, and response statuses with it in both directions, so the document and handlers cannot drift silently.

```yaml
listen: "127.0.0.1:8080"
intent: /etc/simpul/intent.yaml
device: hq-fw-01
swanctl_config: /etc/swanctl/swanctl.conf
swanctl_bin: swanctl
vici_socket: /run/charon.vici
db: /var/lib/simpul/simpul.db

tokens:
  - name: dashboard
    scope: read
    hash: sha256:6f...            # sha256 of the bearer token
  - name: ci-apply
    scope: apply
    hash: sha256:91...
    expires_at: 2027-01-01T00:00:00Z

rate_limit:
  requests_per_second: 10
  burst: 20

panel:
  cookie_secure: true            # also Secure behind a TLS terminator

mtls:
  enabled: true
  cert_file: /etc/simpul/server.crt
  key_file: /etc/simpul/server.key
  client_ca_file: /etc/simpul/client-ca.crt

webhook:
  secret_env: SIMPUL_WEBHOOK_SECRET
  repo: /srv/simpul
  intent_in_repo: intent.yaml
```

`serve` also accepts `--listen` to override the configured address. Generate a token hash locally, for example:

```sh
printf %s "$SIMPUL_TOKEN" | sha256sum | awk '{print "sha256:"$1}'
```

### Tokens and scopes

Bearer tokens are stored only as `sha256:<64 hex>` digests; the plaintext token never appears in the config, a log line, or a response. A request needs `Authorization: Bearer <token>`. A missing, unknown, or expired token gets the same `401` body, so an error cannot be used to discover whether a token exists. A valid token with the wrong scope gets `403`.

| Scope | May call |
| --- | --- |
| `read` | intent, plan, drift, group members, metrics |
| `apply` | everything `read` may call, plus apply |

A `read` token can never apply, even with a valid plan id and reason. The `expires_at` field is optional; an empty value means the token does not expire.

The React panel uses the signed panel cookie instead of a bearer token. `GET /v1/session` exposes only the display name, scope, and per-session CSRF token, never the token digest or plaintext token. `GET /v1/overview` returns readiness, tunnel rows, drift, and the pending plan; `GET /v1/tunnels`, `GET /v1/groups`, `GET /v1/plan`, and `GET /v1/audit` return the other four read models. They return `200` with section error fields when one device read fails, so the SPA can name the unavailable data without inventing values. `GET /v1/plan` also returns `apply_allowed` and a human-readable `apply_blocked_reason`. `POST /v1/apply` accepts the panel cookie plus `X-CSRF-Token` as an alternative to a bearer token.

### Metrics and readiness

`GET /metrics` requires a read or apply bearer token and returns the Prometheus text format. The exposed series are:

| Metric | Type | Meaning |
| --- | --- | --- |
| `simpul_plan_total{device}` | counter | explicit `POST /v1/plan` requests; panel renders do not count |
| `simpul_apply_total{device}` | counter | apply rows in the audit log for this device |
| `simpul_drift_total{device}` | counter | drift checks through the API |
| `simpul_repair_total{device}` | counter | `repaired` reconcile rows in the audit log |
| `simpul_apply_duration_seconds{device}` | histogram | API apply duration |
| `simpul_loaded_connections{device}` | gauge | connections the daemon currently has loaded |
| `simpul_last_drift_age_seconds{device}` | gauge | seconds since the last drift check |

Repair and apply counters come from the audit log, so a reconcile process sharing the database is visible even though it is a different process. The histogram covers API applies only; CLI applies are not timed.

`GET /readyz` checks the SQLite store with a ping, loads and validates the intent, and calls the daemon's vici health endpoint. It returns `200` only when all three pass. Otherwise it returns `503` with a `checks` object naming each result, including the error or intent problems, so a failed readiness probe says what is wrong.

### Token rotation and rate limits

`simpul token-rotate --name dashboard --expires 720h --config simpul-serve.yaml` generates a new random token, replaces that token's digest and expiry in the serve config atomically, and prints the plaintext token once to stdout. The token is never written to the config or logged; only the existing digest name and scope are kept. Send `SIGHUP` to the serve process to load the new digest without downtime. The reload reads the file, validates it, and atomically swaps the token set, rate limiter, and `panel.cookie_secure`. If the file is invalid, the old runtime stays active and the error is logged; the process does not exit. Other configuration changes require a restart.

Rate limiting is a per-token bucket: `rate_limit.requests_per_second` defaults to 10 and `rate_limit.burst` to 20. Over-limit requests return `429` with `Retry-After`; a different token has its own bucket. Set `rate_limit.disabled: true` to turn limiting off. The bucket lives in memory and resets when `serve` restarts or reloads its configuration.

### Routes

| Method and path | Auth | Success | Other statuses |
| --- | --- | --- | --- |
| `GET /healthz` | none | `200` liveness | |
| `GET /readyz` | none | `200` ready | `503` store, intent, or vici not ready |
| `GET /` | none | `303` redirect to `/app/` | `405` |
| `GET /app/` | none | `200` embedded React shell or asset | `404` missing asset, `503` frontend not built |
| `GET /v1/session` | panel cookie | `200` display name, scope, and CSRF token | `401` invalid session |
| `GET /v1/overview` | panel cookie | `200` readiness, tunnels, drift, and pending plan | `401` invalid session |
| `GET /v1/tunnels` | panel cookie | `200` managed and unmanaged tunnel rows | `401` invalid session |
| `GET /v1/groups` | panel cookie | `200` resolved groups and members | `401` invalid session |
| `GET /v1/plan` | panel cookie | `200` fresh plan plus apply prerequisites and state | `401` invalid session |
| `GET /v1/audit` | panel cookie | `200` recent audit rows, newest first | `401` invalid session `500` unreadable audit |
| `GET /metrics` | read | `200` Prometheus text | `401` `429` `405` |
| `GET /v1/intent` | read | `200` parsed intent and resolved groups | `401` `429` `422` invalid intent `500` unreadable |
| `POST /v1/plan` | read | `200` plan id, summary, changes, short secret hashes | `401` `429` `422` `500` unreadable intent, `502` device error |
| `POST /v1/apply` | apply bearer, or apply panel cookie + `X-CSRF-Token`; client cert when mTLS is on | `200` applied or noop | `400` bad body or missing reason, `401`, `403`, `429`, `404` unknown plan, `409` stale plan, `422`, `500`, `502` |
| `GET /v1/drift` | read | `200` drift report, including `baseline:false` when there is none | `401` `429` `500` `502` |
| `GET /v1/groups/{name}/members` | read | `200` group and its prefixes | `401` `429` `404` unknown group, `422` `500` |
| `POST /v1/webhooks/github` | HMAC signature | `200` planned, `202` ignored event/action | `400` `401` bad signature, `413` body too large, `422` `500` `502` `503` webhook not configured |

Wrong methods get `405`. Authentication is checked before plan or body validation, so an unauthorized request never learns whether a plan is stale.

```sh
curl -sS http://127.0.0.1:8080/healthz
curl -sS http://127.0.0.1:8080/readyz
```

`POST /v1/plan` takes no body and plans the configured intent against the device. Its `plan_id` binds both the desired config and the observed device state. The server keeps issued ids in memory for 15 minutes and keeps at most 1024. `POST /v1/apply` requires both `plan_id` and a non-empty `reason`:

```sh
curl -sS -X POST http://127.0.0.1:8080/v1/plan \
  -H "Authorization: Bearer $SIMPUL_TOKEN"

curl -sS -X POST http://127.0.0.1:8080/v1/apply \
  -H "Authorization: Bearer $SIMPUL_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"plan_id":"2d5005db2f646cf0","reason":"ticket OPS-42"}'
```

An id this server never issued returns `404 unknown plan`. An id it issued whose device or intent changed since returns `409 plan is stale; request a new plan`. Successful applies write `audit_log` with the token **name** as `actor`, the API plan id, the diff summary, the operator's reason, and `applied` or `noop`; a failed apply records `failed: ...`. The applied-plan baseline is written only after a successful apply, using the same plan id.

`GET /v1/intent` returns the parsed intent and the resolved groups:

```sh
curl -sS http://127.0.0.1:8080/v1/intent \
  -H "Authorization: Bearer $SIMPUL_TOKEN"

curl -sS http://127.0.0.1:8080/v1/groups/hq-prod/members \
  -H "Authorization: Bearer $SIMPUL_TOKEN"
```

`GET /v1/drift` compares the device with the last applied plan, not with the last observation, and returns changes, health, daemon deviations, and the baseline plan id. A drift read never moves the baseline:

```sh
curl -sS http://127.0.0.1:8080/v1/drift \
  -H "Authorization: Bearer $SIMPUL_TOKEN"
```

```json
{
  "device": "hq-fw-01",
  "baseline": true,
  "plan_id": "2d5005db2f646cf0",
  "applied_at": "2026-12-13T11:30:59Z",
  "drift": true,
  "config_matches": false,
  "changes": [
    {"kind": "update", "object": "connection hq-branch",
     "fields": [{"field": "remote_addrs", "before": "198.18.5.20", "after": "198.18.250.252"}]}
  ],
  "health": [{"name": "hq-branch", "loaded": true, "state": "absent"}]
}
```

### mTLS

With `mtls.enabled`, the server terminates TLS on every route and asks for a client certificate. Apply then requires a certificate verified against `client_ca_file`; read routes still accept bearer tokens alone. If mTLS is disabled, startup logs `apply path uses bearer token only because mTLS is disabled`, so the weaker apply path is never silent.

### GitHub webhook

`POST /v1/webhooks/github` verifies `X-Hub-Signature-256` as HMAC-SHA256 over the raw body with `webhook.secret` or the named environment variable. Without a configured secret the endpoint returns `503`; with a bad or missing signature it returns `401`. It accepts `X-GitHub-Event: pull_request` for the `opened`, `synchronize`, `reopened`, and `ready_for_review` actions, reads `intent_in_repo` from the PR head commit with `git show`, and returns a plan. Other deliveries return `202`. The webhook cannot apply, and its plan id is informational rather than registered for apply.

```sh
BODY='{"action":"opened","number":7,"pull_request":{"head":{"sha":"'"$SHA"'"}},"repository":{"full_name":"org/repo"}}'
SIG="sha256=$(printf %s "$BODY" | openssl dgst -sha256 -hmac "$SIMPUL_WEBHOOK_SECRET" -r | cut -d' ' -f1)"
curl -sS -X POST http://127.0.0.1:8080/v1/webhooks/github \
  -H "X-GitHub-Event: pull_request" \
  -H "X-Hub-Signature-256: $SIG" \
  -H 'Content-Type: application/json' \
  --data "$BODY"
```

### Secrets

No API response contains a secret value. Intent responses carry `psk_ref` references such as `env:SIMPUL_PSK_HQ_BRANCH`; plan responses carry only short 12-character value hashes under `secret_hashes`, matching plan output. Error bodies are generic for device and credential failures.

### React panel

The `/app/` route serves a React + Vite + TypeScript strict panel embedded in the Go binary. All five screens are live: Overview at `/app/`, Tunnels at `/app/tunnels`, Groups at `/app/groups`, Plan at `/app/plan`, and Audit at `/app/audit`. The screens read `/v1/session`, `/v1/overview`, `/v1/tunnels`, `/v1/groups`, `/v1/plan`, and `/v1/audit`; components render the API response and contain no sample data. Design tokens are CSS custom properties in `web/src/styles/tokens.css`, and `StatusPill`, `Card`, `DataTable`, and `Feedback` are the shared React primitives.

Overview caches the pending plan for five seconds so a screen load does not call the device every time. `GET /v1/overview?refresh=1` bypasses that cache, the Plan screen always asks for a fresh plan, and a successful apply invalidates the cached preview. `GET /v1/plan` returns the plan plus `apply_allowed` and `apply_blocked_reason`, so the SPA can disable apply for a read-only session, missing mTLS certificate, invalid intent, unavailable device, or an empty plan.

Vite builds into `web/dist`, `web/embed.go` embeds that directory, and the login form returns to `/app/` through `next` only after validating that the target is a local `/app/` path. A committed `web/dist/placeholder` keeps `go:embed` valid in a clean checkout. Vite empties `dist` on build and a small postbuild script restores the placeholder, while `web/dist` assets remain gitignored. The Dockerfile builds Node first, then Go, and uses a distroless runtime. The image carries the control-plane binary and panel, not strongSwan; a deployment that plans or applies must provide `swanctl` and vici through its device integration or a derived image.

Development uses two processes:

```sh
go run ./cmd/simpul serve --config simpul-serve.yaml
npm --prefix web run dev
```

Vite proxies `/v1`, `/login`, and `/logout` to `http://127.0.0.1:8080`. CI runs `npm ci` and `npm run build` before Go build, vet, format, and test.

### Browser session and login

Only the login form and logout remain server-rendered. `GET /` returns `303` to `/app/`. The retired GET template routes `/tunnels`, `/groups`, `/plan`, `/audit`, and `/static/{path}` return `404`; `POST /apply` has no route and returns `405`. Their templates, htmx asset, and stylesheet are removed. The login form accepts a configured read or apply token, and `/login?next=/app/` returns to the SPA only after the target passes the local `/app/` check.

The browser session is a signed cookie named `simpul_panel_session`: HMAC-SHA256 with a key generated at `serve` startup, `HttpOnly`, `SameSite=Strict`, `Secure` on TLS, and an eight-hour lifetime. The signed payload includes the token digest, so every request checks the session against the live token set; rotating, expiring, or removing the token revokes the session immediately. The signing key is in memory, so a serve restart signs everyone out. `panel.cookie_secure: true` also marks cookies Secure when TLS terminates before serve and `r.TLS` is nil. The login form carries a short-lived signed login CSRF cookie. `GET /v1/session` exposes the per-session CSRF token to the SPA; logout and apply reject a missing or wrong token with `403`.

A read session can view every screen but cannot apply. Plan shows the disabled apply control and the server-provided reason. An apply session can enter a reason and apply from Plan. The button names the effect, for example `Apply 1 change to hq-fw`, and sends the plan id and reason to `POST /v1/apply` with `X-CSRF-Token`. That endpoint accepts either an apply-scope bearer token or an apply-scope panel cookie; both paths require a verified client certificate when mTLS is enabled. The server still rejects a missing reason, a read-only session, a stale plan id, and a plan whose device or intent changed. The apply actor is the session or token name.

The JSON endpoints use `Cache-Control: no-store`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. The SPA shell and login page are also `no-store`; hashed SPA assets are immutable. The panel never renders a secret value or a full secret hash. Plan responses use the same 12-character hash prefixes as the JSON API and CLI; audit rows shorten plan ids.

If vici is unavailable, the JSON endpoints still return `200` with section error fields. Overview, Tunnels, and Plan name the unavailable data instead of inventing values; an unavailable device does not turn the screen into a blank page. Tables have captions and column headers, the tunnel view uses `role="tablist"`, `role="tab"`, and `role="tabpanel"`, status uses words as well as color, and every control has a visible keyboard focus ring. The OpenAPI contract documents every panel endpoint under the `panel` tag.

## Audit

Every apply writes a row to `audit_log`: who (`actor`), when (`at`), the `plan_id`, the diff `summary`, the operator's `reason`, and the `result` (`applied`, `noop`, or `failed: ...`). A no-op apply is still audited. An apply through the HTTP API uses the token **name** as `actor`, so the audit row names the credential rather than a person.

Audit retention is a deliberate 180-day window, adjustable with `--audit-max-age`. It only deletes rows older than the window and never deletes a row whose plan id is still the applied-plan baseline.

Every reconcile round also writes one row with action `reconcile`, the round's `plan_id` (the applied baseline's plan id, empty when there is no baseline), a `summary` of the drift or repair diff, a generated `reason`, and a `result`: `clean`, `drift`, `no-baseline`, `failed: ...`, or the repair pair. An automatic repair first writes the row with result `repairing` and the reason `reconcile: daemon has no loaded state`, because the reason must exist before the device is written; after the apply it finalizes the same row to `repaired` or `failed: ...`. If the initial row cannot be written, the repair is refused. This leaves a trace even when the process dies during the apply.

The `plan_id` now hashes the canonical desired config together with the secret-value fingerprint, so rotating a credential produces a new plan id even when the rendered file is unchanged. The audit row and the applied-plan baseline contain only that hash-derived id and per-secret hashes; no secret value is written to the database or printed.

## Storage

SQLite through `modernc.org/sqlite`, so the build stays free of CGO. Tables: `devices`, `prefixes`, `groups`, `group_members`, `tunnels`, `terminations`, `policies`, `snapshots`, `audit_log`, `device_snapshots`, and `applied_plans`. Migrations are numbered and tracked with `PRAGMA user_version`; each migration and its version bump commit in one transaction. Add schema changes as a new entry in `internal/store/schema.go`.

`device_snapshots` appends one row per `observe`: device label, config path, time, the parsed config as JSON, the health report as JSON, and any health error. `applied_plans` keeps one row per device, replaced by the next successful apply: plan id, time, config path, the desired config as JSON, and the secret-value fingerprint as JSON. Both configs contain secret references, never values, and the fingerprint holds only SHA-256 hashes.

Snapshot retention runs on every `observe` and on demand through `simpul prune`. Per device it keeps the newest `--keep` rows (default 100) and deletes rows older than `--max-age` (default 720h); zero disables that limit, and both zero deletes nothing. Audit retention runs through `prune --audit-max-age` (default 180 days). It never deletes a row whose plan id is still the applied-plan baseline. `audit_log.plan_id` is `NOT NULL DEFAULT ''` in the current schema; the prune query also treats a legacy NULL as empty, because `NULL NOT IN (...)` would otherwise never match. `applied_plans` is the drift baseline, not history, and survives every prune; the tests assert that explicitly.

## Phases

- **P0 (done):** intent model, validation, selector resolution, policy rules, initial schema, driver contract, `validate`.
- **P1 (done):** strongSwan renderer, strongSwan driver, `plan`/`apply`/`observe`, audit log, live Docker verification.
- **P2 (done):** device snapshots, `drift` against the last applied plan, secret fingerprints, direct-vici health.
- **P3 (done):** automatic `reconcile` with a narrow repair policy, backoff, and an audit trace; snapshot and audit retention through `prune`; the HTTP API with scoped bearer tokens, token rotation, per-token rate limits, optional apply mTLS, a GitHub PR webhook, Prometheus metrics, and readiness checks; and the server-rendered control panel MVP. The OpenAPI 3.1 contract and CI checks are in place.
- **P4 (done):** React + Vite panel with all five screens, cookie-session JSON endpoints, apply through the SPA with CSRF and plan-id binding, a short Overview plan cache, the embedded production build, a distroless multi-stage image, and removal of the template panel. Only login and logout remain server-rendered.

## Known limitations

- Only strongSwan is implemented; rendering assumes PSK authentication and one child SA per tunnel.
- `Read` parses the `swanctl.conf` Simpul manages. `Health` fills part of the old gap, but loaded connection *field values* are not compared: an out-of-band change that unloads and reloads a connection under the same name, with different proposals or traffic selectors, is invisible if the file is intact. Detecting that means diffing `list-conns` against the file, which is not implemented.
- Health compares the loaded connection set and SA states. A connection that is loaded and idle because its `trap` policy has seen no traffic is reported as `absent` but is not drift. An IKE_SA without an installed CHILD_SA is reported as `established` and is also not drift.
- Rendered connections use `start_action = trap`, so `apply` installs a trap policy rather than establishing an SA; the SA comes up when traffic matches. Verification after apply confirms the file matches the plan and that `swanctl --load-all` succeeded, not that every SA came up. The integration test proves the tunnel reaches `ESTABLISHED` once traffic flows.
- Drift and reconcile compare against the last applied plan, keyed by the `--device` label. Using different labels for one device creates separate baselines and makes one of them look like it has no baseline.
- Reconcile repairs only a daemon that has zero loaded connections while the baseline expects at least one. A daemon that lost one connection out of several, or loaded something extra, is reported but left for an operator. Field-level drift is not written automatically either.
- Reconcile has no leader election. Running two reconcile processes against one database and device is not coordinated; both could repair and audit, though the apply itself is idempotent.
- Secret rotation is detected only when the referenced environment variable holds a different value at plan time. Drift does not compare secret values (it cannot see the daemon's credentials), so a rotated value is visible through `plan`/`apply`, not `drift`.
- A secret whose value changes in the environment, with an unchanged intent, produces a plan diff only while a baseline exists from a prior apply. The value itself is never stored; only its SHA-256 hash is kept for comparison.
- Snapshot retention is per device. Audit retention is global to the database and defaults to 180 days, except rows whose plan id is still the applied-plan baseline. `applied_plans` itself is never pruned.
- `Health` needs read access to charon's vici socket (`--vici-socket`, default `/run/charon.vici`). A container or non-root user without access reports `daemon: unavailable`; drift and reconcile then exit non-zero, and reconcile never repairs without health.
- One `serve` process serves one intent and one device. Token rotation is a CLI operation followed by `SIGHUP` (or a restart); there is no HTTP rotation endpoint. Rate limit buckets are in-memory and reset on restart or configuration reload. Applying needs the same credential environment variables as the CLI, because the driver resolves secret references at apply time.
- Issued API plan ids live in memory for 15 minutes. A restart invalidates them, and an apply after a restart gets `404`, even for a plan that was valid before. The API plan id binds desired and observed state; the applied-plan baseline stores that API id.
- The GitHub webhook needs `git` and a local repository checkout at `webhook.repo`; it reads `intent_in_repo` at the PR head commit but never checks out the tree. It only accepts the listed pull_request actions and cannot apply.
- mTLS gates `POST /v1/apply` for both the bearer and panel-session paths; read routes still rely on bearer tokens or the panel cookie. When mTLS is disabled the apply path is token-only and startup says so. The panel has no user accounts or role administration: a configured token determines the session scope. Session keys are in memory, so a serve restart signs everyone out. The panel edits no intent or device fields; it only reviews and applies the rendered plan. Apply is available only from the Plan screen.
- Metrics are process-local except the apply and repair counters, which are reconstructed from the audit log at scrape time. CLI plan and drift operations are not part of the API process's counters, and apply duration covers API applies only.
- CI runs only hermetic checks and never the Docker integration test. Branch protection and the required status check are repository settings that the account owner must configure manually; see the README.
- The Docker integration peers use strongSwan's kernel-netlink backend, so the host kernel must support ESP (`esp4` loaded or built in). The test no longer needs `/dev/net/tun`.
- The E2E script cannot force the store readiness check to fail by removing or chmodding the SQLite file behind a live process, because `Ping` runs `SELECT 1` on the open handle. It reports a skip for that one probe; the vici `503` path is still exercised. The store failure branch would need an in-process test or a deliberate failpoint. The script checks the SPA shell and JSON endpoints with HTTP cookies, not a browser accessibility or visual matrix.
- The React panel has no automation for browser rendering, keyboard traversal, or responsive layout. The Go API tests and the e2e script cover the JSON contracts, CSRF, apply, and session behavior, but visual and accessibility checks remain manual.
- The Overview plan preview is a five-second in-memory cache for one process. A second serve process has its own cache, and a plan can be up to five seconds stale until the Plan screen or `?refresh=1` asks again.
- A clean checkout builds from the embed placeholder and serves `503` at `/app/` until `npm --prefix web run build` runs. CI and the Dockerfile build the frontend first, so shipped binaries contain the real shell.
- The distroless image contains the control-plane binary and embedded web assets, not strongSwan, `swanctl`, or charon. Planning and applying inside that container needs a derived image or a device integration that provides `swanctl` and the vici socket.
