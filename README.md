# simpul

[![CI](https://github.com/restuhaqza/simpul-net/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/restuhaqza/simpul-net/actions/workflows/ci.yml)

Simpul manages IPsec VPN policy as code. An operator writes the intent in one YAML file, reviews and versions it, and a single binary renders and applies it to the device. The project is early: P1 covered intent validation, strongSwan rendering, `plan`/`apply`/`observe`, and an audit log; P2 added device snapshots, `drift`, secret fingerprints, and daemon health; P3 adds an automatic `reconcile` loop, snapshot retention, an HTTP API with scoped bearer tokens, optional apply mTLS, a GitHub PR webhook, and a server-rendered control panel. P4 ports all five control-panel screens to React + Vite at `/app/` and retires the template panel.

![Simpul React control panel overview showing device status, drift issues, readiness, pending plan, managed tunnels, and recent activity](docs/screenshots/panel-overview.png)

*React control panel overview with demo data.*

## Build and test

```sh
go build ./...
go test ./...
```

The binary is `./simpul` after `go build -o simpul ./cmd/simpul`.

CI runs the same checks on every push to `main` and every pull request. Run them locally before pushing:

```sh
go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./...
```

The workflow is `.github/workflows/ci.yml`; it uses `actions/setup-go` with the module cache. It never sets `SIMPUL_DOCKER_TESTS`, because the Docker integration test needs a kernel with ESP support and must stay opt-in.

`go test ./...` is hermetic. The strongSwan driver also has an opt-in test that runs against a real charon in Docker:

```sh
SIMPUL_DOCKER_TESTS=1 go test ./internal/driver/strongswan -run Integration -v
```

It builds two strongSwan peers, loads an intent on each side, applies one through the driver, and checks the SA, daemon health over vici, secret fingerprinting, and the no-op second apply. The same run proves reconcile: it wipes the daemon's loaded state, repairs it, pings the tunnel to `ESTABLISHED`, and checks that file drift, idle traps, and missing baselines behave as specified. It also runs `simpul serve` against the peer and checks that API drift reads do not move the baseline.

The peers use strongSwan's kernel-netlink backend, so the host kernel needs ESP support: the `esp4` module (loaded on demand) or ESP built in. The test needs `NET_ADMIN` containers but not `/dev/net/tun`. CI deliberately does not run this test. See [docs/spec.md](docs/spec.md#integration-test) for details.

If the host has no kernel ESP but does have `/dev/net/tun`, run the same test with the test-only libipsec image variant:

```sh
docker build --build-arg STRONGSWAN_CONF=strongswan-libipsec.conf \
  -t simpul-strongswan-integration:libipsec \
  internal/driver/strongswan/testdata/docker

SIMPUL_DOCKER_TESTS=1 \
SIMPUL_DOCKER_IMAGE=simpul-strongswan-integration:libipsec \
SIMPUL_DOCKER_IPSEC=libipsec \
go test ./internal/driver/strongswan -run Integration -v
```

That variant runs strongSwan's userland `kernel-libipsec` backend, which encrypts packets in user space and needs a TUN device. Use it only to run the test on an ESP-less host; the production configuration and the default test image use kernel ESP.

For a rerunnable end-to-end matrix, run `scripts/e2e.sh`. It builds the real binary, starts two strongSwan peers in Docker, runs the CLI and a real `simpul serve`, and prints a PASS/FAIL row for CLI commands, drift, every reconcile repair class, API auth and conflict responses, the panel, SIGHUP, and snapshot/audit retention. It exits non-zero if any executed check fails. The store-readiness probe is skipped when the host cannot make an open SQLite handle fail externally; vici-readiness failure is exercised.

The script needs Docker with `NET_ADMIN` and a host kernel with ESP support. It does not need `/dev/net/tun`, and it is not part of CI. It creates its own network, containers, database, and temporary directory, then removes them; set `SIMPUL_E2E_KEEP=1` to keep the artifacts. See [docs/spec.md](docs/spec.md#end-to-end-acceptance-script) for the covered matrix and current limits.

## React panel

The React + Vite control panel lives at `/app/`. All five screens read live data: Overview at `/app/`, Tunnels, Groups, Plan, and Audit. Only the login form remains server-rendered at `/login`, because its CSRF and `next` behavior is already tested. `/` redirects to `/app/`.

`web/` contains Vite, React 19, React Router, and TypeScript in strict mode. Design tokens live in `web/src/styles/tokens.css`; the React components use those CSS custom properties. Vite builds to `web/dist`, and `web/embed.go` embeds that directory into the Go binary. The committed `web/dist/placeholder` keeps `go:embed` valid in a clean checkout before npm runs; the build empties and recreates `dist`, then restores the placeholder, while `web/dist` contents stay gitignored.

Run the two development processes in separate terminals:

```sh
go run ./cmd/simpul serve --config simpul-serve.yaml
npm --prefix web run dev
```

Open `http://127.0.0.1:5173/app/`. Vite proxies `/v1`, `/login`, and `/logout` to the Go server on port 8080. Override the target with `SIMPUL_DEV_SERVER`.

For a production build:

```sh
npm --prefix web run build
go build -o simpul ./cmd/simpul
```

The Dockerfile is a multi-stage build: Node builds the web panel, Go builds a static binary with the real `web/dist` embedded, and the runtime is distroless. One binary and one container serve the API and both panels.

```sh
docker build -t simpul .
docker run --rm -p 8080:8080 \
  -v "$PWD/simpul-serve.yaml:/etc/simpul/serve.yaml:ro" \
  simpul
```

The image contains the control-plane binary and embedded panel, not strongSwan. A deployment that plans or applies must provide `swanctl` and the charon vici socket through its device integration or a derived image.

The cookie-authenticated panel endpoints are `GET /v1/session`, `GET /v1/overview`, `GET /v1/tunnels`, `GET /v1/groups`, `GET /v1/plan`, and `GET /v1/audit`. Apply uses `POST /v1/apply` with the session cookie, an apply-scope token session, and `X-CSRF-Token`; the existing bearer-token API path still works. The login form honors `/login?next=/app/` and rejects off-site redirects. CI builds `web/` before `go build` and `go test`, so the embedded assets are real in CI.

## Commands

```sh
simpul validate testdata/intent.yaml                    # check the intent, print group resolution
simpul plan testdata/intent.yaml --config ./swanctl.conf # show what apply would change
simpul apply testdata/intent.yaml --reason "..." --config ./swanctl.conf
simpul observe --config ./swanctl.conf                   # read the device, print health, snapshot it
simpul drift --config ./swanctl.conf                     # compare with the last applied plan
simpul reconcile --once --apply --config ./swanctl.conf  # observe/drift, repair only a lost daemon state
simpul prune --keep 50 --max-age 720h --audit-max-age 4320h  # delete old snapshots and audit rows
simpul serve --config simpul-serve.yaml                  # serve the HTTP API
simpul token-rotate --name dashboard --expires 720h      # rotate a serve token; print it once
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

In the long-running loop, device and vici failures are transient and use exponential backoff with per-device jitter: `--backoff-initial` (default 5s), `--backoff-max` (default 5m), and `--backoff-jitter` (default 0.2). A success resets the delay. Store, config, intent, and credential failures are fatal and stop the daemon with a non-zero exit.

Snapshots no longer grow without bound. `observe` applies retention after every snapshot, and `simpul prune` applies it on demand, both with `--keep N` (default 100 per device, 0 keeps all) and `--max-age DURATION` (default 720h, 0 disables). Negative values are rejected. Retention deletes only rows in `device_snapshots`; the applied-plan baseline in `applied_plans` survives every prune, which the tests check explicitly.

`prune` also removes audit rows older than **180 days** by default (`--audit-max-age`, 0 disables). A row whose plan id is still referenced by `applied_plans` is never deleted, so the current baseline remains traceable. The default window is a deliberate choice recorded in the spec.

## HTTP API

`simpul serve --config simpul-serve.yaml` serves one intent and one device. Tokens are configured as SHA-256 hashes, never plaintext:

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
    hash: sha256:6f...            # printf %s "$TOKEN" | sha256sum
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

`read` tokens can call intent, plan, drift, group members, and metrics. `apply` tokens can do those too, and only they may call apply; a read token gets `403`. Requests are limited per token name by a token bucket, defaulting to 10 requests per second with a burst of 20. An over-limit request gets `429` with `Retry-After`. Use `simpul token-rotate --name NAME --expires 720h` to write a fresh digest and expiry; the plaintext token is printed once to stdout and never written to the config or a log. Send `SIGHUP` to reload the file without restarting serve. A valid reload atomically swaps the token set, rate limits, and panel cookie setting; an invalid file keeps the previous configuration and logs an error. Other configuration changes require a restart.
 Missing, unknown, and expired tokens get the same `401` body, so an error cannot reveal whether a token exists. The apply route additionally requires a verified client certificate when mTLS is enabled; when it is disabled, startup logs that apply is token-only.

`GET /metrics` is behind a read token and exposes `simpul_plan_total`, `simpul_apply_total`, `simpul_drift_total`, `simpul_repair_total`, `simpul_apply_duration_seconds`, `simpul_loaded_connections`, and `simpul_last_drift_age_seconds`, each labelled by device. `simpul_plan_total` counts explicit `POST /v1/plan` requests only; rendering panel pages does not increment it. Apply and repair counters are rebuilt from the audit log at scrape time, so a reconcile process sharing the database is visible. `/readyz` checks the store, the intent, and vici; a failure returns 503 with a per-check reason.

The OpenAPI 3.1 contract is [docs/openapi.yaml](docs/openapi.yaml). `TestOpenAPIDocumentsEveryRoute` compares the server's registered routes, methods, and response statuses with that document, so a route change without a contract change fails CI.

`POST /v1/plan` returns a plan id that binds the desired config and the observed device state. `POST /v1/apply` requires that id and a non-empty reason. An unknown id is `404`; an id whose device or intent changed is `409`. A successful API apply writes the token name as the audit actor, the plan id, the diff summary, the reason, and `applied` or `noop`, then stores the baseline.

```sh
TOKEN=... # the plaintext bearer token
AUTH="Authorization: Bearer $TOKEN"
BASE=http://127.0.0.1:8080

curl -sS $BASE/healthz
curl -sS $BASE/readyz
curl -sS $BASE/v1/intent -H "$AUTH"
curl -sS -X POST $BASE/v1/plan -H "$AUTH"
curl -sS -X POST $BASE/v1/apply -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"plan_id":"2d5005db2f646cf0","reason":"ticket OPS-42"}'
curl -sS $BASE/v1/drift -H "$AUTH"
curl -sS $BASE/v1/groups/hq-prod/members -H "$AUTH"

BODY='{"action":"opened","number":7,"pull_request":{"head":{"sha":"'"$SHA"'"}},"repository":{"full_name":"org/repo"}}'
SIG="sha256=$(printf %s "$BODY" | openssl dgst -sha256 -hmac "$SIMPUL_WEBHOOK_SECRET" -r | cut -d' ' -f1)"
curl -sS -X POST $BASE/v1/webhooks/github \
  -H "X-GitHub-Event: pull_request" \
  -H "X-Hub-Signature-256: $SIG" \
  -H 'Content-Type: application/json' --data "$BODY"
```

The webhook requires a valid HMAC signature; without one it returns `401`, and without a configured secret it returns `503`. It plans the intent stored at the PR head commit (`git show <sha>:<intent_in_repo>`) and never applies. No API response contains a secret value: intent responses carry `psk_ref` references, and plan responses carry only short 12-character value hashes under `secret_hashes`.

## Control panel

`simpul serve` serves the React + Vite control panel at `/app/` for the same intent and device. It has five screens: **Overview** at `/app/`, **Tunnels** at `/app/tunnels`, **Groups** at `/app/groups`, **Plan** at `/app/plan`, and **Audit** at `/app/audit`. Every screen reads live data from a JSON endpoint; the React components contain no sample data. `/` redirects to `/app/`. Only `/login` and `/logout` remain server-rendered, so the login form keeps its existing CSRF and same-origin `next` behavior.

Open `http://127.0.0.1:8080/app/` and enter a configured read or apply token once. The browser receives a signed `HttpOnly`, `SameSite=Strict` session cookie, marked `Secure` on TLS and valid for eight hours. `panel.cookie_secure: true` also marks cookies Secure when TLS terminates in front of serve. Sessions are bound to the token digest: rotating or removing the token ends the browser session on its next request. A read session can view every screen but cannot apply; Plan shows the apply button disabled with the reason. An apply session can enter a reason and apply from Plan. The button names the effect, such as `Apply 1 change to hq-fw`, and sends the plan id and reason to `POST /v1/apply` with the session's `X-CSRF-Token`. The server still rejects a missing reason, a stale plan, a read-only session, and a missing client certificate when mTLS is enabled.

Overview caches the pending plan for five seconds so loading the screen does not call the device on every request; `?refresh=1` bypasses the cache, and a successful apply invalidates it. The panel never renders secret values or full secret hashes, only the same 12-character prefix used by `plan`. If vici is unavailable, the JSON endpoints return section errors and the screens name the unavailable data instead of inventing values. Tables have captions and column headers, the tunnel view uses ARIA tabs, and every control has a visible keyboard focus ring.

The panel endpoints are in [docs/openapi.yaml](docs/openapi.yaml) under the `panel` tag. `go test ./internal/api` checks login, cookie flags, CSRF rejection, read-only apply rejection, session apply auditing, plan caching, live tunnel/group/audit data, and the retired template routes.

## Repository protection (manual)

A repository file cannot enable branch protection. The account owner must set it in the GitHub UI:

1. Open the repository, then **Settings > Rules > Rulesets > New ruleset > New branch ruleset**.
2. Name it `main protection`, target the default branch, and set enforcement to **Active**.
3. Enable **Require a pull request before merging** (one approval is a reasonable minimum).
4. Enable **Require status checks to pass**, then add the CI job **build, vet, format, test**.
5. Enable **Block force pushes** and restrict branch deletions.
6. Create the ruleset.

The classic alternative is **Settings > Branches > Add branch protection rule**, targeting `main`, with the same status check and pull-request options. Until the owner configures one of these, the CI badge reports results but does not block a direct push.

## Layout

```
cmd/simpul                   CLI: validate, plan, apply, observe, drift, reconcile, prune, serve, version
internal/intent              intent types, YAML loader, cross-reference checks
internal/resolve             group selector language and prefix resolution
internal/policy              built-in rules that need no device
internal/render              intent to swanctl.conf, with golden-file tests
internal/driver              Driver contract, structural diff, health types, fake driver
internal/driver/strongswan   swanctl.conf parser, vici client, secret fingerprint, integration test
internal/store               SQLite schema, migrations, audit, snapshots, retention, applied plans
internal/api                 HTTP API, token scopes, mTLS, GitHub webhook, React panel endpoints and login
internal/audit               audit event types (TODO)
web                          Vite + React + TypeScript panel and embedded dist placeholder
testdata                     intent examples, render goldens, resolution golden
internal/driver/strongswan/testdata/docker  strongSwan image and intents for the opt-in test
scripts/e2e.sh                rerunnable Docker and real-process acceptance matrix
Dockerfile                   multi-stage Node + Go build with a distroless runtime
docs/spec.md                 specification summary
```

The full specification summary is in [docs/spec.md](docs/spec.md).
