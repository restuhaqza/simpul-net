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

IKE and ESP proposals default to `aes256gcm16-sha256-ecp256, aes256-sha256-modp2048` and can be overridden per tunnel. Authentication is PSK throughout: the intent stores `psk_ref: env:NAME`, and the renderer writes `secret = "%env:NAME%"`. A literal secret cannot pass rendering, so rendered files and the repository never contain one.

## Driver contract

```go
type Driver interface {
	Name() string
	Read(ctx context.Context, d Device) (Observed, error)
	Plan(ctx context.Context, d Device, want Desired) (Diff, error)
	Apply(ctx context.Context, d Device, diff Diff, opts ApplyOpts) error
}
```

A driver keeps no state of its own: every call starts from the device. `Plan` returns a structured diff of add, update, and delete changes with field-level before and after values, not a text diff. `Apply` consumes the diff and must be idempotent; an empty diff changes nothing.

The strongSwan driver owns one `swanctl.conf`. `Read` parses that file; a missing file means the device enforces nothing yet. `Apply` renders the file, keeps the previous version as `<path>.bak`, writes atomically, runs `swanctl --load-all --file <path>`, and re-reads the file to confirm it matches the plan. If reloading fails, the previous file is restored and reloaded, and the apply reports the failure.

Every driver ships with a fake implementation, so the plan and apply flow can be tested without a device.

## CLI

```
simpul validate <intent.yaml>             check the intent, print group resolution
simpul plan <intent.yaml>                 show the diff against the device
simpul apply <intent.yaml> --reason TEXT  apply and audit
simpul observe                            show what the device enforces
simpul version
```

Device flags are `--config` (default `/etc/swanctl/swanctl.conf`), `--swanctl-bin` (default `swanctl`), `--device` (label, default `localhost`), and `--db` (audit database, default `simpul.db`). `apply` also takes `--actor` (default `$SIMPUL_ACTOR`, then `$USER`) and `--dry-run`.

Exit codes: 0 success, 1 intent or device failure, 2 wrong usage. `apply` refuses to run without `--reason`.

## Audit

Every apply writes a row to `audit_log`: who (`actor`), when (`at`), the `plan_id` (a fingerprint of the desired config, stable across applies of the same intent), the diff `summary`, the operator's `reason`, and the `result` (`applied`, `noop`, or `failed: ...`). A no-op apply is still audited.

## Storage

SQLite through `modernc.org/sqlite`, so the build stays free of CGO. Tables: `devices`, `prefixes`, `groups`, `group_members`, `tunnels`, `terminations`, `policies`, `snapshots`, `audit_log`. Migrations are numbered and tracked with `PRAGMA user_version`; each migration and its version bump commit in one transaction. Add schema changes as a new entry in `internal/store/schema.go`.

## Phases

- **P0 (done):** intent model, validation, selector resolution, policy rules, initial schema, driver contract, `validate`.
- **P1 (current):** strongSwan renderer, strongSwan driver, `plan`/`apply`/`observe`, audit log.
- **P2 (next):** drift detection, reconcile loop, more vendors, certificate authentication, HTTP API.

## Known limitations

- Only strongSwan is implemented; rendering assumes PSK authentication and one child SA per tunnel.
- `Read` parses the `swanctl.conf` Simpul manages. Live daemon state (`swanctl --list-conns`) is not parsed, so out-of-band changes made directly on the daemon are invisible until they reach the file.
- Verification after apply confirms the file matches the plan and that `swanctl --load-all` succeeded; it does not prove that every SA came up.
