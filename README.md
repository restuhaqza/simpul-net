# simpul

Simpul manages IPsec VPN policy as code. An operator writes the intent in one YAML file, reviews and versions it, and a single binary renders and applies it to the device. The project is early: phase P1 covers intent validation, strongSwan rendering, `plan`/`apply`/`observe`, and an audit log.

## Build and test

```sh
go build ./...
go test ./...
```

The binary is `./simpul` after `go build -o simpul ./cmd/simpul`.

## Commands

```sh
simpul validate testdata/intent.yaml                    # check the intent, print group resolution
simpul plan testdata/intent.yaml --config ./swanctl.conf # show what apply would change
simpul apply testdata/intent.yaml --reason "..." --config ./swanctl.conf
simpul observe --config ./swanctl.conf                   # show what the device enforces
simpul version
```

`validate` reports dangling references (a policy to a missing group, a tunnel without exactly two terminations, a termination to a missing device), the built-in policy rules, and any group whose selector matches no prefix. It exits 0 when the intent is valid, 1 when it is not, and 2 on wrong usage.

`apply` requires `--reason`, writes the rendered `swanctl.conf`, keeps the previous file as `<path>.bak`, reloads strongSwan with `swanctl --load-all --file <path>`, and verifies the result. Applying the same intent twice changes nothing the second time and is recorded as `noop` in the audit log. Use `--dry-run` to stop after the plan.

Secrets never enter the repository or a rendered file: `psk_ref: env:NAME` is emitted as `secret = "%env:NAME%"`, and the value stays in the environment.

## Layout

```
cmd/simpul                   CLI: validate, plan, apply, observe, version
internal/intent              intent types, YAML loader, cross-reference checks
internal/resolve             group selector language and prefix resolution
internal/policy              built-in rules that need no device
internal/render              intent to swanctl.conf, with golden-file tests
internal/driver              Driver contract, structural diff, fake driver
internal/driver/strongswan   swanctl.conf parser, file writer, reload, verify
internal/store               SQLite schema, migrations, audit log
internal/api                 HTTP API skeleton (TODO)
internal/audit               audit event types (TODO)
testdata                     intent examples, render goldens, resolution golden
docs/spec.md                 specification summary
```

The full specification summary is in [docs/spec.md](docs/spec.md).
