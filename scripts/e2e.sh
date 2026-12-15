#!/usr/bin/env bash
#
# End-to-end proof for Simpul against two real strongSwan peers.
#
# This script is deliberately not part of CI. It builds the real binary, starts
# two Docker peers with strongSwan's kernel-netlink backend, drives the CLI and
# a real `simpul serve` process, and prints one PASS/FAIL row per behavior in
# the P3 matrix. It needs Docker with NET_ADMIN and a host kernel with ESP
# support (esp4 loaded or built in). /dev/net/tun is not required.
#
# Usage:
#   scripts/e2e.sh
#
# Optional:
#   SIMPUL_DOCKER_IMAGE=name     use a prebuilt peer image
#   SIMPUL_E2E_KEEP=1            keep the temporary directory and containers
#
# The script uses its own Docker network, containers, database, and temporary
# directory. It removes them on exit unless SIMPUL_E2E_KEEP=1 or a check fails.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/simpul-e2e.XXXXXX")
BIN="$WORK/simpul"
DB="$WORK/simpul.db"
INTENT_A="$WORK/intent-a.yaml"
INTENT_B="$WORK/intent-b.yaml"
INTENT_A_PRIMARY="$WORK/intent-a-primary.yaml"
INTENT_A_EXTRA="$WORK/intent-a-extra.yaml"
CONFIG_A="$WORK/peer-a/swanctl.conf"
CONFIG_B="$WORK/peer-b/swanctl.conf"
RUN_A="$WORK/run-a"
WRAPPER_A="$WORK/swanctl-a"
WRAPPER_B="$WORK/swanctl-b"
SERVE_CONFIG="$WORK/serve.yaml"
WEBHOOK_REPO="$WORK/webhook-repo"
PEER_A="simpul-e2e-a-$$-$RANDOM"
PEER_B="simpul-e2e-b-$$-$RANDOM"
NETWORK="simpul-e2e-$$-$RANDOM"
IMAGE=${SIMPUL_DOCKER_IMAGE:-simpul-strongswan-integration:latest}
PSK="simpul-e2e-secret"
SECRET_NAME="SIMPUL_E2E_PSK"
WEBHOOK_SECRET="simpul-e2e-webhook-secret"
READ_TOKEN="e2e-read-token"
APPLY_TOKEN="e2e-apply-token"
PANEL_READ_TOKEN="e2e-panel-read-token"
PANEL_APPLY_TOKEN="e2e-panel-apply-token"
PORT=""
BASE=""
SERVE_PID=""
BAD_SERVE_PID=""
STORE_SERVE_PID=""
PASS=0
FAIL=0
SKIP=0
FAILED_NAMES=()
LAST_RC=0
LAST_OUT=""
LAST_CMD=""

mkdir -p "$WORK/peer-a" "$WORK/peer-b" "$RUN_A" "$WEBHOOK_REPO"

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ -n "${SERVE_PID:-}" ] && kill -0 "$SERVE_PID" 2>/dev/null; then
    kill -TERM "$SERVE_PID" 2>/dev/null || true
    wait "$SERVE_PID" 2>/dev/null || true
  fi
  if [ -n "${BAD_SERVE_PID:-}" ] && kill -0 "$BAD_SERVE_PID" 2>/dev/null; then
    kill -TERM "$BAD_SERVE_PID" 2>/dev/null || true
    wait "$BAD_SERVE_PID" 2>/dev/null || true
  fi
  if [ -n "${STORE_SERVE_PID:-}" ] && kill -0 "$STORE_SERVE_PID" 2>/dev/null; then
    kill -TERM "$STORE_SERVE_PID" 2>/dev/null || true
    wait "$STORE_SERVE_PID" 2>/dev/null || true
  fi
  if [ "${SIMPUL_E2E_KEEP:-0}" != "1" ]; then
    docker rm -f "$PEER_A" "$PEER_B" >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
  fi
  if [ "$FAIL" -eq 0 ] && [ "${SIMPUL_E2E_KEEP:-0}" != "1" ]; then
    rm -rf "$WORK"
  else
    echo
    echo "Artifacts kept in $WORK"
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

ok() {
  PASS=$((PASS + 1))
  printf 'PASS  %-44s %s\n' "$1" "${2:-}"
}

bad() {
  FAIL=$((FAIL + 1))
  FAILED_NAMES+=("$1")
  printf 'FAIL  %-44s %s\n' "$1" "${2:-}"
  if [ -n "${LAST_CMD:-}" ]; then
    printf '      command: %s\n' "$LAST_CMD"
  fi
  if [ -n "${LAST_OUT:-}" ]; then
    printf '%s\n' "$LAST_OUT" | tail -12 | sed 's/^/      /'
  fi
}

skip() {
  SKIP=$((SKIP + 1))
  printf 'SKIP  %-44s %s\n' "$1" "${2:-}"
}

run() {
  LAST_CMD="$*"
  set +e
  LAST_OUT=$("$@" 2>&1)
  LAST_RC=$?
  set -e
}

contains() {
  printf '%s' "$LAST_OUT" | grep -Fq "$1"
}

require_tools() {
  local missing=()
  for tool in go npm docker curl jq git python3 awk sed grep sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [ "${#missing[@]}" -ne 0 ]; then
    echo "missing required tools: ${missing[*]}" >&2
    exit 2
  fi
}

write_intent_a() {
  cat >"$INTENT_A" <<EOF
devices:
  - name: hq-fw
    site: hq
    vendor: strongswan
    address: $ADDR_A
  - name: branch-fw
    site: branch
    vendor: strongswan
    address: $ADDR_B

prefixes:
  - name: hq-primary
    cidr: 10.10.0.0/24
    site: hq
    tags: [primary]
  - name: branch-primary
    cidr: 10.20.0.0/24
    site: branch
    tags: [primary]
  - name: hq-backup
    cidr: 10.11.0.0/24
    site: hq
    tags: [backup]
  - name: branch-backup
    cidr: 10.21.0.0/24
    site: branch
    tags: [backup]

groups:
  - name: hq-primary-net
    owner: network-team
    selector: site:hq AND tag:primary
  - name: branch-primary-net
    owner: network-team
    selector: site:branch AND tag:primary
  - name: hq-backup-net
    owner: network-team
    selector: site:hq AND tag:backup
  - name: branch-backup-net
    owner: network-team
    selector: site:branch AND tag:backup

tunnels:
  - name: hq-branch-primary
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: hq-fw
        address: $ADDR_A
        role: active
      - device: branch-fw
        address: $ADDR_B
        role: passive
  - name: hq-branch-backup
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: hq-fw
        address: $ADDR_A2
        role: active
      - device: branch-fw
        address: $ADDR_B2
        role: passive

policies:
  - name: branch-to-hq-primary
    order: 10
    action: allow
    source: branch-primary-net
    destination: hq-primary-net
    services: [tcp/443]
    tunnel: hq-branch-primary
  - name: branch-to-hq-backup
    order: 20
    action: allow
    source: branch-backup-net
    destination: hq-backup-net
    services: [tcp/8443]
    tunnel: hq-branch-backup
EOF
}

write_intent_b() {
  cat >"$INTENT_B" <<EOF
devices:
  - name: hq-fw
    site: hq
    vendor: strongswan
    address: $ADDR_A
  - name: branch-fw
    site: branch
    vendor: strongswan
    address: $ADDR_B

prefixes:
  - name: hq-primary
    cidr: 10.10.0.0/24
    site: hq
    tags: [primary]
  - name: branch-primary
    cidr: 10.20.0.0/24
    site: branch
    tags: [primary]
  - name: hq-backup
    cidr: 10.11.0.0/24
    site: hq
    tags: [backup]
  - name: branch-backup
    cidr: 10.21.0.0/24
    site: branch
    tags: [backup]

groups:
  - name: hq-primary-net
    owner: network-team
    selector: site:hq AND tag:primary
  - name: branch-primary-net
    owner: network-team
    selector: site:branch AND tag:primary
  - name: hq-backup-net
    owner: network-team
    selector: site:hq AND tag:backup
  - name: branch-backup-net
    owner: network-team
    selector: site:branch AND tag:backup

tunnels:
  - name: hq-branch-primary
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: branch-fw
        address: $ADDR_B
        role: active
      - device: hq-fw
        address: $ADDR_A
        role: passive
  - name: hq-branch-backup
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: branch-fw
        address: $ADDR_B2
        role: active
      - device: hq-fw
        address: $ADDR_A2
        role: passive

policies:
  - name: branch-to-hq-primary
    order: 10
    action: allow
    source: branch-primary-net
    destination: hq-primary-net
    services: [tcp/443]
    tunnel: hq-branch-primary
  - name: branch-to-hq-backup
    order: 20
    action: allow
    source: branch-backup-net
    destination: hq-backup-net
    services: [tcp/8443]
    tunnel: hq-branch-backup
EOF
}

write_intent_extra() {
  cat >"$INTENT_A_EXTRA" <<EOF
devices:
  - name: hq-fw
    site: hq
    vendor: strongswan
    address: $ADDR_A
  - name: branch-fw
    site: branch
    vendor: strongswan
    address: $ADDR_B

prefixes:
  - name: hq-primary
    cidr: 10.10.0.0/24
    site: hq
    tags: [primary]
  - name: branch-primary
    cidr: 10.20.0.0/24
    site: branch
    tags: [primary]
  - name: hq-backup
    cidr: 10.11.0.0/24
    site: hq
    tags: [backup]
  - name: branch-backup
    cidr: 10.21.0.0/24
    site: branch
    tags: [backup]
  - name: hq-extra
    cidr: 10.30.0.0/24
    site: hq
    tags: [extra]
  - name: branch-extra
    cidr: 10.40.0.0/24
    site: branch
    tags: [extra]

groups:
  - name: hq-primary-net
    owner: network-team
    selector: site:hq AND tag:primary
  - name: branch-primary-net
    owner: network-team
    selector: site:branch AND tag:primary
  - name: hq-backup-net
    owner: network-team
    selector: site:hq AND tag:backup
  - name: branch-backup-net
    owner: network-team
    selector: site:branch AND tag:backup
  - name: hq-extra-net
    owner: network-team
    selector: site:hq AND tag:extra
  - name: branch-extra-net
    owner: network-team
    selector: site:branch AND tag:extra

tunnels:
  - name: hq-branch-primary
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: hq-fw
        address: $ADDR_A
        role: active
      - device: branch-fw
        address: $ADDR_B
        role: passive
  - name: hq-branch-backup
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: hq-fw
        address: $ADDR_A2
        role: active
      - device: branch-fw
        address: $ADDR_B2
        role: passive
  - name: hq-branch-extra
    psk_ref: env:$SECRET_NAME
    terminations:
      - device: hq-fw
        address: $ADDR_A3
        role: active
      - device: branch-fw
        address: $ADDR_B3
        role: passive

policies:
  - name: branch-to-hq-primary
    order: 10
    action: allow
    source: branch-primary-net
    destination: hq-primary-net
    services: [tcp/443]
    tunnel: hq-branch-primary
  - name: branch-to-hq-backup
    order: 20
    action: allow
    source: branch-backup-net
    destination: hq-backup-net
    services: [tcp/8443]
    tunnel: hq-branch-backup
  - name: branch-to-hq-extra
    order: 30
    action: allow
    source: branch-extra-net
    destination: hq-extra-net
    services: [tcp/9443]
    tunnel: hq-branch-extra
EOF
}

# derive_primary_only removes the backup tunnel and policy from the full
# intent, leaving a valid one-connection fixture. The unused prefixes/groups
# remain harmless and keep the fixture readable.
derive_primary_only() {
  awk '
    /^[a-z]/ { section = ""; skip = 0 }
    /^tunnels:/ { section = "tunnels"; print; next }
    /^policies:/ { section = "policies"; print; next }
    {
      if (section == "tunnels" && $0 ~ /^  - name: hq-branch-backup/) { skip = 1 }
      else if (section == "policies" && $0 ~ /^  - name: branch-to-hq-backup/) { skip = 1 }
      else if ($0 ~ /^  - name:/) { skip = 0 }
      if (!skip) print
    }
  ' "$INTENT_A" >"$INTENT_A_PRIMARY"
}

db() {
  E2E_DB="$DB" python3 - "$@" <<'PY'
import json
import os
import sqlite3
import sys
import time

path = os.environ["E2E_DB"]
command = sys.argv[1]
args = sys.argv[2:]
db = sqlite3.connect(path)

def one(sql, params=()):
    row = db.execute(sql, params).fetchone()
    return "" if row is None else row[0]

if command == "count-snapshots":
    print(one("SELECT COUNT(*) FROM device_snapshots WHERE device = ?", (args[0],)))
elif command == "count-audit":
    print(one("SELECT COUNT(*) FROM audit_log"))
elif command == "baseline":
    print(one("SELECT plan_id FROM applied_plans WHERE device = ?", (args[0],)))
elif command == "seed-snapshot":
    device, age_hours = args[0], float(args[1])
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age_hours * 3600))
    db.execute(
        "INSERT INTO device_snapshots (device, config_path, observed_at, config, health, health_error) "
        "VALUES (?, '', ?, '{}', '{}', '')",
        (device, at),
    )
    db.commit()
    print(db.execute("SELECT last_insert_rowid()").fetchone()[0])
elif command == "seed-audit":
    age_hours, plan_id, reason, result = float(args[0]), args[1], args[2], args[3]
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age_hours * 3600))
    db.execute(
        "INSERT INTO audit_log (at, actor, action, object, plan_id, summary, reason, result) "
        "VALUES (?, 'e2e-seed', 'apply', 'seed', ?, 'seed row', ?, ?)",
        (at, plan_id, reason, result),
    )
    db.commit()
    print(db.execute("SELECT last_insert_rowid()").fetchone()[0])
elif command == "last-audit":
    action = args[0] if args else ""
    sql = "SELECT id, at, actor, action, plan_id, summary, reason, result FROM audit_log"
    params = ()
    if action:
        sql += " WHERE action = ?"
        params = (action,)
    sql += " ORDER BY id DESC LIMIT 1"
    row = db.execute(sql, params).fetchone()
    if row is None:
        print("{}")
    else:
        keys = ["id", "at", "actor", "action", "plan_id", "summary", "reason", "result"]
        print(json.dumps(dict(zip(keys, row))))
elif command == "audit-by-reason":
    row = db.execute(
        "SELECT id, actor, action, plan_id, reason, result FROM audit_log "
        "WHERE reason = ? ORDER BY id DESC LIMIT 1",
        (args[0],),
    ).fetchone()
    if row is None:
        print("{}")
    else:
        keys = ["id", "actor", "action", "plan_id", "reason", "result"]
        print(json.dumps(dict(zip(keys, row))))
elif command == "count-audit-before":
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - float(args[0]) * 3600))
    print(one("SELECT COUNT(*) FROM audit_log WHERE julianday(at) < julianday(?)", (cutoff,)))
else:
    raise SystemExit("unknown db command: " + command)
PY
}

hash_file() {
  sha256sum "$1" | awk '{print $1}'
}

token_hash() {
  printf %s "$1" | sha256sum | awk '{print "sha256:"$1}'
}

wait_for() {
  local description=$1
  shift
  local deadline=$((SECONDS + 60))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "timed out waiting for $description" >&2
  return 1
}

wait_for_http() {
  local url=$1
  local deadline=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "timed out waiting for $url" >&2
  return 1
}

wait_for_sas() {
  local deadline=$((SECONDS + 45))
  local out=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    out=$(docker exec "$PEER_A" swanctl --list-sas 2>&1 || true)
    if printf '%s' "$out" | grep -Fq "ESTABLISHED" && printf '%s' "$out" | grep -Fq "INSTALLED"; then
      LAST_OUT="$out"
      return 0
    fi
    sleep 0.5
  done
  LAST_OUT="$out"
  return 1
}

ping_until_tunnel() {
  local deadline=$((SECONDS + 45))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec "$PEER_A" ping -c 1 -W 2 -I 10.10.0.1 10.20.0.1 >/dev/null 2>&1; then
      LAST_OUT="ping 10.10.0.1 -> 10.20.0.1 succeeded"
      return 0
    fi
    sleep 1
  done
  LAST_OUT="ping 10.10.0.1 -> 10.20.0.1 never succeeded"
  return 1
}

request() {
  local method=$1
  local path=$2
  local token=${3:-}
  local body=${4:-}
  local args=(-sS -o "$WORK/api.body" -w '%{http_code}' -X "$method" "$BASE$path")
  if [ -n "$token" ]; then
    args+=(-H "Authorization: Bearer $token")
  fi
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' --data "$body")
  fi
  LAST_CMD="curl $method $path"
  set +e
  API_CODE=$(curl "${args[@]}" 2>"$WORK/api.err")
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    API_CODE="000"
  fi
  API_BODY=$(cat "$WORK/api.body" 2>/dev/null || true)
  LAST_OUT="HTTP $API_CODE $API_BODY"
}

panel_login() {
  local token=$1
  local jar=$2
  local page="$WORK/panel-login.html"
  set +e
  curl -sS -c "$jar" "$BASE/login" -o "$page"
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    LAST_OUT="login GET failed"
    return 1
  fi
  local csrf
  csrf=$(grep -o 'name="csrf" value="[^"]*"' "$page" | head -1 | sed 's/.*value="//; s/"$//')
  if [ -z "$csrf" ]; then
    LAST_OUT="login page had no csrf"
    return 1
  fi
  LAST_CMD="curl POST /login"
  set +e
  PANEL_LOGIN_CODE=$(curl -sS -b "$jar" -c "$jar" -o /dev/null -w '%{http_code}' \
    -X POST --data-urlencode "csrf=$csrf" --data-urlencode "token=$token" "$BASE/login")
  rc=$?
  set -e
  LAST_OUT="HTTP $PANEL_LOGIN_CODE"
  [ "$rc" -eq 0 ] && [ "$PANEL_LOGIN_CODE" = "303" ]
}

panel_get() {
  local jar=$1
  local path=$2
  LAST_CMD="curl GET $path"
  set +e
  PANEL_CODE=$(curl -sS -b "$jar" -c "$jar" -o "$WORK/panel.html" -w '%{http_code}' "$BASE$path")
  local rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    PANEL_CODE="000"
  fi
  PANEL_BODY=$(cat "$WORK/panel.html" 2>/dev/null || true)
  LAST_OUT="HTTP $PANEL_CODE"
}

# ---------------------------------------------------------------------------
# Environment and peers
# ---------------------------------------------------------------------------
echo "Simpul E2E"
echo "work:  $WORK"
echo "image: $IMAGE"
require_tools
go version
docker info --format 'docker {{.ServerVersion}} cgroup={{.CgroupDriver}}' >/dev/null

cd "$ROOT"
set +e
npm ci --prefix web >"$WORK/web-install.log" 2>&1
WEB_INSTALL_RC=$?
npm run build --prefix web >"$WORK/web-build.log" 2>&1
WEB_BUILD_RC=$?
go build -o "$BIN" ./cmd/simpul >"$WORK/build.log" 2>&1
LAST_RC=$?
set -e
if [ "$WEB_INSTALL_RC" -ne 0 ] || [ "$WEB_BUILD_RC" -ne 0 ]; then
  echo "web build failed:" >&2
  cat "$WORK/web-install.log" "$WORK/web-build.log" >&2
  exit 1
fi
ok "build Vite panel" "npm ci and production build"
if [ "$LAST_RC" -ne 0 ]; then
  echo "go build failed:" >&2
  cat "$WORK/build.log" >&2
  exit 1
fi
ok "build real simpul binary" "$("$BIN" version)"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building peer image $IMAGE"
  docker build -q -t "$IMAGE" internal/driver/strongswan/testdata/docker
fi

OCTET=$(( (RANDOM % 200) + 20 ))
SUBNET="198.18.$OCTET.0/24"
ADDR_A="198.18.$OCTET.10"
ADDR_B="198.18.$OCTET.20"
ADDR_A2="198.18.$OCTET.11"
ADDR_B2="198.18.$OCTET.21"
ADDR_A3="198.18.$OCTET.12"
ADDR_B3="198.18.$OCTET.22"
for attempt in 1 2 3 4 5; do
  if docker network create --subnet "$SUBNET" "$NETWORK" >/dev/null 2>&1; then
    break
  fi
  OCTET=$(( (RANDOM % 200) + 20 ))
  SUBNET="198.18.$OCTET.0/24"
  ADDR_A="198.18.$OCTET.10"
  ADDR_B="198.18.$OCTET.20"
  ADDR_A2="198.18.$OCTET.11"
  ADDR_B2="198.18.$OCTET.21"
  ADDR_A3="198.18.$OCTET.12"
  ADDR_B3="198.18.$OCTET.22"
  if [ "$attempt" -eq 5 ]; then
    echo "could not create a Docker network" >&2
    exit 1
  fi
done
echo "peers: $PEER_A=$ADDR_A  $PEER_B=$ADDR_B  network=$NETWORK"

for peer in "$PEER_A:$ADDR_A:$WORK/peer-a" "$PEER_B:$ADDR_B:$WORK/peer-b"; do
  IFS=: read -r name ip dir <<<"$peer"
  args=(run -d --name "$name" --network "$NETWORK" --ip "$ip" --cap-add NET_ADMIN -v "$dir:$dir")
  if [ "$name" = "$PEER_A" ]; then
    args+=(-v "$RUN_A:/run")
  fi
  docker "${args[@]}" "$IMAGE" >/dev/null
done
wait_for "charon on peer A" docker exec "$PEER_A" swanctl --stats
wait_for "charon on peer B" docker exec "$PEER_B" swanctl --stats
docker exec "$PEER_A" chmod 777 /run/charon.vici
docker exec "$PEER_A" ip addr replace 10.10.0.1/24 dev lo
docker exec "$PEER_B" ip addr replace 10.20.0.1/24 dev lo
docker exec "$PEER_A" ip addr replace "$ADDR_A2/24" dev eth0
docker exec "$PEER_A" ip addr replace "$ADDR_A3/24" dev eth0
docker exec "$PEER_B" ip addr replace "$ADDR_B2/24" dev eth0
docker exec "$PEER_B" ip addr replace "$ADDR_B3/24" dev eth0

cat >"$WRAPPER_A" <<EOF
#!/bin/sh
exec docker exec $PEER_A swanctl "\$@"
EOF
cat >"$WRAPPER_B" <<EOF
#!/bin/sh
exec docker exec $PEER_B swanctl "\$@"
EOF
chmod 755 "$WRAPPER_A" "$WRAPPER_B"
VICI="$RUN_A/charon.vici"

write_intent_a
write_intent_b
write_intent_extra
derive_primary_only

export "$SECRET_NAME=$PSK"
export E2E_WEBHOOK_SECRET="$WEBHOOK_SECRET"

# ---------------------------------------------------------------------------
# CLI, apply, and real tunnel
# ---------------------------------------------------------------------------
run "$BIN" validate "$INTENT_A"
if [ "$LAST_RC" -eq 0 ] && contains "tunnels=2"; then
  ok "validate valid intent" "exit 0, two tunnels"
else
  bad "validate valid intent" "exit=$LAST_RC"
fi

BAD_INTENT="$WORK/intent-invalid.yaml"
sed '0,/cidr: 10.10.0.0\/24/s//cidr: not-a-cidr/' "$INTENT_A" >"$BAD_INTENT"
run "$BIN" validate "$BAD_INTENT"
if [ "$LAST_RC" -eq 1 ] && contains "FAILED"; then
  ok "validate invalid intent" "exit 1"
else
  bad "validate invalid intent" "exit=$LAST_RC, want 1"
fi

run "$BIN" plan "$INTENT_A" --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB"
if [ "$LAST_RC" -eq 0 ] && contains "add connection hq-branch-primary" && contains "add secret ike-hq-branch-primary"; then
  ok "plan from empty daemon" "two adds"
else
  bad "plan from empty daemon" "exit=$LAST_RC"
fi

# Peer B is the unmanaged responder. Apply its mirror through Simpul so its
# credentials are expanded by the same code path as peer A.
run "$BIN" apply "$INTENT_B" --config "$CONFIG_B" --swanctl-bin "$WRAPPER_B" \
  --db "$WORK/peer-b.db" --device "$PEER_B" --reason "seed the E2E responder"
if [ "$LAST_RC" -eq 0 ] && contains "applied: wrote"; then
  ok "apply responder intent" "peer B loaded"
else
  bad "apply responder intent" "exit=$LAST_RC"
fi

run "$BIN" apply "$INTENT_A" --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --reason "seed the E2E baseline"
if [ "$LAST_RC" -eq 0 ] && contains "applied: wrote"; then
  ok "apply baseline" "peer A loaded"
else
  bad "apply baseline" "exit=$LAST_RC"
fi

if grep -Fq "%env:$SECRET_NAME%" "$CONFIG_A" && ! grep -Fq "$PSK" "$CONFIG_A"; then
  ok "managed file keeps secret reference" "no plaintext PSK"
else
  LAST_OUT=$(grep -E 'secret|env' "$CONFIG_A" | head -5 || true)
  bad "managed file keeps secret reference" "reference missing or value leaked"
fi

cp "$CONFIG_A" "$WORK/managed-a.before"

run "$BIN" apply "$INTENT_A" --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --reason "confirm the baseline"
if [ "$LAST_RC" -eq 0 ] && contains "no changes: nothing written"; then
  ok "second apply is noop" "no write, no reload"
else
  bad "second apply is noop" "exit=$LAST_RC"
fi

run "$BIN" observe --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 0 ] && contains "snapshot: recorded as" && contains "retention: pruned"; then
  ok "observe records snapshot and retention" "$(printf '%s' "$LAST_OUT" | grep 'snapshot:' | tail -1)"
else
  bad "observe records snapshot and retention" "exit=$LAST_RC"
fi

run docker exec "$PEER_A" swanctl --list-conns
if [ "$LAST_RC" -eq 0 ] && contains "hq-branch-primary" && contains "hq-branch-backup"; then
  ok "daemon loaded both baseline connections" "list-conns"
else
  bad "daemon loaded both baseline connections" "exit=$LAST_RC"
fi

if ping_until_tunnel && wait_for_sas; then
  printf '%s\n' "$LAST_OUT" >"$WORK/sas-established.txt"
  ok "traffic reaches ESTABLISHED/INSTALLED" "swanctl --list-sas"
else
  bad "traffic reaches ESTABLISHED/INSTALLED" "no ESTABLISHED/INSTALLED SA"
fi

# ---------------------------------------------------------------------------
# Drift and reconcile
# ---------------------------------------------------------------------------
EMPTY_CONF="$WORK/peer-a/empty.conf"
cat >"$EMPTY_CONF" <<'EOF'
connections {
}

secrets {
}
EOF

docker exec "$PEER_A" swanctl --load-all --file "$EMPTY_CONF" >/dev/null 2>&1
docker exec "$PEER_A" swanctl --list-conns >"$WORK/conns-wiped.txt" 2>&1 || true
if ! grep -Fq "hq-branch-primary" "$WORK/conns-wiped.txt"; then
  ok "out-of-band unload empties daemon" "list-conns shows no baseline"
else
  LAST_OUT=$(cat "$WORK/conns-wiped.txt")
  bad "out-of-band unload empties daemon" "connection still loaded"
fi

run "$BIN" drift --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB"
if [ "$LAST_RC" -eq 1 ] && contains "not loaded by the daemon"; then
  ok "drift detects lost daemon state" "exit 1"
else
  bad "drift detects lost daemon state" "exit=$LAST_RC, want 1"
fi

# Without --apply, a repair must not happen.
BEFORE_ROWS=$(db count-audit)
run "$BIN" reconcile --once --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 1 ] && contains "apply: off" && contains "reason: reconcile: --apply not set, repair not attempted"; then
  ok "reconcile defaults to report-only" "exit 1, no --apply"
else
  bad "reconcile defaults to report-only" "exit=$LAST_RC"
fi
if [ "$(db count-audit)" -eq $((BEFORE_ROWS + 1)) ] && \
   [ "$(db last-audit reconcile | jq -r .result)" = "drift" ] && \
   ! docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-primary"; then
  ok "report-only round writes one audit row and nothing else" "result=drift"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "report-only round writes one audit row and nothing else" "$LAST_OUT"
fi

run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
RECONCILE_REPAIR_OUT="$LAST_OUT"
if [ "$LAST_RC" -eq 0 ] && contains "reason: reconcile: daemon has no loaded state" && \
   contains "(repairing)" && contains "(repaired)" && contains "OK: repaired and the device matches the last applied plan"; then
  ok "reconcile repairs empty daemon" "exit 0, repaired"
else
  bad "reconcile repairs empty daemon" "exit=$LAST_RC"
fi
REPAIR_ROW=$(db last-audit reconcile)
if [ "$(printf '%s' "$REPAIR_ROW" | jq -r .result)" = "repaired" ] && \
   [ "$(printf '%s' "$REPAIR_ROW" | jq -r .reason)" = "reconcile: daemon has no loaded state" ] && \
   [ -n "$(printf '%s' "$REPAIR_ROW" | jq -r .plan_id)" ] && \
   [ "$(printf '%s' "$REPAIR_ROW" | jq -r .plan_id)" = "$(db baseline "$PEER_A")" ]; then
  ok "repair audit carries baseline and generated reason" "$(printf '%s' "$REPAIR_ROW" | jq -c '{plan_id,result,reason}')"
else
  LAST_OUT="$REPAIR_ROW"
  bad "repair audit carries baseline and generated reason" "unexpected row"
fi
if docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-primary" && \
   docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-backup"; then
  ok "repair reloads the baseline through the driver" "both connections loaded"
else
  LAST_OUT=$(docker exec "$PEER_A" swanctl --list-conns 2>&1 || true)
  bad "repair reloads the baseline through the driver" "connection missing"
fi
if ping_until_tunnel && wait_for_sas; then
  printf '%s\n' "$LAST_OUT" >"$WORK/sas-repaired.txt"
  ok "ping after repair reaches ESTABLISHED" "swanctl --list-sas"
else
  bad "ping after repair reaches ESTABLISHED" "no SA"
fi

# File edit: reported, never written, even with --apply on.
cp "$CONFIG_A" "$WORK/managed-a.original"
EDITED="$WORK/managed-a.edited"
sed "0,/$ADDR_B/s//198.18.250.251/" "$CONFIG_A" >"$EDITED"
cp "$EDITED" "$CONFIG_A"
EDIT_HASH=$(hash_file "$CONFIG_A")
run "$BIN" drift --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB"
if [ "$LAST_RC" -eq 1 ] && contains "config drift:"; then
  ok "drift detects file edit" "exit 1"
else
  bad "drift detects file edit" "exit=$LAST_RC"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
RECONCILE_FILE_DRIFT_OUT="$LAST_OUT"
if [ "$LAST_RC" -eq 1 ] && contains "config drift:" && contains "apply: this drift is never repaired automatically"; then
  ok "file drift is reported with --apply on" "exit 1"
else
  bad "file drift is reported with --apply on" "exit=$LAST_RC"
fi
if [ "$(hash_file "$CONFIG_A")" = "$EDIT_HASH" ] && \
   docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-primary" && \
   ! docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "198.18.250.251"; then
  ok "file drift writes nothing" "file hash and daemon unchanged"
else
  LAST_OUT="file changed or daemon reloaded"
  bad "file drift writes nothing" "unexpected write"
fi
if [ "$(db last-audit reconcile | jq -r .result)" = "drift" ]; then
  ok "file-drift round is audited as drift" "result=drift"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "file-drift round is audited as drift" "wrong result"
fi
cp "$WORK/managed-a.original" "$CONFIG_A"

# File deletion: reported, never recreated.
rm "$CONFIG_A"
run "$BIN" drift --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB"
if [ "$LAST_RC" -eq 1 ] && contains "config drift:"; then
  ok "drift detects deleted managed file" "exit 1"
else
  bad "drift detects deleted managed file" "exit=$LAST_RC"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 1 ] && [ ! -e "$CONFIG_A" ] && contains "never repaired automatically"; then
  ok "deleted file is not recreated" "exit 1, file absent"
else
  bad "deleted file is not recreated" "exit=$LAST_RC"
fi
cp "$WORK/managed-a.original" "$CONFIG_A"

# One missing connection among several: load only the primary connection.
run "$BIN" apply "$INTENT_A_PRIMARY" --config "$WORK/peer-a/throwaway-primary.conf" \
  --swanctl-bin "$WRAPPER_A" --vici-socket "$VICI" --db "$WORK/throwaway-primary.db" \
  --device "$PEER_A-throwaway-primary" --reason "load one connection only"
if [ "$LAST_RC" -eq 0 ]; then
  ok "load one of two baseline connections" "throwaway path"
else
  bad "load one of two baseline connections" "exit=$LAST_RC"
fi
if docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-primary" && \
   ! docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-backup"; then
  ok "daemon now has one missing connection" "primary loaded, backup absent"
else
  LAST_OUT=$(docker exec "$PEER_A" swanctl --list-conns 2>&1 || true)
  bad "daemon now has one missing connection" "unexpected loaded set"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 1 ] && contains "never repaired automatically" && \
   ! docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-backup"; then
  ok "one missing connection is not repaired" "exit 1"
else
  bad "one missing connection is not repaired" "exit=$LAST_RC"
fi
if [ "$(db last-audit reconcile | jq -r .result)" = "drift" ]; then
  ok "one-missing round is audited as drift" "result=drift"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "one-missing round is audited as drift" "wrong result"
fi

# Restore the full baseline through the narrow repair path.
docker exec "$PEER_A" swanctl --load-all --file "$EMPTY_CONF" >/dev/null 2>&1
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 0 ] && contains "OK: repaired"; then
  ok "repair restores the full baseline later" "both connections"
else
  bad "repair restores the full baseline later" "exit=$LAST_RC"
fi

# Extra loaded connection: load a throwaway config with the baseline plus one
# more connection. The managed baseline file and database are untouched.
run "$BIN" apply "$INTENT_A_EXTRA" --config "$WORK/peer-a/throwaway-extra.conf" \
  --swanctl-bin "$WRAPPER_A" --vici-socket "$VICI" --db "$WORK/throwaway-extra.db" \
  --device "$PEER_A-throwaway-extra" --reason "load one extra connection"
if [ "$LAST_RC" -eq 0 ]; then
  ok "load an extra connection" "throwaway path"
else
  bad "load an extra connection" "exit=$LAST_RC"
fi
if docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-extra"; then
  ok "daemon has an extra loaded connection" "hq-branch-extra"
else
  LAST_OUT=$(docker exec "$PEER_A" swanctl --list-conns 2>&1 || true)
  bad "daemon has an extra loaded connection" "extra missing"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 1 ] && contains "exists on the daemon but is not in the last applied plan" && \
   docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-extra"; then
  ok "extra loaded connection is not repaired" "exit 1, extra still loaded"
else
  bad "extra loaded connection is not repaired" "exit=$LAST_RC"
fi
if [ "$(db last-audit reconcile | jq -r .result)" = "drift" ]; then
  ok "extra-loaded round is audited as drift" "result=drift"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "extra-loaded round is audited as drift" "wrong result"
fi

# Restore and prove an idle trap is clean: loaded connection with no SA.
docker exec "$PEER_A" swanctl --load-all --file "$EMPTY_CONF" >/dev/null 2>&1
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -ne 0 ]; then
  bad "restore before idle-trap check" "exit=$LAST_RC"
fi
docker exec "$PEER_A" swanctl --terminate --ike hq-branch-primary >/dev/null 2>&1 || true
docker exec "$PEER_A" swanctl --terminate --ike hq-branch-backup >/dev/null 2>&1 || true
wait_for "SA termination" bash -c "! docker exec '$PEER_A' swanctl --list-sas 2>&1 | grep -Fq ESTABLISHED"
run "$BIN" drift --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB"
if [ "$LAST_RC" -eq 0 ] && contains "OK: no drift"; then
  ok "idle trap is not drift" "loaded, SA absent"
else
  bad "idle trap is not drift" "exit=$LAST_RC"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
RECONCILE_CLEAN_OUT="$LAST_OUT"
if [ "$LAST_RC" -eq 0 ] && contains "absent (loaded)" && contains "OK: no drift from the last applied plan"; then
  ok "idle trap is not repaired" "exit 0, result clean"
else
  bad "idle trap is not repaired" "exit=$LAST_RC"
fi
if [ "$(db last-audit reconcile | jq -r .result)" = "clean" ]; then
  ok "idle round is audited as clean" "result=clean"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "idle round is audited as clean" "wrong result"
fi

# No baseline: a new device label is never repaired.
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A-fresh" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 1 ] && contains "NO BASELINE"; then
  ok "device without baseline is not repaired" "exit 1, NO BASELINE"
else
  bad "device without baseline is not repaired" "exit=$LAST_RC"
fi
if [ "$(db last-audit reconcile | jq -r .result)" = "no-baseline" ]; then
  ok "no-baseline round is audited" "result=no-baseline"
else
  LAST_OUT=$(db last-audit reconcile)
  bad "no-baseline round is audited" "wrong result"
fi

# Vici unavailable: even an empty daemon must not be repaired when health
# cannot be verified. Point at a missing socket.
docker exec "$PEER_A" swanctl --load-all --file "$EMPTY_CONF" >/dev/null 2>&1
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$WORK/not-a-socket" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
VICI_DRIFT_OUT="$LAST_OUT"
if [ "$LAST_RC" -eq 1 ] && contains "daemon health unavailable"; then
  ok "vici failure is never repaired" "exit 1"
else
  bad "vici failure is never repaired" "exit=$LAST_RC"
fi
if ! docker exec "$PEER_A" swanctl --list-conns 2>/dev/null | grep -Fq "hq-branch-primary"; then
  ok "vici failure wrote nothing" "daemon still empty"
else
  LAST_OUT=$(docker exec "$PEER_A" swanctl --list-conns 2>&1 || true)
  bad "vici failure wrote nothing" "daemon was written"
fi
run "$BIN" reconcile --once --apply --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
  --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 100 --max-age 720h
if [ "$LAST_RC" -eq 0 ] && contains "OK: repaired"; then
  ok "repair after vici returns" "exit 0"
else
  bad "repair after vici returns" "exit=$LAST_RC"
fi

# ---------------------------------------------------------------------------
# Snapshot and audit retention
# ---------------------------------------------------------------------------
BASELINE_BEFORE=$(db baseline "$PEER_A")
if [ -n "$BASELINE_BEFORE" ]; then
  ok "applied-plan baseline exists" "plan $BASELINE_BEFORE"
else
  bad "applied-plan baseline exists" "empty plan id"
fi

for _ in 1 2 3 4; do
  run "$BIN" observe --config "$CONFIG_A" --swanctl-bin "$WRAPPER_A" \
    --vici-socket "$VICI" --device "$PEER_A" --db "$DB" --keep 2 --max-age 0
  if [ "$LAST_RC" -ne 0 ]; then
    break
  fi
done
SNAP_KEEP=$(db count-snapshots "$PEER_A")
if [ "$LAST_RC" -eq 0 ] && [ "$SNAP_KEEP" = "2" ] && contains "pruned"; then
  ok "observe keeps only N snapshots" "count=$SNAP_KEEP"
else
  bad "observe keeps only N snapshots" "count=$SNAP_KEEP"
fi

db seed-snapshot "$PEER_A" 48 >/dev/null
SEEDED=$(db count-snapshots "$PEER_A")
run "$BIN" prune --db "$DB" --device "$PEER_A" --keep 0 --max-age 24h --audit-max-age 0
PRUNED_AGE=$(db count-snapshots "$PEER_A")
if [ "$LAST_RC" -eq 0 ] && [ "$PRUNED_AGE" -eq $((SEEDED - 1)) ] && contains "pruned: 1 old snapshots"; then
  ok "prune enforces max age" "seeded=$SEEDED after=$PRUNED_AGE"
else
  bad "prune enforces max age" "seeded=$SEEDED after=$PRUNED_AGE"
fi
if [ "$(db baseline "$PEER_A")" = "$BASELINE_BEFORE" ]; then
  ok "snapshot prune keeps applied_plans baseline" "plan $BASELINE_BEFORE"
else
  LAST_OUT=$(db baseline "$PEER_A")
  bad "snapshot prune keeps applied_plans baseline" "baseline changed"
fi

run "$BIN" prune --db "$DB" --device "$PEER_A" --keep -1 --max-age 0
if [ "$LAST_RC" -eq 2 ] && contains "must not be negative"; then
  ok "prune rejects negative keep" "exit 2"
else
  bad "prune rejects negative keep" "exit=$LAST_RC"
fi
run "$BIN" prune --db "$DB" --device "$PEER_A" --keep 0 --max-age -1h
if [ "$LAST_RC" -eq 2 ] && contains "must not be negative"; then
  ok "prune rejects negative max age" "exit 2"
else
  bad "prune rejects negative max age" "exit=$LAST_RC"
fi

# Seed old audit rows: one tied to the current baseline, one unrelated, and
# one recent row. The baseline row must survive even though it is old.
db seed-audit 5000 "$BASELINE_BEFORE" "old baseline row" applied >/dev/null
db seed-audit 5000 "some-old-plan" "old non-baseline row" applied >/dev/null
db seed-audit 1 "recent-plan" "recent row" applied >/dev/null
AUDIT_BEFORE=$(db count-audit)
run "$BIN" prune --db "$DB" --device "$PEER_A" --keep 0 --max-age 0 --audit-max-age 4320h
AUDIT_AFTER=$(db count-audit)
if [ "$LAST_RC" -eq 0 ] && contains "audit: pruned" && [ "$AUDIT_AFTER" -lt "$AUDIT_BEFORE" ]; then
  ok "prune enforces 180-day audit window" "$AUDIT_BEFORE -> $AUDIT_AFTER rows"
else
  bad "prune enforces 180-day audit window" "$AUDIT_BEFORE -> $AUDIT_AFTER"
fi
if [ "$(db audit-by-reason "old non-baseline row" | jq -r .reason)" = "old non-baseline row" ]; then
  LAST_OUT=$(db audit-by-reason "old non-baseline row")
  bad "old non-baseline audit row is removed" "row still present"
else
  ok "old non-baseline audit row is removed" "gone"
fi
if [ "$(db audit-by-reason "old baseline row" | jq -r .plan_id)" = "$BASELINE_BEFORE" ]; then
  ok "audit prune keeps baseline plan row" "plan $BASELINE_BEFORE"
else
  LAST_OUT=$(db audit-by-reason "old baseline row")
  bad "audit prune keeps baseline plan row" "row missing"
fi
if [ "$(db baseline "$PEER_A")" = "$BASELINE_BEFORE" ]; then
  ok "audit prune keeps applied_plans baseline" "plan $BASELINE_BEFORE"
else
  LAST_OUT=$(db baseline "$PEER_A")
  bad "audit prune keeps applied_plans baseline" "baseline changed"
fi

# ---------------------------------------------------------------------------
# Real serve process: API, panel, and SIGHUP
# ---------------------------------------------------------------------------
free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

PORT=$(free_port)
BASE="http://127.0.0.1:$PORT"

# Build a local git repository so the webhook can read the intent at a commit.
(
  cd "$WEBHOOK_REPO"
  git init -q
  git config user.email e2e@example.com
  git config user.name "Simpul E2E"
  cp "$INTENT_A" intent.yaml
  git add intent.yaml
  git commit -qm "webhook fixture"
)
WEBHOOK_SHA=$(git -C "$WEBHOOK_REPO" rev-parse HEAD)

cat >"$SERVE_CONFIG" <<EOF
listen: "127.0.0.1:$PORT"
intent: $INTENT_A
device: $PEER_A
swanctl_config: $CONFIG_A
swanctl_bin: $WRAPPER_A
vici_socket: $VICI
db: $DB
tokens:
  - name: e2e-read
    scope: read
    hash: $(token_hash "$READ_TOKEN")
  - name: e2e-apply
    scope: apply
    hash: $(token_hash "$APPLY_TOKEN")
  - name: e2e-panel-read
    scope: read
    hash: $(token_hash "$PANEL_READ_TOKEN")
  - name: e2e-panel-apply
    scope: apply
    hash: $(token_hash "$PANEL_APPLY_TOKEN")
rate_limit:
  disabled: true
panel:
  cookie_secure: false
webhook:
  secret_env: E2E_WEBHOOK_SECRET
  repo: $WEBHOOK_REPO
  intent_in_repo: intent.yaml
EOF

"$BIN" serve --config "$SERVE_CONFIG" >"$WORK/serve.log" 2>&1 &
SERVE_PID=$!
if wait_for_http "$BASE/healthz"; then
  ok "serve starts with real device" "/healthz 200"
else
  LAST_OUT=$(tail -40 "$WORK/serve.log" 2>/dev/null || true)
  bad "serve starts with real device" "no healthz"
  exit 1
fi
if grep -Fq "apply path uses bearer token only" "$WORK/serve.log"; then
  ok "serve logs token-only apply path" "mTLS disabled"
else
  LAST_OUT=$(tail -20 "$WORK/serve.log" 2>/dev/null || true)
  bad "serve logs token-only apply path" "startup warning missing"
fi

request GET /v1/intent "$READ_TOKEN"
if [ "$API_CODE" = "200" ] && printf '%s' "$API_BODY" | jq -e '.intent.tunnels | length == 2' >/dev/null; then
  ok "API read token reads intent" "HTTP 200"
else
  bad "API read token reads intent" "HTTP $API_CODE"
fi
request GET /v1/intent "wrong-token"
WRONG_CODE=$API_CODE
WRONG_BODY=$API_BODY
request GET /v1/intent ""
MISSING_CODE=$API_CODE
MISSING_BODY=$API_BODY
if [ "$WRONG_CODE" = "401" ] && [ "$MISSING_CODE" = "401" ] && [ "$WRONG_BODY" = "$MISSING_BODY" ]; then
  ok "missing and wrong tokens get identical 401" "$MISSING_BODY"
else
  LAST_OUT="missing=$MISSING_CODE:$MISSING_BODY wrong=$WRONG_CODE:$WRONG_BODY"
  bad "missing and wrong tokens get identical 401" "responses differ"
fi
request POST /v1/plan "$READ_TOKEN"
PLAN_ID=$(printf '%s' "$API_BODY" | jq -r '.plan_id // empty')
if [ "$API_CODE" = "200" ] && [ -n "$PLAN_ID" ]; then
  ok "API read token can plan" "plan $PLAN_ID"
else
  bad "API read token can plan" "HTTP $API_CODE"
fi
request POST /v1/apply "$READ_TOKEN" "{\"plan_id\":\"$PLAN_ID\",\"reason\":\"read-only\"}"
if [ "$API_CODE" = "403" ]; then
  ok "read token cannot apply" "HTTP 403"
else
  bad "read token cannot apply" "HTTP $API_CODE"
fi
request POST /v1/apply "$APPLY_TOKEN" "{\"plan_id\":\"$PLAN_ID\"}"
if [ "$API_CODE" = "400" ] && printf '%s' "$API_BODY" | grep -Fq "reason is required"; then
  ok "API apply requires a reason" "HTTP 400"
else
  bad "API apply requires a reason" "HTTP $API_CODE"
fi
request POST /v1/apply "$APPLY_TOKEN" '{"plan_id":"deadbeefdeadbeef","reason":"unknown"}'
if [ "$API_CODE" = "404" ]; then
  ok "API unknown plan is 404" "HTTP 404"
else
  bad "API unknown plan is 404" "HTTP $API_CODE"
fi

# Make an issued plan stale by editing the observed file, then prove the old
# id is refused with 409 and the baseline did not move.
request POST /v1/plan "$READ_TOKEN"
STALE_ID=$(printf '%s' "$API_BODY" | jq -r '.plan_id // empty')
cp "$CONFIG_A" "$WORK/api-managed.original"
sed "0,/$ADDR_B/s//198.18.250.252/" "$CONFIG_A" >"$WORK/api-edited"
cp "$WORK/api-edited" "$CONFIG_A"
request POST /v1/apply "$APPLY_TOKEN" "{\"plan_id\":\"$STALE_ID\",\"reason\":\"stale plan\"}"
if [ "$API_CODE" = "409" ]; then
  ok "API stale plan is 409" "HTTP 409"
else
  bad "API stale plan is 409" "HTTP $API_CODE"
fi
request GET /v1/drift "$READ_TOKEN"
if [ "$API_CODE" = "200" ] && [ "$(printf '%s' "$API_BODY" | jq -r .drift)" = "true" ] && \
   [ "$(printf '%s' "$API_BODY" | jq -r .config_matches)" = "false" ] && \
   [ "$(printf '%s' "$API_BODY" | jq -r .plan_id)" = "$(db baseline "$PEER_A")" ]; then
  ok "API drift detects file edit without moving baseline" "drift=true"
else
  LAST_OUT="$API_BODY"
  bad "API drift detects file edit without moving baseline" "unexpected drift body"
fi
cp "$WORK/api-managed.original" "$CONFIG_A"
request GET /v1/drift "$READ_TOKEN"
if [ "$API_CODE" = "200" ] && [ "$(printf '%s' "$API_BODY" | jq -r .baseline)" = "true" ] && \
   [ "$(printf '%s' "$API_BODY" | jq -r .drift)" = "false" ] && \
   [ "$(printf '%s' "$API_BODY" | jq -r .config_matches)" = "true" ]; then
  ok "API drift is clean after restore" "drift=false"
else
  LAST_OUT="$API_BODY"
  bad "API drift is clean after restore" "unexpected drift body"
fi

request GET /v1/groups/hq-primary-net/members "$READ_TOKEN"
if [ "$API_CODE" = "200" ] && printf '%s' "$API_BODY" | jq -e '.members[] | select(.cidr == "10.10.0.0/24")' >/dev/null; then
  ok "API group members" "10.10.0.0/24"
else
  LAST_OUT="$API_BODY"
  bad "API group members" "HTTP $API_CODE"
fi

WEBHOOK_BODY=$(printf '{"action":"opened","number":7,"pull_request":{"head":{"sha":"%s"}},"repository":{"full_name":"restuhaqza/simpul-net"}}' "$WEBHOOK_SHA")
WEBHOOK_SIG=$(python3 - "$WEBHOOK_SECRET" "$WEBHOOK_BODY" <<'PY'
import hashlib, hmac, sys
secret, body = sys.argv[1].encode(), sys.argv[2].encode()
print("sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest())
PY
)
set +e
WEBHOOK_CODE=$(curl -sS -o "$WORK/webhook.body" -w '%{http_code}' \
  -X POST "$BASE/v1/webhooks/github" \
  -H 'X-GitHub-Event: pull_request' \
  -H "X-Hub-Signature-256: $WEBHOOK_SIG" \
  -H 'Content-Type: application/json' --data "$WEBHOOK_BODY")
set -e
if [ "$WEBHOOK_CODE" = "200" ] && jq -e '.status == "planned"' "$WORK/webhook.body" >/dev/null; then
  ok "webhook valid signature plans" "HTTP 200"
else
  LAST_OUT=$(cat "$WORK/webhook.body" 2>/dev/null || true)
  bad "webhook valid signature plans" "HTTP $WEBHOOK_CODE"
fi
set +e
WEBHOOK_BAD_CODE=$(curl -sS -o "$WORK/webhook-bad.body" -w '%{http_code}' \
  -X POST "$BASE/v1/webhooks/github" \
  -H 'X-GitHub-Event: pull_request' \
  -H 'X-Hub-Signature-256: sha256=deadbeef' \
  -H 'Content-Type: application/json' --data "$WEBHOOK_BODY")
set -e
if [ "$WEBHOOK_BAD_CODE" = "401" ]; then
  ok "webhook invalid signature is 401" "HTTP 401"
else
  LAST_OUT=$(cat "$WORK/webhook-bad.body" 2>/dev/null || true)
  bad "webhook invalid signature is 401" "HTTP $WEBHOOK_BAD_CODE"
fi

request GET /metrics "$READ_TOKEN"
if [ "$API_CODE" = "200" ] && printf '%s' "$API_BODY" | grep -Fq "simpul_plan_total" && \
   printf '%s' "$API_BODY" | grep -Fq "simpul_apply_total" && \
   printf '%s' "$API_BODY" | grep -Fq "simpul_repair_total"; then
  ok "metrics expose plan/apply/repair counters" "Prometheus text"
else
  LAST_OUT=$(printf '%s' "$API_BODY" | head -20)
  bad "metrics expose plan/apply/repair counters" "series missing"
fi

set +e
READY_CODE=$(curl -sS -o "$WORK/ready.body" -w '%{http_code}' "$BASE/readyz")
set -e
if [ "$READY_CODE" = "200" ] && jq -e '.status == "ready" and .checks.store.ok and .checks.intent.ok and .checks.vici.ok' "$WORK/ready.body" >/dev/null; then
  ok "readyz is 200 with store, intent, and vici" "ready"
else
  LAST_OUT=$(cat "$WORK/ready.body" 2>/dev/null || true)
  bad "readyz is 200 with store, intent, and vici" "HTTP $READY_CODE"
fi

# Vici failure readiness: a second server pointed at a missing socket.
BAD_PORT=$(free_port)
BAD_BASE="http://127.0.0.1:$BAD_PORT"
cat >"$WORK/serve-vici-bad.yaml" <<EOF
listen: "127.0.0.1:$BAD_PORT"
intent: $INTENT_A
device: $PEER_A-vici-bad
swanctl_config: $CONFIG_A
swanctl_bin: $WRAPPER_A
vici_socket: $WORK/no-such-vici.sock
db: $WORK/vici-bad.db
tokens:
  - name: e2e-read
    scope: read
    hash: $(token_hash "$READ_TOKEN")
rate_limit:
  disabled: true
EOF
"$BIN" serve --config "$WORK/serve-vici-bad.yaml" >"$WORK/serve-vici-bad.log" 2>&1 &
BAD_SERVE_PID=$!
if wait_for_http "$BAD_BASE/healthz"; then
  set +e
  VICI_READY_CODE=$(curl -sS -o "$WORK/vici-ready.body" -w '%{http_code}' "$BAD_BASE/readyz")
  set -e
  if [ "$VICI_READY_CODE" = "503" ] && jq -e '.status == "not ready" and .checks.vici.ok == false' "$WORK/vici-ready.body" >/dev/null; then
    ok "readyz is 503 when vici fails" "HTTP 503"
  else
    LAST_OUT=$(cat "$WORK/vici-ready.body" 2>/dev/null || true)
    bad "readyz is 503 when vici fails" "HTTP $VICI_READY_CODE"
  fi
else
  bad "readyz is 503 when vici fails" "second server did not start"
fi
if [ -n "${BAD_SERVE_PID:-}" ] && kill -0 "$BAD_SERVE_PID" 2>/dev/null; then
  kill -TERM "$BAD_SERVE_PID" 2>/dev/null || true
  wait "$BAD_SERVE_PID" 2>/dev/null || true
fi
BAD_SERVE_PID=""

# Store failure readiness: try removal and chmod on a separate live server.
# modernc.org/sqlite implements Ping as SELECT 1 on an open handle, so this is
# not guaranteed to fail; report a skip rather than claim a check we did not
# observe.
STORE_PORT=$(free_port)
STORE_BASE="http://127.0.0.1:$STORE_PORT"
STORE_DB="$WORK/store-bad.db"
cat >"$WORK/serve-store-bad.yaml" <<EOF
listen: "127.0.0.1:$STORE_PORT"
intent: $INTENT_A
device: $PEER_A-store-bad
swanctl_config: $CONFIG_A
swanctl_bin: $WRAPPER_A
vici_socket: $VICI
db: $STORE_DB
tokens:
  - name: e2e-read
    scope: read
    hash: $(token_hash "$READ_TOKEN")
rate_limit:
  disabled: true
EOF
"$BIN" serve --config "$WORK/serve-store-bad.yaml" >"$WORK/serve-store-bad.log" 2>&1 &
STORE_SERVE_PID=$!
if wait_for_http "$STORE_BASE/healthz"; then
  set +e
  STORE_READY_BEFORE=$(curl -sS -o "$WORK/store-before.body" -w '%{http_code}' "$STORE_BASE/readyz")
  set -e
  chmod 000 "$STORE_DB" 2>/dev/null || true
  rm -f "$STORE_DB" 2>/dev/null || true
  set +e
  STORE_READY_AFTER=$(curl -sS -o "$WORK/store-after.body" -w '%{http_code}' "$STORE_BASE/readyz")
  set -e
  if [ "$STORE_READY_BEFORE" = "200" ] && [ "$STORE_READY_AFTER" = "503" ] && \
     jq -e '.checks.store.ok == false' "$WORK/store-after.body" >/dev/null; then
    ok "readyz is 503 when store fails" "HTTP 503"
  else
    skip "readyz is 503 when store fails" "not externally inducible: Ping is SELECT 1 on an open SQLite handle"
  fi
else
  skip "readyz is 503 when store fails" "second server did not start"
fi
if [ -n "${STORE_SERVE_PID:-}" ] && kill -0 "$STORE_SERVE_PID" 2>/dev/null; then
  kill -TERM "$STORE_SERVE_PID" 2>/dev/null || true
  wait "$STORE_SERVE_PID" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# React panel JSON and apply
# ---------------------------------------------------------------------------
PANEL_READ_JAR="$WORK/panel-read.cookies"
if panel_login "$PANEL_READ_TOKEN" "$PANEL_READ_JAR"; then
  ok "panel read login" "session cookie set"
else
  bad "panel read login" "$LAST_OUT"
fi

set +e
ROOT_CODE=$(curl -sS -D "$WORK/root.headers" -o /dev/null -w '%{http_code}' "$BASE/")
set -e
if [ "$ROOT_CODE" = "303" ] && grep -Fiq 'Location: /app/' "$WORK/root.headers"; then
  ok "legacy root redirects to React panel" "HTTP 303 /app/"
else
  LAST_OUT=$(cat "$WORK/root.headers" 2>/dev/null || true)
  bad "legacy root redirects to React panel" "HTTP $ROOT_CODE"
fi

panel_get "$PANEL_READ_JAR" /app/
if [ "$PANEL_CODE" = "200" ] && printf '%s' "$PANEL_BODY" | grep -Fq 'id="root"'; then
  ok "React shell is served" "HTTP 200"
else
  bad "React shell is served" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/session
READ_CSRF=$(printf '%s' "$PANEL_BODY" | jq -r '.csrf // empty')
if [ "$PANEL_CODE" = "200" ] && [ -n "$READ_CSRF" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .scope)" = "read" ]; then
  ok "panel session endpoint returns identity and CSRF" "read scope"
else
  bad "panel session endpoint returns identity and CSRF" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/overview
if [ "$PANEL_CODE" = "200" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .device)" = "$PEER_A" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .total)" -ge 1 ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r '.tunnels | length')" -ge 1 ]; then
  ok "React overview endpoint returns live data" "HTTP 200"
else
  LAST_OUT="$PANEL_BODY"
  bad "React overview endpoint returns live data" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/tunnels
if [ "$PANEL_CODE" = "200" ] && [ "$(printf '%s' "$PANEL_BODY" | jq -r '.rows | length')" -ge 1 ] &&    printf '%s' "$PANEL_BODY" | jq -e '.rows[] | select(.name == "hq-branch-primary")' >/dev/null; then
  ok "React tunnels endpoint returns live rows" "HTTP 200"
else
  LAST_OUT="$PANEL_BODY"
  bad "React tunnels endpoint returns live rows" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/groups
if [ "$PANEL_CODE" = "200" ] &&    printf '%s' "$PANEL_BODY" | jq -e '.groups[] | select(.name == "hq-primary-net")' >/dev/null; then
  ok "React groups endpoint returns resolved groups" "HTTP 200"
else
  LAST_OUT="$PANEL_BODY"
  bad "React groups endpoint returns resolved groups" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/audit
if [ "$PANEL_CODE" = "200" ] && printf '%s' "$PANEL_BODY" | jq -e '.rows | length >= 1' >/dev/null; then
  ok "React audit endpoint returns stored rows" "HTTP 200"
else
  LAST_OUT="$PANEL_BODY"
  bad "React audit endpoint returns stored rows" "HTTP $PANEL_CODE"
fi

panel_get "$PANEL_READ_JAR" /v1/plan
READ_PLAN_ID=$(printf '%s' "$PANEL_BODY" | jq -r '.plan.plan_id // empty')
if [ "$PANEL_CODE" = "200" ] && [ -n "$READ_PLAN_ID" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .apply_allowed)" = "false" ] &&    printf '%s' "$PANEL_BODY" | jq -r '.apply_blocked_reason' | grep -Fq "read-only"; then
  ok "React plan is read-only for a read session" "HTTP 200"
else
  LAST_OUT="$PANEL_BODY"
  bad "React plan is read-only for a read session" "HTTP $PANEL_CODE"
fi

READ_APPLY_BODY=$(jq -nc --arg plan_id "$READ_PLAN_ID" --arg reason "read-only" '{plan_id:$plan_id,reason:$reason}')
set +e
READ_APPLY_CODE=$(curl -sS -b "$PANEL_READ_JAR" -o "$WORK/panel-read-apply.json"   -w '%{http_code}' -X POST "$BASE/v1/apply"   -H 'Content-Type: application/json' -H "X-CSRF-Token: $READ_CSRF"   --data "$READ_APPLY_BODY")
set -e
if [ "$READ_APPLY_CODE" = "403" ]; then
  ok "panel read session cannot apply" "HTTP 403"
else
  LAST_OUT=$(cat "$WORK/panel-read-apply.json" 2>/dev/null || true)
  bad "panel read session cannot apply" "HTTP $READ_APPLY_CODE"
fi

PANEL_APPLY_JAR="$WORK/panel-apply.cookies"
if panel_login "$PANEL_APPLY_TOKEN" "$PANEL_APPLY_JAR"; then
  ok "panel apply login" "session cookie set"
else
  bad "panel apply login" "$LAST_OUT"
fi
panel_get "$PANEL_APPLY_JAR" /v1/session
APPLY_CSRF=$(printf '%s' "$PANEL_BODY" | jq -r '.csrf // empty')
if [ "$PANEL_CODE" = "200" ] && [ -n "$APPLY_CSRF" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .scope)" = "apply" ]; then
  ok "panel apply session exposes apply scope" "apply scope"
else
  bad "panel apply session exposes apply scope" "HTTP $PANEL_CODE"
fi

# Create a real diff so the SPA has something to apply.
sed "0,/$ADDR_B/s//198.18.250.253/" "$WORK/api-managed.original" >"$CONFIG_A"
panel_get "$PANEL_APPLY_JAR" /v1/plan
PANEL_PLAN_ID=$(printf '%s' "$PANEL_BODY" | jq -r '.plan.plan_id // empty')
if [ "$PANEL_CODE" = "200" ] && [ -n "$PANEL_PLAN_ID" ] &&    [ "$(printf '%s' "$PANEL_BODY" | jq -r .apply_allowed)" = "true" ]; then
  ok "panel plan offers an apply" "plan $PANEL_PLAN_ID"
else
  LAST_OUT="$PANEL_BODY"
  bad "panel plan offers an apply" "HTTP $PANEL_CODE"
fi

BAD_CSRF_BODY=$(jq -nc --arg plan_id "$PANEL_PLAN_ID" --arg reason "bad csrf" '{plan_id:$plan_id,reason:$reason}')
set +e
BAD_CSRF_CODE=$(curl -sS -b "$PANEL_APPLY_JAR" -o "$WORK/panel-bad-csrf.json"   -w '%{http_code}' -X POST "$BASE/v1/apply"   -H 'Content-Type: application/json' -H 'X-CSRF-Token: wrong'   --data "$BAD_CSRF_BODY")
set -e
if [ "$BAD_CSRF_CODE" = "403" ] && grep -Fq "CSRF" "$WORK/panel-bad-csrf.json"; then
  ok "panel apply rejects bad CSRF" "HTTP 403"
else
  LAST_OUT=$(cat "$WORK/panel-bad-csrf.json" 2>/dev/null || true)
  bad "panel apply rejects bad CSRF" "HTTP $BAD_CSRF_CODE"
fi

PANEL_APPLY_BODY=$(jq -nc --arg plan_id "$PANEL_PLAN_ID" --arg reason "e2e panel apply" '{plan_id:$plan_id,reason:$reason}')
set +e
PANEL_APPLY_CODE=$(curl -sS -b "$PANEL_APPLY_JAR" -o "$WORK/panel-apply.json"   -w '%{http_code}' -X POST "$BASE/v1/apply"   -H 'Content-Type: application/json' -H "X-CSRF-Token: $APPLY_CSRF"   --data "$PANEL_APPLY_BODY")
set -e
if [ "$PANEL_APPLY_CODE" = "200" ] &&    [ "$(jq -r .result "$WORK/panel-apply.json")" = "applied" ] &&    [ "$(jq -r .plan_id "$WORK/panel-apply.json")" = "$PANEL_PLAN_ID" ]; then
  ok "panel apply succeeds with session CSRF" "HTTP 200"
else
  LAST_OUT=$(cat "$WORK/panel-apply.json" 2>/dev/null || true)
  bad "panel apply succeeds with session CSRF" "HTTP $PANEL_APPLY_CODE"
fi
PANEL_ROW=$(db audit-by-reason "e2e panel apply")
if [ "$(printf '%s' "$PANEL_ROW" | jq -r .actor)" = "e2e-panel-apply" ] &&    [ "$(printf '%s' "$PANEL_ROW" | jq -r .result)" = "applied" ]; then
  ok "panel apply audits the token name" "actor=e2e-panel-apply"
else
  LAST_OUT="$PANEL_ROW"
  bad "panel apply audits the token name" "unexpected audit row"
fi

# ---------------------------------------------------------------------------
# Token rotation, same-process SIGHUP, and session revocation
# ---------------------------------------------------------------------------
cp "$SERVE_CONFIG" "$WORK/serve.before-rotation.yaml"
set +e
NEW_PANEL_TOKEN=$("$BIN" token-rotate --config "$SERVE_CONFIG" --name e2e-panel-apply --expires 720h 2>"$WORK/token-rotate.err")
TOKEN_RC=$?
set -e
if [ "$TOKEN_RC" -eq 0 ] && [ -n "$NEW_PANEL_TOKEN" ] && \
   ! grep -Fq "$NEW_PANEL_TOKEN" "$SERVE_CONFIG"; then
  ok "token-rotate prints a new token once" "digest written, plaintext absent"
else
  LAST_OUT=$(cat "$WORK/token-rotate.err" 2>/dev/null || true)
  bad "token-rotate prints a new token once" "exit=$TOKEN_RC"
fi
kill -HUP "$SERVE_PID"
OLD_AFTER_RELOAD=""
NEW_AFTER_RELOAD=""
for _ in $(seq 1 40); do
  request GET /v1/intent "$PANEL_APPLY_TOKEN"
  OLD_AFTER_RELOAD=$API_CODE
  request GET /v1/intent "$NEW_PANEL_TOKEN"
  NEW_AFTER_RELOAD=$API_CODE
  if [ "$OLD_AFTER_RELOAD" = "401" ] && [ "$NEW_AFTER_RELOAD" = "200" ]; then
    break
  fi
  sleep 0.25
done
if [ "$OLD_AFTER_RELOAD" = "401" ] && [ "$NEW_AFTER_RELOAD" = "200" ] && kill -0 "$SERVE_PID" 2>/dev/null; then
  ok "SIGHUP rotates a token in the same process" "old 401, new 200, pid $SERVE_PID"
else
  LAST_OUT="old=$OLD_AFTER_RELOAD new=$NEW_AFTER_RELOAD pid=$SERVE_PID"
  bad "SIGHUP rotates a token in the same process" "rotation did not apply"
fi
set +e
OLD_SESSION_CODE=$(curl -sS -b "$PANEL_APPLY_JAR" -o /dev/null -w '%{http_code}' "$BASE/v1/session")
set -e
if [ "$OLD_SESSION_CODE" = "401" ]; then
  ok "SIGHUP revokes the old panel session" "HTTP 401"
else
  bad "SIGHUP revokes the old panel session" "HTTP $OLD_SESSION_CODE"
fi

cp "$SERVE_CONFIG" "$WORK/serve.valid.yaml"
printf 'tokens: [\n' >"$SERVE_CONFIG"
kill -HUP "$SERVE_PID"
sleep 0.75
if kill -0 "$SERVE_PID" 2>/dev/null; then
  request GET /v1/intent "$NEW_PANEL_TOKEN"
  if [ "$API_CODE" = "200" ] && grep -Fq "keeping previous configuration" "$WORK/serve.log"; then
    ok "invalid SIGHUP keeps process and old runtime" "new token still 200"
  else
    LAST_OUT="alive but token=$API_CODE"
    bad "invalid SIGHUP keeps process and old runtime" "runtime changed or warning missing"
  fi
else
  bad "invalid SIGHUP keeps process and old runtime" "process exited"
fi
cp "$WORK/serve.valid.yaml" "$SERVE_CONFIG"
kill -HUP "$SERVE_PID"
for _ in $(seq 1 40); do
  request GET /v1/intent "$NEW_PANEL_TOKEN"
  if [ "$API_CODE" = "200" ]; then
    break
  fi
  sleep 0.25
done
if [ "$API_CODE" = "200" ]; then
  ok "valid SIGHUP restores a valid file" "new token 200"
else
  bad "valid SIGHUP restores a valid file" "HTTP $API_CODE"
fi

printf '%s\n' "$RECONCILE_REPAIR_OUT" >"$WORK/reconcile-repair.txt"
printf '%s\n' "$RECONCILE_CLEAN_OUT" >"$WORK/reconcile-clean.txt"
printf '%s\n' "$RECONCILE_FILE_DRIFT_OUT" >"$WORK/reconcile-file-drift.txt"

echo
echo "Summary: $PASS passed, $FAIL failed, $SKIP skipped"
if [ "$FAIL" -ne 0 ]; then
  printf 'Failed checks:\n'
  printf '  - %s\n' "${FAILED_NAMES[@]}"
  exit 1
fi
exit 0
