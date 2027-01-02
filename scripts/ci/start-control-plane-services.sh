#!/usr/bin/env bash
# Start the CI test services after the job has installed its locked daemon.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
bash "$root/scripts/ci/require-docker-engine.sh"

# CI exercises the same authenticated NATS boundary as the shipped stack. The
# fixture is deliberately local and ephemeral; natstest-gen writes no private
# value to stdout. Keep these values out of shell tracing and logs.
nats_dir="$root/.dev/nats"
(
  cd "$root/services/control-plane"
  go run ./cmd/natstest-gen --output "$nats_dir"
)

read_nats_value() {
  local file="$1" value
  [[ -f "$file" && ! -L "$file" ]] || {
    printf 'error: required NATS fixture file is unavailable\n' >&2
    return 1
  }
  value="$(<"$file")"
  [[ -n "$value" && "$value" != *$'\n'* && "$value" != *$'\r'* ]] || {
    printf 'error: required NATS fixture value is invalid\n' >&2
    return 1
  }
  printf '%s' "$value"
}

nats_ca_file="$nats_dir/ca/ca.crt"
nats_control_seed="$(read_nats_value "$nats_dir/control-plane/nkey.seed")"
nats_control_public="$(read_nats_value "$nats_dir/control-plane/nkey.pub")"
nats_media_public="$(read_nats_value "$nats_dir/media-plane/nkey.pub")"
nats_ops_public="$(read_nats_value "$nats_dir/ops-agent/nkey.pub")"
nats_keyring="$(read_nats_value "$nats_dir/bus_mac_keyring")"
for nats_server_file in "$nats_ca_file" "$nats_dir/server/cert.pem" "$nats_dir/server/key.pem"; do
  [[ -f "$nats_server_file" && ! -L "$nats_server_file" ]] || {
    printf 'error: required NATS server TLS material is unavailable\n' >&2
    exit 1
  }
done

# Later Go-test steps use the control-plane identity. Register private values
# before writing their private step environment; do not echo them otherwise.
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf '::add-mask::%s\n' "$nats_control_seed"
  printf '::add-mask::%s\n' "$nats_keyring"
  {
    printf 'NATS_TEST_FIXTURE_DIR=%s\n' "$nats_dir"
    printf 'NATS_URL=%s\n' 'tls://127.0.0.1:4222'
    printf 'NATS_NKEY_SEED=%s\n' "$nats_control_seed"
    printf 'NATS_TLS_CA_FILE=%s\n' "$nats_ca_file"
    printf 'NATS_TLS_CERT_FILE=%s\n' "$nats_dir/control-plane/cert.pem"
    printf 'NATS_TLS_KEY_FILE=%s\n' "$nats_dir/control-plane/key.pem"
    printf 'BUS_MAC_KEYRING=%s\n' "$nats_keyring"
  } >>"$GITHUB_ENV"
fi

# fsync=off: this cluster is thrown away with the job. The Go suites reset
# 86 tables after every test, and syncing each new table file made that reset
# cost more than the tests. Never copy the flag to a cluster that keeps data.
docker run -d --name concord-ci-postgres \
  -e POSTGRES_USER=concord -e POSTGRES_PASSWORD=test_password -e POSTGRES_DB=concord_test \
  -p 127.0.0.1:5432:5432 \
  --health-cmd 'pg_isready -U concord -d concord_test' \
  --health-interval 5s --health-timeout 5s --health-retries 5 postgres:16-alpine \
  -c max_connections=250 -c fsync=off
docker run -d --name concord-ci-redis -p 127.0.0.1:6379:6379 \
  --health-cmd 'redis-cli ping' \
  --health-interval 5s --health-timeout 5s --health-retries 5 redis:8-alpine
# NATS makes the voice-enforcement integration tests execute rather than skip.
docker run -d --name concord-ci-nats -p 127.0.0.1:4222:4222 \
  -v "$root/infrastructure/docker/nats/nats-cluster.conf:/etc/nats/nats-server.conf:ro" \
  -v "$nats_ca_file:/etc/nats/tls/ca.crt:ro" \
  -v "$nats_dir/server/cert.pem:/etc/nats/tls/server/cert.pem:ro" \
  -v "$nats_dir/server/key.pem:/etc/nats/tls/server/key.pem:ro" \
  -e "NATS_CONTROL_PLANE_NKEY_PUBLIC=$nats_control_public" \
  -e "NATS_MEDIA_PLANE_NKEY_PUBLIC=$nats_media_public" \
  -e "NATS_OPS_AGENT_NKEY_PUBLIC=$nats_ops_public" \
  -e NATS_SERVER_TLS_CERT=/etc/nats/tls/server/cert.pem \
  -e NATS_SERVER_TLS_KEY=/etc/nats/tls/server/key.pem \
  -e NATS_SERVER_TLS_CA=/etc/nats/tls/ca.crt \
  --health-cmd 'wget -q --spider http://127.0.0.1:8222/healthz || exit 1' \
  --health-interval 5s --health-timeout 5s --health-retries 5 \
  nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523 \
  -js -c /etc/nats/nats-server.conf

for service in postgres redis nats; do
  healthy=false
  for _ in {1..60}; do
    health=$(docker inspect --format '{{.State.Health.Status}}' "concord-ci-$service")
    case "$health" in
      healthy) healthy=true; break ;;
      starting) sleep 1 ;;
      *) printf 'error: CI service did not become healthy\n' >&2; exit 1 ;;
    esac
  done
  [[ $healthy == true ]] || { printf 'error: CI service readiness timed out\n' >&2; exit 1; }
done
