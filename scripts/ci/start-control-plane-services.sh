#!/usr/bin/env bash
# Start the CI test services after the job has installed its locked daemon.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
bash "$root/scripts/ci/require-docker-engine.sh"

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
  --health-cmd 'nc -z 127.0.0.1 4222 || exit 1' \
  --health-interval 5s --health-timeout 5s --health-retries 5 nats:2-alpine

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
