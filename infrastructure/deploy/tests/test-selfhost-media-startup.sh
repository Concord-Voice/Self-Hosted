#!/usr/bin/env bash
# Contract for the bounded, Self-Hosted media-plane startup path. Every command
# is a fixture under PATH. It never contacts a Docker daemon or a network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
HELPER="$ROOT/infrastructure/deploy/selfhost-storage.sh"
FIX="$(mktemp -d "${TMPDIR:-/tmp}/selfhost-media-startup.XXXXXX")"
trap 'rm -rf -- "$FIX"' EXIT
mkdir -p "$FIX/bin" "$FIX/project" "$FIX/state"
STATE="$FIX/state"
export STATE

fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

cat >"$FIX/bin/timeout" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$STATE/timeout-argv"
[[ $1 == --kill-after=* && $2 == *s ]] || exit 2
shift 2
exec "$@"
INNER

cat >"$FIX/bin/docker" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$STATE/docker-argv"
case "$1" in
  compose)
    if [[ " $* " == *' up '* && ! -e "$STATE/healthy" ]]; then
      echo private-media-stall-sentinel >&2
      exit 124
    fi
    ;;
  ps)
    [[ ! -e "$STATE/unknown" ]] || exit 124
    printf '%s\n' created
    ;;
  *) exit 2 ;;
esac
INNER
chmod +x "$FIX/bin/timeout" "$FIX/bin/docker"

export PATH="$FIX/bin:$PATH"
# shellcheck source=../selfhost-storage.sh
source "$HELPER"
select_fixture() {
  # The sourced Compose wrapper reads these settings.
  # shellcheck disable=SC2034
  SELFHOST_STORAGE_PROJECT_ROOT="$FIX/project"
  # shellcheck disable=SC2034
  SELFHOST_STORAGE_PROJECT_NAME=mediafixture
  # shellcheck disable=SC2034
  SELFHOST_STORAGE_COMPOSE_ARGS=(--project-directory "$FIX/project" --project-name mediafixture)
}
select_fixture

# Ranges and expanded publications use the effective host ports.
model='{"services":{"media-plane":{"ports":[{"protocol":"udp","published":"40000-41999"}]}}}'
[[ $(_selfhost_storage_data media-udp <<<"$model") == 40000-41999 ]] || fail 'full UDP range'
model='{"services":{"media-plane":{"ports":[{"protocol":"udp","published":"40000"},{"protocol":"udp","published":40002}]}}}'
if _selfhost_storage_data media-udp <<<"$model"; then fail 'reported a gap as a range'; fi
model=$(python3 -c 'import json
ports = [{"protocol":"udp","published":str(p)} for p in range(40000,40032)]
ports.append({"protocol":"tcp","published":"50000"})
print(json.dumps({"services":{"media-plane":{"ports":ports}}}))')
SELFHOST_MEDIA_UDP=$(_selfhost_storage_data media-udp <<<"$model")
set +e
selfhost_storage_compose up -d --no-deps --no-build --wait --wait-timeout 180 media-plane >"$FIX/stdout" 2>"$FIX/stderr"
rc=$?
set -e
[[ $rc == 124 ]] || fail 'stalled media startup unexpectedly succeeded'
[[ ! -s "$FIX/stdout" ]] || fail 'failure output reached stdout'
grep -Fq 'media-plane' "$FIX/stderr" || fail 'media-plane was not identified'
grep -Fq 'Created' "$FIX/stderr" || fail 'container phase was not reported'
grep -Fq '40000-40031' "$FIX/stderr" || fail 'effective UDP range was not reported'
grep -Fq 'private-media-stall-sentinel' "$FIX/stderr" && fail 'private Compose output leaked'
grep -Fq -- '--kill-after=10s 210s docker compose' "$STATE/timeout-argv" \
  || fail 'media start did not use the 210 second wall-clock guard'

grep -Fq 'Check Docker' "$FIX/stderr" || fail 'missing corrective guidance'
grep -Fq -- '--kill-after=1s 5s docker ps' "$STATE/timeout-argv" || fail 'unbounded status query'
touch "$STATE/unknown"
selfhost_storage_compose up -d --wait --wait-timeout 180 media-plane 2>"$FIX/stderr" && fail 'status failure masked startup failure'
grep -Fq 'State unavailable' "$FIX/stderr" || fail 'invented container state'
grep -Fq 'UDP 40000-40031' "$FIX/stderr" || fail 'lost resolved range with blocked Docker'
_selfhost_storage_clear_resolution
[[ -z $SELFHOST_MEDIA_UDP ]] || fail 'stale range survived a project change'
select_fixture
selfhost_storage_compose up --detach --no-deps --no-build --pull never media-plane 2>"$FIX/stderr" && fail 'status failure masked start failure'
grep -Fq 'UDP unavailable' "$FIX/stderr" || fail 'invented missing bindings'
touch "$STATE/healthy"
: >"$STATE/timeout-argv"
selfhost_storage_compose up -d --wait --wait-timeout 180 media-plane 2>"$FIX/stderr"
[[ ! -s "$FIX/stderr" ]] || fail 'diagnostic for successful start'
[[ $(wc -l <"$STATE/timeout-argv") -eq 1 ]] || fail 'unexpected probes on success'
: >"$STATE/timeout-argv"
selfhost_storage_compose up -d control-plane
selfhost_storage_compose ps
[[ ! -s "$STATE/timeout-argv" ]] || fail 'unrelated Compose command acquired a deadline'
printf '%s\n' 'PASS'
