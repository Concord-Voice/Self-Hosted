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
while [[ $# -gt 0 && $1 == -* ]]; do shift; done
exec "$@"
shift
INNER

cat >"$FIX/bin/docker" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$STATE/docker-argv"
if [[ $1 == compose ]]; then
  shift
  for arg in "$@"; do
    if [[ $arg == up ]]; then
      printf '%s\n' 'private-media-stall-sentinel' >&2
      exit 124
    fi
  done
  if [[ " $* " == *' ps '* ]]; then
    printf '%064d\n' 7
    exit 0
  fi
if [[ $1 == ps ]]; then
  printf '%064d created\n' 7
  exit 0
fi
if [[ $1 == inspect ]]; then
  printf '{'
  separator=''
  for port in {40000..40031}; do
    printf '%s"%s/udp":[{"HostPort":"%s"}]' "$separator" "$port" "$port"
    separator=,
  done
  printf '}\n'
  exit 0
fi
fi
exit 2
INNER
chmod +x "$FIX/bin/timeout" "$FIX/bin/docker"

export PATH="$FIX/bin:$PATH"
# shellcheck source=../selfhost-storage.sh
source "$HELPER"
SELFHOST_STORAGE_PROJECT_ROOT="$FIX/project"
SELFHOST_STORAGE_PROJECT_NAME=mediafixture
SELFHOST_STORAGE_COMPOSE_ARGS=(--project-directory "$FIX/project" --project-name mediafixture)

set +e
selfhost_storage_compose up -d --wait --wait-timeout 180 media-plane >"$FIX/stdout" 2>"$FIX/stderr"
rc=$?
set -e
[[ $rc -ne 0 ]] || fail 'stalled media startup unexpectedly succeeded'
[[ ! -s "$FIX/stdout" ]] || fail 'failure output reached stdout'
grep -Fq 'media-plane' "$FIX/stderr" || fail 'media-plane was not identified'
grep -Fq 'Created' "$FIX/stderr" || fail 'container phase was not reported'
grep -Fq '40000-40031' "$FIX/stderr" || fail 'effective UDP range was not reported'
grep -Fq 'private-media-stall-sentinel' "$FIX/stderr" && fail 'private Compose output leaked'
grep -Fq -- '--kill-after=10s 210s docker compose' "$FIX/timeout-argv" \
  || fail 'media start did not use the 210 second wall-clock guard'

: >"$FIX/docker-argv"
selfhost_storage_compose ps >"$FIX/normal-stdout" 2>"$FIX/normal-stderr"
[[ ! -s "$FIX/normal-stderr" ]] || fail 'unrelated Compose command acquired a startup diagnostic'
grep -Fq 'compose --project-directory' "$FIX/docker-argv" || fail 'normal Compose command did not execute'
printf '%s\n' 'PASS'
