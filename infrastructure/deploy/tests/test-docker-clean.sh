#!/usr/bin/env bash
# The stubs below are read by the sourced functions; pass/fail never fails.
# shellcheck disable=SC2015,SC2034,SC2329
# docker-clean: the weekly prune must bound each build cache by size, never prune
# volumes, and stop on the first failing prune. Runs a copy of concord-ctl.sh
# against a stub `docker` that logs its arguments.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
CTL="$ROOT/infrastructure/deploy/concord-ctl.sh"

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1"; }
assert_contains() { grep -Eq -- "$2" "$LOG" && pass "$1" || fail "$1 (no line matching '$2')"; }
assert_not_contains() { grep -Eq -- "$2" "$LOG" && fail "$1 (found '$2')" || pass "$1"; }
# The prune and disk-report calls, in order, must equal the remaining arguments.
assert_sequence() {
  local name="$1" got want
  shift
  got="$(grep -E 'prune|^system df$' "$LOG")"
  want="$(printf '%s\n' "$@")"
  [[ "$got" == "$want" ]] && pass "$name" || fail "$name (got: ${got//$'\n'/ | })"
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# A copy keeps the fallback deploy lock out of the checkout.
mkdir -p "$TMP/tree/infrastructure/deploy" "$TMP/bin"
cp "$CTL" "$TMP/tree/infrastructure/deploy/concord-ctl.sh"
LOG="$TMP/docker.log"

cat >"$TMP/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == "compose version --short" ]] && { echo 2.24.5; exit 0; }
echo "$*" >>"$DOCKER_STUB_LOG"
[[ -n "${DOCKER_STUB_FAIL:-}" && "$*" == "$DOCKER_STUB_FAIL"* ]] && exit 2
exit 0
STUB
chmod +x "$TMP/bin/docker"

run_clean() {
  : >"$LOG"
  PATH="$TMP/bin:$PATH" DOCKER_STUB_LOG="$LOG" \
    bash "$TMP/tree/infrastructure/deploy/concord-ctl.sh" docker-clean "$@" >"$TMP/out" 2>&1
}

echo "Test 1: conservative mode caps the build cache"
run_clean; rc=$?
[[ $rc -eq 0 ]] && pass "exit 0" || { fail "exit $rc"; cat "$TMP/out"; }
assert_sequence "reports, prunes by age, caps the cache, reports" \
  'system df' \
  'image prune -af --filter until=168h' \
  'builder prune -af --filter until=168h' \
  'builder prune -af --max-used-space 10GB' \
  'system df'

echo "Test 2: aggressive mode"
run_clean --aggressive
assert_sequence "reports, prunes without a filter, reports" \
  'system df' \
  'image prune -af' \
  'builder prune -af' \
  'container prune -f --filter until=24h' \
  'system df'

echo "Test 3: a failing prune stops the run"
DOCKER_STUB_FAIL="builder prune -af --filter" run_clean; rc=$?
[[ $rc -ne 0 ]] && pass "non-zero exit" || fail "exit 0 after a failed prune"
assert_not_contains "cap not reached after failure" 'max-used-space'

echo "Test 4: unknown flag is rejected before any prune"
run_clean --agressive; rc=$?
[[ $rc -eq 2 ]] && pass "exit 2" || fail "exit $rc"
assert_not_contains "no prune ran" 'prune'

echo "Test 5: managed egress mode caps the egress builder cache"
LIB="$TMP/egress.sh"
awk '/^managed_egress_builder_up\(\) \{$/,/^\}$/; /^docker_clean_egress_cache\(\) \($/,/^\)$/' "$CTL" >"$LIB"
[[ $(grep -cE '^(managed_egress_builder_up|docker_clean_egress_cache)\(\)' "$LIB") -eq 2 ]] \
  && pass "both functions extracted" || fail "function extraction"
run_egress() {
  : >"$LOG"
  (
    # shellcheck disable=SC1090
    source "$LIB"
    DEPLOY_DIR="$TMP" DOCKER_CLEAN_BUILD_CACHE_CAP=10GB
    EGRESS_BUILD_IMAGE=admitted COMPOSE_CMD=compose_stub
    compose_stub() { echo admitted; }
    managed_egress_mode() { echo "$EGRESS_MODE"; }
    managed_egress_gate() { echo "gate $*" >>"$LOG"; [[ -z "${GATE_FAIL:-}" ]]; }
    managed_compose_mutate() { echo "compose $*" >>"$LOG"; }
    docker() { echo "$*" >>"$LOG"; }
    docker_clean_egress_cache
  )
}
EGRESS_MODE=managed run_egress; rc=$?
[[ $rc -eq 0 ]] && pass "exit 0" || fail "exit $rc"
assert_contains "gate verified" '^gate verify$'
assert_contains "builder created" '^buildx create --name concord-egress '
assert_contains "egress cache capped at 10GB" '^buildx prune -af --max-used-space 10GB$'
EGRESS_MODE=direct run_egress
assert_not_contains "direct mode touches nothing" '.'
EGRESS_MODE=managed GATE_FAIL=1 run_egress; rc=$?
[[ $rc -ne 0 ]] && pass "gate failure propagates" || fail "exit 0 after gate failure"
assert_not_contains "no prune after gate failure" 'buildx prune'

echo
echo "Passed: $PASS  Failed: $FAIL"
[[ $FAIL -eq 0 ]]
