#!/usr/bin/env bash
# Drive the shipped rebuild and bounded wait with local deployment stubs.
set -euo pipefail

controller="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/concord-ctl.sh"
# shellcheck disable=SC1090
source <(awk '
  /^media_bluegreen_(port|rebuild_locked|service_order|wait_ready)\(\) \{/ { capture = 1 }
  capture { print }
  /^}$/ { capture = 0 }
' "$controller")
declare -F media_bluegreen_port media_bluegreen_rebuild_locked media_bluegreen_wait_ready >/dev/null

media_bluegreen_preflight() {
  case "$active_colour" in
    none|green) printf '%s:blue\n' "$active_colour" ;;
    blue) printf 'blue:green\n' ;;
    *) return 1 ;;
  esac
}
media_bluegreen_render() {
  printf '{"services": {"control-plane": {}, "media-plane-blue": {}, "media-plane-green": {}}}\n'
}
media_bluegreen_recover_stranded() { :; }
turn_managed_scoped_rebuild_pair() { :; }
turn_managed_init_schema_before_coturn() { :; }
activity_history_routine_guard() { :; }
managed_production_nats_reconcile() { :; }
clear_activity_history_image_selector() { :; }
managed_compose_build() { :; }
privacy_defaults_refuse_foreign_control_plane() { :; }
activity_history_stop_control_plane() { :; }
privacy_defaults_require_local_control_plane_drained() { :; }
managed_compose_mutate() {
  while (( $# > 1 )); do shift; done
  [[ "${1:-}" == control-plane ]] || return 1
  record replace-control-plane
}
voice_enforcement_rollout_wait_control_plane() { record control-plane-ready; }
media_bluegreen_dependencies_ready() { :; }
voice_enforcement_rollout_activate() { record activate; }
record() { printf '%s\n' "$1" >>"$trace_file"; }

media_bluegreen_probe_ready() {
  record probe
  [[ "$1:$2:$3:${4:-}:${5:-false}" == "$active_colour:true:$expected_port::false" ]] || {
    printf '%s\n' 'FAIL: probe must check the serving slot with admission required and no room or worker constraint' >&2
    return 1
  }
  probes=$((probes + 1))
  if (( probes < ready_on )); then
    printf '%s\n' 'fixture: active slot protocol 4 transport is unavailable' >&2
    return 1
  fi
}
sleep() {
  [[ "$1" == 2 ]] || exit 1
  record wait
}
media_bluegreen_cutover_locked() {
  record cutover
  if [[ "$active_colour" != none ]] && grep -qx replace-control-plane "$trace_file"; then
    # Cutover still performs its own one-shot admission check.
    media_bluegreen_probe_ready "$active_colour" true "$expected_port"
  fi
}

check() (
  local name="$1" expect_rc="$2" active_colour="$3" ready_on="$4" expected="$5"
  shift 5
  # The extracted functions consume these configuration values.
  # shellcheck disable=SC2034
  local REDIS_CREDENTIAL_MODE=legacy DEPLOY_DIR="$PWD" MEDIA_BLUEGREEN_READY_ATTEMPTS=3
  local rc=0 probes=0 trace_file actual expected_port=3000
  if [[ "$active_colour" == green ]]; then expected_port=3001; fi
  trace_file="$(mktemp)"
  trap 'rm -f -- "$trace_file"' EXIT
  media_bluegreen_rebuild_locked "$@" >/dev/null || rc=$?
  actual="$(paste -s -d ' ' "$trace_file")"
  if [[ "$rc" != "$expect_rc" || "$actual" != "$expected" ]]; then
    printf 'FAIL: %s returned %s, trace: %s\n' "$name" "$rc" "$actual" >&2
    return 1
  fi
  printf 'PASS: %s\n' "$name"
)

check 'combined rebuild waits for the serving slot to recover' 0 blue 2 \
  'replace-control-plane control-plane-ready probe wait probe cutover probe activate' \
  control-plane media-plane coturn
check 'combined rebuild probes the active green slot on its own port' 0 green 1 \
  'replace-control-plane control-plane-ready probe cutover probe activate' control-plane media-plane coturn
check 'full rebuild refuses before promotion when the active slot stays unavailable' 1 blue 4 \
  'replace-control-plane control-plane-ready probe wait probe wait probe'
check 'combined rebuild without an active slot proceeds to first promotion' 0 none 4 \
  'replace-control-plane control-plane-ready cutover activate' control-plane media-plane coturn
check 'media-only rebuild enters cutover without the restart wait' 0 blue 4 \
  'cutover activate' media-plane
check 'control-plane-only rebuild does not wait for a media cutover' 0 blue 4 \
  'replace-control-plane control-plane-ready' control-plane coturn
