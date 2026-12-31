#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034 # check() evaluates single-quoted expressions
# Self-host control-plane start sites run the migrate-and-ensure step (#220).
# Every path that starts the self-host control plane on a new image first runs
# `migrations apply` as the owner (control-plane-migrate) and ensures the
# runtime login, and stops before the control-plane `up` when that fails. The
# default contract mode runs none of it. The real functions are cut from
# concord-ctl.sh and concord-selfhost and run against logging stubs.
# CI-run via pr-ci.yml's infrastructure/deploy/tests/test-*.sh loop.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
CTL_SRC="$DEPLOY/concord-ctl.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# extract_fn NAME: the top-level function `NAME() {` through its first `}` line.
extract_fn() {
  awk -v n="$1" '
    $0 == n "() {" { on = 1 }
    on { print }
    on && $0 == "}" { exit }
  ' "$CTL_SRC"
}

LOG="$WORK/calls"
log() { printf '%s\n' "$*" >>"$LOG"; }
calls() { tr '\n' ' ' <"$LOG"; }

for fn in selfhost_cp_db_step voice_enforcement_rollout_deploy \
          activity_history_start_control_plane control_plane_bluegreen_home_back; do
  body="$(extract_fn "$fn")"
  if [[ -z "$body" ]]; then
    bad "concord-ctl.sh defines $fn"
    continue
  fi
  eval "$body"
done

# Stubs for everything the cut functions call.
DEPLOY_DIR="$WORK"; CONFIG_ROOT="$WORK"; STAGE_RESTORE_MODE=0
SCRIPT_DIR="$DEPLOY"
selfhost_storage_compose() {
  case "$*" in
    *'to_regclass('*erasure_media_reclaim_states*) echo 1111 ;;
    *'FROM public.erasure_media_reclaim_states'*) echo "${REBUILD_SCOPE_STATE:-legacy}" ;;
    *) return 1 ;;
  esac
}
MIGRATE_RC=0
selfhost_cp_migrate_and_ensure() { log "migrate-ensure $1"; return "$MIGRATE_RC"; }
managed_compose_mutate() {
  local a
  for a in "$@"; do [[ "$a" == control-plane || "$a" == media-plane ]] && { log "up $a"; return 0; }; done
  log "compose $*"
}
managed_compose_build() { log "build ${*: -1}"; }
voice_enforcement_rollout_preflight_media() { :; }
selfhost_clear_crashed_media() { return "${CLEAR_RC:-0}"; }
selfhost_release_orphaned_voice_owner() { return "${RELEASE_RC:-0}"; }
clear_activity_history_image_selector() { :; }
privacy_defaults_refuse_foreign_control_plane() { :; }
activity_history_stop_control_plane() { log drain; }
privacy_defaults_require_local_control_plane_drained() { :; }
voice_enforcement_rollout_wait_control_plane() { :; }
voice_enforcement_rollout_status() { :; }
voice_enforcement_rollout_stop_media() { :; }
voice_enforcement_rollout_wait_media() { :; }
voice_enforcement_rollout_activate() { :; }
activity_history_wait_control_plane() { :; }
control_plane_bluegreen_flip_home() { log flip-home; }
control_plane_bluegreen_fail() { log "bluegreen-fail $1"; echo "control-plane-bluegreen: $1" >&2; exit 1; }

if declare -F selfhost_cp_db_step >/dev/null; then
  # --- default contract mode -----------------------------------------------
  ACTIVITY_HISTORY_CONTRACT_MODE=managed
  : >"$LOG"; (voice_enforcement_rollout_deploy) >/dev/null 2>&1
  check "managed mode: the paired rollout runs no migrate step" '! grep -q migrate-ensure "$LOG"'
  : >"$LOG"; activity_history_start_control_plane >/dev/null 2>&1
  check "managed mode: activity-history start runs no migrate step" '! grep -q migrate-ensure "$LOG"'

  ACTIVITY_HISTORY_CONTRACT_MODE=selfhost
  # --- concord-selfhost up / rebuild control-plane media-plane -------------
  : >"$LOG"; (voice_enforcement_rollout_deploy) >/dev/null 2>&1; rc=$?
  check "paired rollout: drain, migrate, ensure, then the control-plane up" \
    '[[ $rc == 0 && "$(calls)" == "build control-plane drain migrate-ensure $WORK/.env up control-plane "* ]]'
  : >"$LOG"; MIGRATE_RC=1; (voice_enforcement_rollout_deploy) >/dev/null 2>&1; rc=$?; MIGRATE_RC=0
  check "paired rollout: a failed migrate stops before the control-plane up" \
    '[[ $rc != 0 ]] && ! grep -q "^up " "$LOG"'
  : >"$LOG"; CLEAR_RC=1; (voice_enforcement_rollout_deploy) >/dev/null 2>&1; rc=$?; CLEAR_RC=0
  check "paired rollout: crashed media that cannot be removed stops before anything changes" \
    '[[ $rc != 0 && -z "$(calls)" ]]'
  : >"$LOG"; RELEASE_RC=1; (voice_enforcement_rollout_deploy) >/dev/null 2>&1; rc=$?; RELEASE_RC=0
  check "paired rollout: ownership that cannot be released stops before the media-plane up" \
    '[[ $rc != 0 ]] && ! grep -q "^up media-plane" "$LOG"'

  # --- activity-history activate and rollback ------------------------------
  : >"$LOG"; activity_history_start_control_plane >/dev/null 2>&1; rc=$?
  check "activity-history start: migrate and ensure before the control-plane up" \
    '[[ $rc == 0 && "$(calls)" == "migrate-ensure $WORK/.env up control-plane " ]]'
  : >"$LOG"; MIGRATE_RC=1; activity_history_start_control_plane >/dev/null 2>&1; rc=$?; MIGRATE_RC=0
  check "activity-history start: a failed migrate (old image, ahead schema) refuses the start" \
    '[[ $rc != 0 ]] && ! grep -q "^up " "$LOG"'

  # --- blue/green drained resume -------------------------------------------
  : >"$LOG"; (control_plane_bluegreen_home_back 'fixture') >/dev/null 2>&1; rc=$?
  check "blue/green home back: migrate and ensure before home's up" \
    '[[ $rc == 0 && "$(calls)" == "migrate-ensure $WORK/.env up control-plane flip-home " ]]'
  : >"$LOG"; MIGRATE_RC=1; (control_plane_bluegreen_home_back 'fixture') >/dev/null 2>&1; rc=$?; MIGRATE_RC=0
  check "blue/green home back: a failed migrate ends in home-not-ready and starts nothing" \
    '[[ $rc != 0 && "$(calls)" == "migrate-ensure $WORK/.env bluegreen-fail home-not-ready " ]]'

  : >"$LOG"; REBUILD_SCOPE_STATE=scoped activity_history_start_control_plane >/dev/null 2>&1; rc=$?
  check "scoped state closes the guarded start after migration" \
    '[[ $rc != 0 && -f "$WORK/.concord-erasure-recovery-quarantine" ]] && grep -q migrate-ensure "$LOG" && ! grep -q "^up " "$LOG"'
  : >"$LOG"; (voice_enforcement_rollout_deploy) >/dev/null 2>&1; rc=$?
  check "quarantine stops the next guarded start before migration" \
    '[[ $rc != 0 ]] && ! grep -qE "migrate-ensure|^up " "$LOG"'
fi

# --- scoped `rebuild control-plane`: the drained branch ---------------------
drained="$(awk '
  /echo "rebuild: draining the previous control-plane before its startup migrations"/ { on = 1 }
  on { print }
  on && /managed_compose_mutate up -d --no-build --no-deps --wait --wait-timeout 180 "\$\{REBUILD_SCOPE\[@\]\}"/ { exit }
' "$CTL_SRC")"
step_line="$(grep -n 'selfhost_cp_db_step || exit 1' <<<"$drained" | cut -d: -f1)"
drain_line="$(grep -n 'privacy_defaults_require_local_control_plane_drained || exit 1' <<<"$drained" | cut -d: -f1)"
up_line="$(grep -n 'managed_compose_mutate up' <<<"$drained" | cut -d: -f1)"
check "scoped rebuild: the step runs after the drain and before the up" \
  '[[ -n "$step_line" && -n "$drain_line" && -n "$up_line" ]] && (( drain_line < step_line && step_line < up_line ))'

# --- the green standby keeps verify and runs no migrate ---------------------
check "the green standby still passes MIGRATIONS_MODE=verify" \
  'grep -q -- "-e MIGRATIONS_MODE=verify -e OPS_METRICS_ENABLED=false control-plane" "$CTL_SRC"'
green="$(extract_fn control_plane_bluegreen_start_green)"
check "the green standby calls no migrate step" '[[ -n "$green" && "$green" != *selfhost_cp_db_step* ]]'

# --- concord-selfhost up: the secrets check before the controller ------------
# shellcheck source=infrastructure/deploy/concord-selfhost
. "$DEPLOY/concord-selfhost"
set +e
require_security_log_boundary() { log boundary; }
selfhost_db_roles_require() { log "require $1"; return "${REQUIRE_RC:-0}"; }
require_nats_credentials() { log nats-verify; return "${NATS_RC:-0}"; }
guarded_ctl() { log "ctl $*"; }
authority_lifecycle() { log "authority $1"; }
: >"$LOG"; main up >/dev/null 2>&1; rc=$?
check "concord-selfhost up: boundary, secrets, NATS, then the guarded rebuild" \
  '[[ $rc == 0 && "$(calls)" == "boundary require $PROJECT_ROOT/.env nats-verify ctl rebuild authority up " ]]'
: >"$LOG"; REQUIRE_RC=1 main up >/dev/null 2>&1; rc=$?
check "concord-selfhost up: a failed secrets check stops before the rebuild" \
  '[[ $rc != 0 ]] && ! grep -q "^ctl" "$LOG"'

# The real check on an un-prepared install prints the exact init-secrets line
# and starts nothing.
CASE="$(mktemp -d)"; printf 'POSTGRES_PASSWORD=pre-upgrade-fixture\n' >"$CASE/env"  # pragma: allowlist secret
out="$(CONCORD_DB_DIR="$CASE/db" bash -c '. "$1" && selfhost_db_roles_require "$2"' _ \
  "$DEPLOY/selfhost-db-roles.sh" "$CASE/env" 2>&1)"; rc=$?
rm -rf "$CASE"
check "an un-prepared install is refused with the sudo init-secrets line" \
  '[[ $rc != 0 && "$out" == *"sudo $DEPLOY/selfhost-db-roles.sh init-secrets"* ]]'

echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
