#!/usr/bin/env bash
# shellcheck disable=SC2034 # the functions under test read the fixture variables
# Self-Hosted `up` after a media-plane crash: the crashed container is removed,
# a serving or cleanly stopped one is not, and voice command ownership is
# released only for the exact held record and only without any media container.
# The real functions are cut from concord-ctl.sh and run against logging stubs.
# CI-run via pr-ci.yml's infrastructure/deploy/tests/test-*.sh loop.
set -uo pipefail

CTL_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/concord-ctl.sh"
LOG="$(mktemp)"; trap 'rm -f "$LOG"' EXIT
FAILED=0
extract_fn() { awk -v n="$1" '$0 == n "() {" { on = 1 } on { print } on && $0 == "}" { exit }' "$CTL_SRC"; }
for fn in selfhost_clear_crashed_media selfhost_release_orphaned_voice_owner; do
  body="$(extract_fn "$fn")"
  [[ -n "$body" ]] || { echo "FAIL: concord-ctl.sh does not define $fn"; exit 1; }
  eval "$body"
done

ID="$(printf 'a%.0s' {1..64})"
BOOT=0f0ceb73-43eb-4936-8b81-b7a669e31d6c
SELFHOST_STORAGE_PROJECT_NAME=fixture
docker() {
  case "$1" in
    # Without -a, Docker hides the exited containers these functions look for.
    ps) [[ " $* " == *' -a '* || " $* " == *' --all '* ]] && printf '%s' "$IDS"; return 0 ;;
    inspect) printf '%s' "$STATE" ;;
    *) echo "docker $*" >>"$LOG"; [[ "$1" != "${FAIL_VERB:-}" ]] ;;
  esac
}
# The media plane settles while the function waits.
sleep() { STATE="${SETTLED:-$STATE}"; }
voice_enforcement_rollout_association() { return "$ASSOCIATION_RC"; }
control_plane_cli() {
  if [[ "$2" == inspect ]]; then printf '%s\n' "$OWNER"; return "$INSPECT_RC"; fi
  echo "cli $*" >>"$LOG"
  return "$RECOVER_RC"
}
# expect NAME RC CALLS FUNCTION
expect() {
  local rc got
  : >"$LOG"
  "$4" >/dev/null 2>&1; rc=$?
  got="$(tr '\n' ';' <"$LOG")"
  if [[ "$rc" == "$2" && "$got" == "$3" ]]; then echo "PASS: $1"; else
    echo "FAIL: $1 (rc=$rc calls=$got)"; FAILED=1
  fi
}

REMOVED="docker update --restart=no $ID;docker stop -t 45 $ID;docker rm $ID;"
ACTIVITY_HISTORY_CONTRACT_MODE=selfhost IDS="$ID" ASSOCIATION_RC=1
for STATE in restarting/unhealthy running/starting exited/unhealthy created/; do
  expect "crashed media ($STATE) is removed" 0 "$REMOVED" selfhost_clear_crashed_media
done
STATE=dead/
expect 'a dead container is removed without an update, which Docker refuses' 0 \
  "docker stop -t 45 $ID;docker rm $ID;" selfhost_clear_crashed_media
STATE=running/starting SETTLED=running/healthy
expect 'media that turns healthy after its start is left alone' 0 '' selfhost_clear_crashed_media
STATE=running/starting SETTLED=restarting/
expect 'media that crashes again while starting is removed' 0 "$REMOVED" selfhost_clear_crashed_media
SETTLED=''
for STATE in running/healthy running/unhealthy paused/healthy running/; do
  expect "media that may serve ($STATE) is left alone" 0 '' selfhost_clear_crashed_media
done
STATE=exited/unhealthy ASSOCIATION_RC=0
expect 'a cleanly stopped media-plane is left to the retirement fence' 0 '' selfhost_clear_crashed_media
ASSOCIATION_RC=1 FAIL_VERB=stop
expect 'a failed stop restores the restart policy and refuses' 1 \
  "docker update --restart=no $ID;docker stop -t 45 $ID;docker update --restart=unless-stopped $ID;" selfhost_clear_crashed_media
FAIL_VERB='' IDS="$ID"$'\n'"$ID"
expect 'an ambiguous media-plane refuses' 1 '' selfhost_clear_crashed_media
IDS=''
expect 'a fresh start removes nothing' 0 '' selfhost_clear_crashed_media
ACTIVITY_HISTORY_CONTRACT_MODE=managed IDS="$ID"
expect 'managed mode removes nothing' 0 '' selfhost_clear_crashed_media

RECOVER="cli voice-command-owner recover --expected-revision 133 --expected-boot-id $BOOT --confirm-predecessor-stopped;"
OWNER="phase=held revision=133 node_boot_id=$BOOT receipt=verified"
ACTIVITY_HISTORY_CONTRACT_MODE=selfhost IDS='' INSPECT_RC=0 RECOVER_RC=0
expect 'a held owner without a media container is released exactly' 0 "$RECOVER" selfhost_release_orphaned_voice_owner
RECOVER_RC=1
expect 'a refused recovery stops the start' 1 "$RECOVER" selfhost_release_orphaned_voice_owner
RECOVER_RC=0 IDS="$ID"
expect 'any media container blocks the recovery' 0 '' selfhost_release_orphaned_voice_owner
IDS='' OWNER="phase=released revision=134 node_boot_id=$BOOT receipt=verified"
expect 'a released owner needs nothing' 0 '' selfhost_release_orphaned_voice_owner
OWNER="phase=held revision=133 node_boot_id=$BOOT receipt=unverified"
expect 'an unverified record is not touched' 0 '' selfhost_release_orphaned_voice_owner
OWNER='' INSPECT_RC=1
expect 'an unreadable owner leaves the start to report it' 0 '' selfhost_release_orphaned_voice_owner
OWNER="phase=held revision=133 node_boot_id=$BOOT receipt=verified" INSPECT_RC=0 ACTIVITY_HISTORY_CONTRACT_MODE=managed
expect 'managed mode recovers nothing' 0 '' selfhost_release_orphaned_voice_owner

# The rollout clears the crash before its preflight and releases ownership after
# the old media stopped, before the new one starts.
order="$(extract_fn voice_enforcement_rollout_deploy | grep -oE \
  'selfhost_clear_crashed_media|rollout_preflight_media|rollout_stop_media|selfhost_release_orphaned_voice_owner|starting the new media-plane' | tr '\n' ' ')"
if [[ "$order" == 'selfhost_clear_crashed_media rollout_preflight_media rollout_stop_media selfhost_release_orphaned_voice_owner starting the new media-plane ' ]]; then
  echo 'PASS: rollout order'
else
  echo "FAIL: rollout order: $order"; FAILED=1
fi
exit "$FAILED"
