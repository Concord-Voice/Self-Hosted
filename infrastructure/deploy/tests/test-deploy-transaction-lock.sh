#!/usr/bin/env bash
# Regression: the configuration-directory deploy transaction lock must be a
# caller-owned 0600 regular file, so an unprivileged local user cannot open it
# and flock it to hold every locked concord-ctl verb busy. Runs the real
# functions extracted from concord-ctl.sh. Needs root (re-execs through
# passwordless sudo when available) to exercise a second, unprivileged user.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
CTL="$ROOT/infrastructure/deploy/concord-ctl.sh"

if (( EUID != 0 )); then
  if sudo -n true 2>/dev/null; then
    exec sudo -n bash "${BASH_SOURCE[0]}"
  fi
  echo "SKIP: deploy transaction lock tests need root or passwordless sudo"
  exit 0
fi
[[ -x /usr/bin/flock ]] || { echo "SKIP: /usr/bin/flock unavailable"; exit 0; }
id nobody >/dev/null 2>&1 || { echo "FAIL: no unprivileged 'nobody' user"; exit 1; }

PASS=0
FAIL=0
pass() {
  PASS=$((PASS + 1))
  echo "  PASS: $1"
}
fail() {
  FAIL=$((FAIL + 1))
  echo "  FAIL: $1"
}
as_nobody() { setpriv --reuid="$(id -u nobody)" --regid="$(id -g nobody)" --clear-groups "$@"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
chmod 0755 "$TMP"
LIB="$TMP/lock-functions.sh"
awk '/^(secure_fallback_deploy_lock|tighten_fallback_deploy_lock|fallback_deploy_lock_predates_fix|acquire_deploy_transaction_lock)\(\) \{$/,/^\}$/' \
  "$CTL" >"$LIB"
[[ $(grep -c '^[a-z_]*() {$' "$LIB") -eq 4 ]] || {
  echo "FAIL: could not extract the four lock functions from concord-ctl.sh"
  exit 1
}

LOCK="$TMP/.deploy-transaction.lock"
# Run acquire in a child, as the controller does; its exit status is the verdict.
acquire() {
  bash -c '
    DEPLOY_TRANSACTION_LOCK_PATH="$1" DEPLOY_LOCK_WAIT_SECS="$2"
    DEPLOY_TRANSACTION_LOCK_FALLBACK=1
    CONCORD_CTL_LOCKF_REENTRY_INTERNAL=0 CONCORD_CTL_FLIP_REENTRY_INTERNAL=0
    source "$3"
    acquire_deploy_transaction_lock restart
  ' _ "$LOCK" "${1:-0}" "$LIB"
}

echo "deploy transaction lock (fallback path)"

rm -f "$LOCK"
if acquire && [[ -f "$LOCK" && ! -L "$LOCK" && "$(stat -c '%u:%a' "$LOCK")" == 0:600 ]]; then
  pass "first create makes a root-owned 0600 lock"
else fail "first create: $(stat -c '%u:%a' "$LOCK" 2>&1)"; fi

if as_nobody bash -c 'exec 9<"$1"' _ "$LOCK" 2>/dev/null; then
  fail "unprivileged user opened the 0600 lock"
else pass "unprivileged user cannot open the lock"; fi

rm -f "$LOCK"
(umask 022; : >"$LOCK")
before_ino="$(stat -c %i "$LOCK")"
if acquire && [[ "$(stat -c '%u:%a:%i' "$LOCK")" == "0:600:$before_ino" ]]; then
  pass "existing 0644 lock tightened to 0600 on the same inode"
else fail "0644 lock not tightened in place: $(stat -c '%u:%a:%i' "$LOCK")"; fi

# The proven attack, held across the update: an unprivileged shared flock on a
# pre-fix 0644 lock. Tightening waits for the lock, so the verb cannot repair
# it; it must fail with the remediation, not a bare "busy", and leave the file.
rm -f "$LOCK"
(umask 022; : >"$LOCK")
before="$(stat -c '%u:%a:%i:%Z' "$LOCK")"
as_nobody bash -c 'exec 9<"$1" && /usr/bin/flock -n -s 9 && exec sleep 30' _ "$LOCK" 2>/dev/null &
holder=$!
sleep 1
if ! acquire 2>"$TMP/held.err" \
   && grep -q 'pre-update mode (644)' "$TMP/held.err" \
   && grep -qF "fuser -v $LOCK" "$TMP/held.err" \
   && [[ "$(stat -c '%u:%a:%i:%Z' "$LOCK")" == "$before" ]]; then
  pass "unprivileged holder of a pre-fix lock: verb fails with remediation, file unchanged"
else fail "pre-fix holder not reported: $(cat "$TMP/held.err")"; fi
kill "$holder" 2>/dev/null
wait "$holder" 2>/dev/null

# Once that holder is gone, the next verb tightens the lock, and an
# unprivileged user can no longer take a new hold.
rm -f "$LOCK"
(umask 022; : >"$LOCK")
acquire >/dev/null 2>&1
if as_nobody bash -c 'exec 9<"$1" && /usr/bin/flock -n -s 9' _ "$LOCK" 2>/dev/null; then
  fail "unprivileged user can still flock the tightened lock"
else pass "after tightening, an unprivileged user can no longer flock the lock"; fi
if acquire; then pass "verb acquires the lock with no unprivileged holder possible"
else fail "verb cannot acquire the tightened lock"; fi

rm -f "$LOCK"
target="$TMP/target"
(umask 022; : >"$target")
ln -s "$target" "$LOCK"
if ! acquire 2>/dev/null && [[ "$(stat -c '%a' "$target")" == 644 ]]; then
  pass "symlinked lock refused without touching its target"
else fail "symlinked lock accepted or target changed: $(stat -c '%a' "$target")"; fi
rm -f "$LOCK"

(umask 077; : >"$LOCK")
chown nobody "$LOCK"
if ! acquire 2>/dev/null && [[ "$(stat -c '%U:%a' "$LOCK")" == nobody:600 ]]; then
  pass "lock owned by another user refused"
else fail "wrong-owner lock accepted"; fi
rm -f "$LOCK"

mkdir "$LOCK"
if ! acquire 2>/dev/null; then pass "non-regular lock (directory) refused"
else fail "directory lock accepted"; fi
rmdir "$LOCK"

# A pre-update holder pins the lock's mode, so a busy verb must leave a 0644
# lock exactly as it was: the holder's transaction finishes undisturbed.
rm -f "$LOCK"
(umask 022; : >"$LOCK")
exec 5>>"$LOCK"
/usr/bin/flock -n 5
before="$(stat -c '%u:%a:%i:%Z' "$LOCK")"
sleep 1
if ! acquire 2>/dev/null && [[ "$(stat -c '%u:%a:%i:%Z' "$LOCK")" == "$before" ]]; then
  pass "busy verb leaves a held 0644 lock unchanged"
else fail "busy verb changed a held lock: $before -> $(stat -c '%u:%a:%i:%Z' "$LOCK")"; fi
exec 5>&-
if acquire && [[ "$(stat -c '%a' "$LOCK")" == 600 ]]; then
  pass "the next verb after the holder exits tightens the lock"
else fail "lock not tightened after the holder exited"; fi

# A genuine root holder still makes the verb report busy.
acquire >/dev/null 2>&1
exec 5>>"$LOCK"
/usr/bin/flock -n 5
if ! acquire 2>"$TMP/busy.err" && grep -q 'deploy transaction lock is busy' "$TMP/busy.err"; then
  pass "a real holder still reports busy"
else fail "real holder not honoured"; fi
exec 5>&-

echo "deploy transaction lock: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
