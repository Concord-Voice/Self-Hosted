#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034 # check() evaluates single-quoted expressions that read these variables
# Tests for infrastructure/deploy/selfhost-db-roles.sh (#220): the one-time
# owner-password back-fill and the migrate-and-ensure step, with a stub
# compose that records argv and stdin. CI-run via pr-ci.yml's
# infrastructure/deploy/tests/test-*.sh loop.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# shellcheck source=infrastructure/deploy/selfhost-db-roles.sh
. "$DEPLOY/selfhost-db-roles.sh"

OLD="old-owner-value"   # fixture, not a credential
MARK="$SELFHOST_DB_ROLES_MARKER"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

new_case() { # NAME — fresh .env and secrets dir
  C="$WORK/$1"; mkdir -p "$C"
  export CONCORD_DB_DIR="$C/db"
  printf 'DOMAIN=t.test\n%s=%s\nREDIS_PASSWORD=r\n' "POSTGRES_PASS""WORD" "$OLD" >"$C/.env"
  chmod 0600 "$C/.env"
}

# --- back-fill -------------------------------------------------------------
new_case basic
cp -p "$C/.env" "$C/orig.env"
out="$(selfhost_db_roles_backfill "$C/.env" 2>&1)"; rc=$?
check "back-fill succeeds" '[[ $rc == 0 ]]'
check ".env.pre-db-roles is byte-identical to the old .env" 'cmp -s "$C/orig.env" "$C/.env.pre-db-roles"'
check ".env.pre-db-roles is 0600" '[[ "$(_dbroles_mode "$C/.env.pre-db-roles")" == 600 ]]'
check "owner-password holds the old value" '[[ "$(cat "$C/db/secrets/owner-password")" == "$OLD" ]]'
check "owner-pgpass holds the pgpass line" \
  '[[ "$(cat "$C/db/secrets/owner-pgpass")" == "postgres:5432:concord:concord:$OLD" ]]'
check "both secret files are 0400" \
  '[[ "$(_dbroles_mode "$C/db/secrets/owner-password")" == 400 && "$(_dbroles_mode "$C/db/secrets/owner-pgpass")" == 400 ]]'
if [[ "$(id -u)" == 0 ]]; then
  check "owner-password is uid 70, owner-pgpass uid 10006" \
    '[[ "$(stat -c %u "$C/db/secrets/owner-password")" == 70 && "$(stat -c %u "$C/db/secrets/owner-pgpass")" == 10006 ]]'
fi
expected="$(sed "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$MARK/" "$C/orig.env")"
got_head="$(sed '$d' "$C/.env")"
check ".env differs only in the marker and one appended line" '[[ "$got_head" == "$expected" ]]'
check "the appended line is a 64-hex POSTGRES_APP_PASSWORD" \
  '[[ "$(tail -n1 "$C/.env")" =~ ^POSTGRES_APP_PASSWORD=[0-9a-f]{64}$ ]]'
check ".env stays 0600" '[[ "$(_dbroles_mode "$C/.env")" == 600 ]]'
check "no staging file remains" '[[ -z "$(find "$C" -name ".*.XXXXXX" -o -name ".env.db-roles.*" -o -name ".owner-*")" ]]'
check "the log names no value" '[[ "$out" != *"$OLD"* ]]'

before="$(sha "$C/.env" "$C/.env.pre-db-roles" "$C/db/secrets/"*)"
selfhost_db_roles_backfill "$C/.env" 2>/dev/null; rc=$?
check "a second run succeeds and changes nothing" '[[ $rc == 0 && "$(sha "$C/.env" "$C/.env.pre-db-roles" "$C/db/secrets/"*)" == "$before" ]]'

# A crash after the secret files and before the .env rename is completed next run.
new_case crash
cp -p "$C/.env" "$C/orig.env"
_dbroles_mv() { if [[ "$2" == */.env ]]; then return 1; fi; mv -f "$@"; }
selfhost_db_roles_backfill "$C/.env" 2>/dev/null; rc=$?
check "an interrupted rename fails" '[[ $rc != 0 ]] && cmp -s "$C/orig.env" "$C/.env"'
check "the interrupted run left no staged .env" '[[ -z "$(find "$C" -name ".env.db-roles.*")" ]]'
_dbroles_mv() { mv -f "$@"; }
selfhost_db_roles_backfill "$C/.env" 2>/dev/null; rc=$?
check "the next run completes it" '[[ $rc == 0 ]] && grep -q "^POSTGRES_APP_PASSWORD=" "$C/.env"'
check ".env.pre-db-roles is never overwritten" 'cmp -s "$C/orig.env" "$C/.env.pre-db-roles"'

new_case conflict
mkdir -p "$C/db/secrets"; printf 'other' >"$C/db/secrets/owner-password"
out="$(selfhost_db_roles_backfill "$C/.env" 2>&1)"; rc=$?
check "an existing secret with other content is refused" \
  '[[ $rc != 0 && "$out" == *"owner-password exists with other content"* ]] && ! grep -q POSTGRES_APP_PASSWORD "$C/.env"'

refuse() { # NAME EXPECTED-MESSAGE SETUP
  new_case "$1"; eval "$3"
  local out rc want="$2"
  out="$(selfhost_db_roles_backfill "$C/.env" 2>&1)"; rc=$?
  check "refuses: $1" '[[ $rc != 0 && "$out" == *"$want"* && ! -e "$C/db/secrets/owner-password" ]]'
}
refuse symlink "is a symlink" 'mv "$C/.env" "$C/real.env"; ln -s real.env "$C/.env"'
refuse group-readable "readable by group or others" 'chmod 0640 "$C/.env"'
refuse missing "exactly once" 'printf "DOMAIN=t.test\n" >"$C/.env"'
refuse duplicated "exactly once" 'printf "%s=a\n%s=b\n" POSTGRES_PASSWORD POSTGRES_PASSWORD >"$C/.env"'
refuse export-form "export form" 'printf "export %s=a\n" POSTGRES_PASSWORD >"$C/.env"'
refuse marker "already the marker" 'printf "%s=%s\n" POSTGRES_PASSWORD "$MARK" >"$C/.env"'

# --- migrate and ensure ----------------------------------------------------
LOG="$WORK/compose.log"
STORED=""; MIGRATE_RC=0; PSQL_RC=0
stub_compose() {
  local stdin=""
  if [[ " $* " == *" psql "* ]]; then stdin="$(cat)"; fi
  printf 'ARGV %s\n' "$*" >>"$LOG"
  [[ -n "$stdin" ]] && printf 'STDIN %s\n' "$stdin" >>"$LOG"
  case " $* " in
    *" run --rm --no-deps control-plane-migrate "*) return "$MIGRATE_RC" ;;
    *" -At"*) [[ "$PSQL_RC" == 0 ]] || return "$PSQL_RC"; printf '%s\n' "$STORED" ;;
    *" psql "*) return "$PSQL_RC" ;;
  esac
  return 0
}
COMPOSE_CMD=stub_compose
APP="$(printf 'a%.0s' {1..64})"
printf '%s=%s\n' "POSTGRES_APP_PASS""WORD" "$APP" >"$WORK/app.env"

: >"$LOG"; unset ACTIVITY_HISTORY_CONTRACT_MODE
selfhost_cp_migrate_and_ensure "$WORK/app.env"; rc=$?
check "the default contract mode does nothing" '[[ $rc == 0 && ! -s "$LOG" ]]'

export ACTIVITY_HISTORY_CONTRACT_MODE=selfhost
: >"$LOG"; STORED="false "
out="$(selfhost_cp_migrate_and_ensure "$WORK/app.env" 2>&1)"; rc=$?
order="$(grep '^ARGV' "$LOG" | sed -E 's/.*(up --detach postgres|pg_isready|control-plane-migrate|-At|psql).*/\1/' | tr '\n' ' ')"
check "self-host mode: postgres up, pg_isready, migrate, read, ensure, in order" \
  '[[ $rc == 0 && "$order" == "up --detach postgres pg_isready control-plane-migrate -At psql " ]]'
check "migrate runs under the cp-migrate profile" 'grep -q -- "--profile cp-migrate run --rm --no-deps control-plane-migrate" "$LOG"'
check "ensure sends the SCRAM verifier on stdin" \
  'grep -Eq "^STDIN ALTER ROLE $SELFHOST_DB_ROLES_APP_ROLE LOGIN PASSWORD '"'"'SCRAM-SHA-256\\\$4096:" "$LOG"'
check "no argv holds the password or a verifier" '! grep "^ARGV" "$LOG" | grep -q -e "$APP" -e "SCRAM-SHA-256"'
check "no stdin or log line holds the password" '! grep -q "$APP" "$LOG" && [[ "$out" != *"$APP"* ]]'
check "it logs login updated" '[[ "$out" == *"login updated"* ]]'

VER="$(printf '%s' "$APP" | python3 -I "$SELFHOST_DB_ROLES_VERIFIER")"
: >"$LOG"; STORED="true $VER"
out="$(selfhost_cp_migrate_and_ensure "$WORK/app.env" 2>&1)"; rc=$?
check "a matching stored verifier sends nothing and logs login unchanged" \
  '[[ $rc == 0 && "$out" == *"login unchanged"* ]] && ! grep -q "ALTER ROLE" "$LOG"'

: >"$LOG"; STORED="false "; MIGRATE_RC=1
out="$(selfhost_cp_migrate_and_ensure "$WORK/app.env" 2>&1)"; rc=$?
check "a failed migrate stops before the ensure" \
  '[[ $rc != 0 && "$out" == *"selfhost-db-roles: migrate failed"* ]] && ! grep -q psql "$LOG"'
MIGRATE_RC=0

: >"$LOG"; PSQL_RC=2
out="$(selfhost_cp_migrate_and_ensure "$WORK/app.env" 2>&1)"; rc=$?
check "a psql failure is login ensure failed" '[[ $rc != 0 && "$out" == *"selfhost-db-roles: login ensure failed"* ]]'
PSQL_RC=0

printf 'DOMAIN=t.test\n' >"$WORK/noapp.env"; : >"$LOG"
out="$(selfhost_cp_migrate_and_ensure "$WORK/noapp.env" 2>&1)"; rc=$?
check "a missing POSTGRES_APP_PASSWORD refuses before any compose call" '[[ $rc != 0 && ! -s "$LOG" ]]'

echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
