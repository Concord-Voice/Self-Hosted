#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034 # check() evaluates single-quoted expressions that read these variables
# Tests for infrastructure/deploy/selfhost-db-roles.sh (#220): the root-only
# init-secrets subcommand (fresh install and the one-time back-fill), the
# operator-side check `up` runs, and the migrate-and-ensure step, with a stub
# compose that records argv and stdin. Owner checks run only as root; the
# Linux runner runs this suite as the host uid and as root. CI-run via
# pr-ci.yml's infrastructure/deploy/tests/test-*.sh loop.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d)"; trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT
chmod 0755 "$WORK"
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# shellcheck source=infrastructure/deploy/selfhost-db-roles.sh
. "$DEPLOY/selfhost-db-roles.sh"

OLD="old-owner-value"   # fixture, not a credential
MARK="$SELFHOST_DB_ROLES_MARKER"
ROOT_RUN=no; [[ "$(id -u)" == 0 ]] && ROOT_RUN=yes
INIT_LINE="sudo $DEPLOY/selfhost-db-roles.sh init-secrets"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
mode() { _dbroles_mode "$1"; }
uid_of() { stat -c %u "$1"; }

new_case() { # NAME [fresh] — a 0600 .env (pre-upgrade, or fresh-install shape) and a secrets base
  C="$WORK/$1"; mkdir -m 0755 "$C"
  export CONCORD_DB_DIR="$C/db"
  if [[ "${2:-}" == fresh ]]; then
    printf 'DOMAIN=t.test\n%s=%s\nREDIS_PASSWORD=r\n%s=%s\n' "POSTGRES_PASS""WORD" "$MARK" \
      "POSTGRES_APP_PASS""WORD" "$(printf 'b%.0s' {1..64})" >"$C/.env"
  else
    printf 'DOMAIN=t.test\n%s=%s\nREDIS_PASSWORD=r\n' "POSTGRES_PASS""WORD" "$OLD" >"$C/.env"
  fi
  chmod 0600 "$C/.env"
  if [[ "$ROOT_RUN" == yes ]]; then chown 1000:1000 "$C/.env"; fi
}
S() { printf '%s/db/secrets/%s' "$C" "$1"; }
mksec() { mkdir -p "$C/db" && mkdir -m 0700 "$C/db/secrets"; }

# --- init-secrets: the one-time back-fill of an existing install -----------
new_case basic
cp -p "$C/.env" "$C/orig.env"
out="$(selfhost_db_roles_init_secrets "$C/.env" 2>&1)"; rc=$?
check "back-fill succeeds" '[[ $rc == 0 ]]'
check ".env.pre-db-roles is byte-identical to the old .env" 'cmp -s "$C/orig.env" "$C/.env.pre-db-roles"'
check ".env.pre-db-roles is 0600" '[[ "$(mode "$C/.env.pre-db-roles")" == 600 ]]'
check "owner-password holds the old value" '[[ "$(cat "$(S owner-password)")" == "$OLD" ]]'
check "owner-pgpass holds the pgpass line" \
  '[[ "$(cat "$(S owner-pgpass)")" == "postgres:5432:concord:concord:$OLD" ]]'
check "both secret files are 0400" \
  '[[ "$(mode "$(S owner-password)")" == 400 && "$(mode "$(S owner-pgpass)")" == 400 ]]'
check "the secrets directory is 0700" '[[ "$(mode "$C/db/secrets")" == 700 ]]'
if [[ "$ROOT_RUN" == yes ]]; then
  check "owner-password is uid 70, owner-pgpass uid 10006, the directory root" \
    '[[ "$(uid_of "$(S owner-password)")" == 70 && "$(uid_of "$(S owner-pgpass)")" == 10006 && "$(uid_of "$C/db/secrets")" == 0 ]]'
  check "the rewritten .env and .env.pre-db-roles stay owned by the operator" \
    '[[ "$(stat -c %u:%g "$C/.env")" == 1000:1000 && "$(stat -c %u:%g "$C/.env.pre-db-roles")" == 1000:1000 ]]'
fi
expected="$(sed "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$MARK/" "$C/orig.env")"
got_head="$(sed '$d' "$C/.env")"
check ".env differs only in the marker and one appended line" '[[ "$got_head" == "$expected" ]]'
check "the appended line is a 64-hex POSTGRES_APP_PASSWORD" \
  '[[ "$(tail -n1 "$C/.env")" =~ ^POSTGRES_APP_PASSWORD=[0-9a-f]{64}$ ]]'
check ".env stays 0600" '[[ "$(mode "$C/.env")" == 600 ]]'
check "no staging file remains" '[[ -z "$(find "$C" -name "*.new.*" -o -name ".owner-*")" ]]'
check "the log names no value" '[[ "$out" != *"$OLD"* && "$out" != *"$(tail -n1 "$C/.env" | cut -d= -f2)"* ]]'
check "operator check passes after init-secrets" 'selfhost_db_roles_require "$C/.env" 2>/dev/null'

before="$(sha "$C/.env" "$C/.env.pre-db-roles" "$C/db/secrets/"*)"
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "a second run succeeds and changes nothing" '[[ $rc == 0 && "$(sha "$C/.env" "$C/.env.pre-db-roles" "$C/db/secrets/"*)" == "$before" ]]'

# A wrong mode is fixed on a re-run; content is kept.
chmod 0644 "$(S owner-pgpass)"; chmod 0755 "$C/db/secrets"
if [[ "$ROOT_RUN" == yes ]]; then chown 0:0 "$(S owner-password)"; fi
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "a re-run fixes a wrong file and directory mode" \
  '[[ $rc == 0 && "$(mode "$(S owner-pgpass)")" == 400 && "$(mode "$C/db/secrets")" == 700 ]] && [[ "$(sha "$C/.env" "$C/.env.pre-db-roles" "$C/db/secrets/"*)" == "$before" ]]'
if [[ "$ROOT_RUN" == yes ]]; then
  check "a re-run fixes a wrong owner" '[[ "$(uid_of "$(S owner-password)")" == 70 ]]'
fi

# A crash after the secret files and before the .env rename is completed next run.
new_case crash
cp -p "$C/.env" "$C/orig.env"
_dbroles_mv() { if [[ "$2" == */.env ]]; then return 1; fi; mv -fT -- "$@"; }
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "an interrupted rename fails" '[[ $rc != 0 ]] && cmp -s "$C/orig.env" "$C/.env"'
check "the interrupted run left no staged .env" '[[ -z "$(find "$C" -name "*.new.*")" ]]'
_dbroles_mv() { mv -fT -- "$@"; }
out="$(selfhost_db_roles_require "$C/.env" 2>&1)"; rc=$?
check "up refuses the half-done state with the init-secrets line" '[[ $rc != 0 && "$out" == *"$INIT_LINE"* ]]'
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "the next run completes it" '[[ $rc == 0 ]] && grep -q "^POSTGRES_APP_PASSWORD=" "$C/.env"'
check ".env.pre-db-roles is never overwritten" 'cmp -s "$C/orig.env" "$C/.env.pre-db-roles"'

refuse() { # NAME EXPECTED-MESSAGE SETUP
  new_case "$1"; cp -p "$C/.env" "$C/orig.env"; eval "$3"
  local out rc want="$2"
  out="$(selfhost_db_roles_init_secrets "$C/.env" 2>&1)"; rc=$?
  check "refuses: $1" '[[ $rc != 0 && "$out" == *"$want"* ]] && ! grep -q "^POSTGRES_APP_PASSWORD=" "$C/.env" 2>/dev/null'
}
refuse conflict "owner-password exists with other content" \
  'mksec; printf other >"$C/db/secrets/owner-password"'
refuse symlink "is a symlink" 'mv "$C/.env" "$C/real.env"; ln -s real.env "$C/.env"'
refuse group-readable "readable by group or others" 'chmod 0640 "$C/.env"'
refuse writable-dir "writable by other users" 'chmod 0777 "$C"'
refuse missing "exactly once" 'printf "DOMAIN=t.test\n" >"$C/.env"'
refuse duplicated "exactly once" 'printf "%s=a\n%s=b\n" POSTGRES_PASSWORD POSTGRES_PASSWORD >"$C/.env"'
refuse export-form "export form" 'printf "export %s=a\n" POSTGRES_PASSWORD >"$C/.env"'
refuse secret-symlink "not a regular file" \
  'mksec; ln -s "$C/orig.env" "$C/db/secrets/owner-password"'
refuse secret-hardlink "other hard links" \
  'mksec; printf %s "$OLD" >"$C/x"; ln "$C/x" "$C/db/secrets/owner-password"'
refuse dir-symlink "is a symlink" 'mkdir -p "$C/elsewhere" "$C/db"; ln -s "$C/elsewhere" "$C/db/secrets"'
refuse pre-symlink "not a regular file" 'ln -s "$C/orig.env" "$C/.env.pre-db-roles"'

# --- init-secrets: a fresh install (marker and runtime password present) ---
new_case fresh fresh
cp -p "$C/.env" "$C/orig.env"
out="$(selfhost_db_roles_init_secrets "$C/.env" 2>&1)"; rc=$?
owner="$(cat "$(S owner-password)" 2>/dev/null)"
check "fresh: init-secrets succeeds and leaves .env byte-identical" '[[ $rc == 0 ]] && cmp -s "$C/orig.env" "$C/.env"'
check "fresh: the owner password is a new 64-hex value, not the runtime password" \
  '[[ "$owner" =~ ^[0-9a-f]{64}$ && "$owner" != "$(printf "b%.0s" {1..64})" ]]'
check "fresh: owner-pgpass carries the same owner password" \
  '[[ "$(cat "$(S owner-pgpass)")" == "postgres:5432:concord:concord:$owner" ]]'
check "fresh: no .env.pre-db-roles" '[[ ! -e "$C/.env.pre-db-roles" ]]'
check "fresh: the log names no value" '[[ "$out" != *"$owner"* ]]'
before="$(sha "$C/.env" "$C/db/secrets/"*)"
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "fresh: a second run keeps the existing owner password" '[[ $rc == 0 && "$(sha "$C/.env" "$C/db/secrets/"*)" == "$before" ]]'
rm -f "$(S owner-pgpass)"
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "fresh: a missing owner-pgpass is rewritten from owner-password" '[[ $rc == 0 && "$(sha "$C/.env" "$C/db/secrets/"*)" == "$before" ]]'

new_case fresh-noapp fresh
sed -i '/^POSTGRES_APP_PASSWORD=/d' "$C/.env"
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
check "fresh: a missing POSTGRES_APP_PASSWORD is generated" \
  '[[ $rc == 0 && "$(grep -c "^POSTGRES_APP_PASSWORD=" "$C/.env")" == 1 ]] && grep -Eq "^POSTGRES_APP_PASSWORD=[0-9a-f]{64}$" "$C/.env"'

new_case pgpass-only fresh
mksec; printf 'x' >"$C/db/secrets/owner-pgpass"
out="$(selfhost_db_roles_init_secrets "$C/.env" 2>&1)"; rc=$?
check "fresh: owner-pgpass without owner-password is refused" '[[ $rc != 0 && "$out" == *"owner-pgpass exists without owner-password"* ]]'

new_case mixed fresh
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$OLD/" "$C/.env"
out="$(selfhost_db_roles_init_secrets "$C/.env" 2>&1)"; rc=$?
check "a real owner password beside POSTGRES_APP_PASSWORD is refused" \
  '[[ $rc != 0 && "$out" == *"not the marker"* && ! -e "$C/db/secrets/owner-password" ]]'

# --- no password on any argument vector --------------------------------
new_case argv
SHIM="$WORK/shim"; mkdir -p "$SHIM"; ARGV_LOG="$WORK/argv.log"; : >"$ARGV_LOG"
for tool in awk cat chmod chown cp grep ln mkdir mktemp mv openssl rm sed stat touch; do
  real="$(command -v "$tool")" || continue
  printf '#!/bin/sh\nprintf "%%s\\n" "%s $*" >>"%s"\nexec "%s" "$@"\n' "$tool" "$ARGV_LOG" "$real" >"$SHIM/$tool"
  chmod 0755 "$SHIM/$tool"
done
PATH="$SHIM:$PATH" selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; rc=$?
app="$(sed -n 's/^POSTGRES_APP_PASSWORD=//p' "$C/.env")"
check "init-secrets puts no password on any argument vector" \
  '[[ $rc == 0 && -s "$ARGV_LOG" && -n "$app" ]] && ! grep -q -e "$OLD" -e "$app" "$ARGV_LOG"'

# --- the subcommand: root only, fixed usage -------------------------------
new_case cli
if [[ "$ROOT_RUN" == no ]]; then
  out="$(SELFHOST_DB_ROLES_ENV_FILE="$C/.env" bash "$DEPLOY/selfhost-db-roles.sh" init-secrets 2>&1)"; rc=$?
  check "init-secrets refuses a non-root caller, prints the sudo line and writes nothing" \
    '[[ $rc == 1 && "$out" == *"must be run as root"* && "$out" == *"$INIT_LINE"* && ! -e "$C/db" ]] && ! grep -q "^POSTGRES_APP_PASSWORD=" "$C/.env"'
else
  out="$(SELFHOST_DB_ROLES_ENV_FILE="$C/.env" bash "$DEPLOY/selfhost-db-roles.sh" init-secrets 2>&1)"; rc=$?
  check "init-secrets as root writes the files and the runtime password" \
    '[[ $rc == 0 && -s "$C/db/secrets/owner-password" ]] && grep -q "^POSTGRES_APP_PASSWORD=" "$C/.env"'
fi
out="$(bash "$DEPLOY/selfhost-db-roles.sh" init-secrets extra 2>&1)"; rc=$?
check "init-secrets takes no other argument" '[[ $rc == 1 && "$out" == *"usage: selfhost-db-roles.sh init-secrets"* ]]'
out="$(bash "$DEPLOY/selfhost-db-roles.sh" 2>&1)"; rc=$?
check "the script has no other subcommand" '[[ $rc == 1 && "$out" == *usage* ]]'

# --- the operator check `up` runs ----------------------------------------
req() { out="$(selfhost_db_roles_require "$C/.env" 2>&1)"; rc=$?; }
new_case req-pre
req
check "up: a pre-upgrade .env is refused with the init-secrets line" '[[ $rc != 0 && "$out" == *"$INIT_LINE"* ]]'
new_case req-fresh fresh
req
check "up: a fresh .env without the secrets directory is refused with the line" '[[ $rc != 0 && "$out" == *"$INIT_LINE"* ]]'
mksec; req
check "up: missing secret files are refused with the line" '[[ $rc != 0 && "$out" == *"$INIT_LINE"* ]]'
selfhost_db_roles_init_secrets "$C/.env" 2>/dev/null; req
check "up: a prepared install passes" '[[ $rc == 0 && -z "$out" ]]'
if [[ "$ROOT_RUN" == no ]]; then
  chmod 0000 "$C/db/secrets"; req; chmod 0700 "$C/db/secrets"
  check "up: a root-only secrets directory the operator cannot search passes" '[[ $rc == 0 ]]'
fi
sed -i 's/^POSTGRES_APP_PASSWORD=.*/POSTGRES_APP_PASSWORD=short/' "$C/.env"; req
check "up: a malformed POSTGRES_APP_PASSWORD is refused" '[[ $rc != 0 && "$out" == *"malformed"* ]]'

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
    *" ps --status running --services "*) [[ -n "${RUNNING:-}" ]] && printf '%s\n' "$RUNNING"; return 0 ;;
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

# --- rollback to the release before 000229 ---------------------------------
new_case rb
selfhost_db_roles_init_secrets "$C/.env" >/dev/null 2>&1
: >"$LOG"; RUNNING=""; PSQL_RC=0
out="$(selfhost_db_roles_rollback "$C/.env" 2>&1)"; rc=$?
order="$(grep '^ARGV' "$LOG" | sed -E 's/.*(ps --status|up --detach postgres|pg_isready|psql|stop postgres).*/\1/' | tr '\n' ' ')"
check "rollback: list, postgres up, pg_isready, SQL, stop, in order" \
  '[[ $rc == 0 && "$order" == "ps --status up --detach postgres pg_isready psql stop postgres " ]]'
check "rollback: .env is the pre-update copy again" 'cmp -s "$C/.env" "$C/.env.pre-db-roles"'
sql="$(grep -A40 '^STDIN' "$LOG")"
check "rollback: one transaction empties public and drops the three runtime roles" \
  '[[ "$sql" == *"BEGIN;"*"DROP SCHEMA public CASCADE;"*"concord_app_"*"concord_admin_rt_"*"concord_rt_"*"DROP ROLE"*"COMMIT;"* ]]'
check "rollback: the secret files stay for a later update" '[[ -f "$(S owner-password)" && -f "$(S owner-pgpass)" ]]'
printf 'X=1\n' >"$C/.env"; : >"$LOG"; RUNNING=$'postgres\ncontrol-plane'
out="$(selfhost_db_roles_rollback "$C/.env" 2>&1)"; rc=$?
check "rollback: a running stack is refused before postgres starts" \
  '[[ $rc != 0 && "$out" == *"stop the stack"* ]] && ! grep -q "up --detach" "$LOG" && [[ "$(cat "$C/.env")" == X=1 ]]'
: >"$LOG"; RUNNING=""; PSQL_RC=3
out="$(selfhost_db_roles_rollback "$C/.env" 2>&1)"; rc=$?
check "rollback: failed SQL leaves .env alone" '[[ $rc != 0 && "$(cat "$C/.env")" == X=1 ]]'
PSQL_RC=0; new_case rbnone; : >"$LOG"
out="$(selfhost_db_roles_rollback "$C/.env" 2>&1)"; rc=$?
check "rollback: no .env.pre-db-roles refuses before any compose call" '[[ $rc != 0 && ! -s "$LOG" ]]'

echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
