#!/usr/bin/env bash
# Self-host control-plane database roles (#220). Sourced by concord-ctl.sh and
# concord-selfhost; defines functions only.
#
#   selfhost_db_roles_backfill ENV_FILE
#       One-time move of the owner password out of .env. When ENV_FILE has no
#       POSTGRES_APP_PASSWORD line it keeps a byte-identical copy as
#       .env.pre-db-roles (0600, never overwritten), writes the owner password
#       to ${CONCORD_DB_DIR}/secrets/owner-password (0400, uid 70) and
#       owner-pgpass (0400, uid 10006), then rewrites ENV_FILE with the marker
#       and one new POSTGRES_APP_PASSWORD line. Re-running is safe: an
#       interrupted run is completed and a finished one changes nothing.
#
#   selfhost_cp_migrate_and_ensure ENV_FILE
#       No-op unless ACTIVITY_HISTORY_CONTRACT_MODE=selfhost. Waits for
#       postgres, runs control-plane-migrate (`migrations apply` as the owner),
#       then gives the runtime login role LOGIN and the SCRAM verifier of
#       POSTGRES_APP_PASSWORD when the stored one differs. SQL goes on stdin;
#       no password or verifier is ever an argument. Logs name variables only.
#
# Callers set COMPOSE_CMD (word-split, as in concord-ctl.sh).

SELFHOST_DB_ROLES_MARKER="owner-password-in-secret-file"
# database.RuntimeRoleNames("concord"): the runtime login role of the self-host database.
SELFHOST_DB_ROLES_APP_ROLE="concord_app_5b0ffbd3218541ee7a1587fcc6de565a"
SELFHOST_DB_ROLES_POSTGRES_UID=70
SELFHOST_DB_ROLES_CP_UID=10006
SELFHOST_DB_ROLES_READY_TRIES="${SELFHOST_DB_ROLES_READY_TRIES:-60}"
SELFHOST_DB_ROLES_VERIFIER="${SELFHOST_DB_ROLES_VERIFIER:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/selfhost-scram-verifier.py}"

_dbroles_fail() { printf 'selfhost-db-roles: %s\n' "$1" >&2; return 1; }
_dbroles_log() { printf 'selfhost-db-roles: %s\n' "$1" >&2; }
# Seams the tests replace.
_dbroles_mv() { mv -f "$@"; }
_dbroles_chown() { if [[ "$(id -u)" == 0 ]]; then chown "$@"; fi; }
_dbroles_gen_secret() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }
_dbroles_compose() { $COMPOSE_CMD "$@"; }  # word-split on purpose

_dbroles_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# _dbroles_owner_password ENV_FILE — the single POSTGRES_PASSWORD value.
_dbroles_owner_password() {
  local env="$1" n value
  if grep -Eq '^[[:space:]]*export[[:space:]]+POSTGRES_PASSWORD=' "$env"; then
    _dbroles_fail "POSTGRES_PASSWORD is in export form"; return 1
  fi
  n="$(grep -c '^POSTGRES_PASSWORD=' "$env")"
  [[ "$n" == 1 ]] || { _dbroles_fail "POSTGRES_PASSWORD must appear exactly once"; return 1; }
  value="$(sed -n 's/^POSTGRES_PASSWORD=//p' "$env")"
  [[ -n "$value" ]] || { _dbroles_fail "POSTGRES_PASSWORD is empty"; return 1; }
  [[ "$value" != "$SELFHOST_DB_ROLES_MARKER" ]] \
    || { _dbroles_fail "POSTGRES_PASSWORD is already the marker but POSTGRES_APP_PASSWORD is missing"; return 1; }
  printf '%s' "$value"
}

# _dbroles_secret FILE UID CONTENT — CONTENT in FILE at 0400, owned by UID,
# staged and renamed. An existing FILE must already hold CONTENT.
_dbroles_secret() {
  local file="$1" uid="$2" content="$3" stage
  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" ]] || { _dbroles_fail "${file##*/} is not a regular file"; return 1; }
    if [[ "$(cat "$file"; printf x)" == "${content}x" ]]; then return 0; fi
    _dbroles_fail "${file##*/} exists with other content"; return 1
  fi
  stage="$(mktemp "${file%/*}/.${file##*/}.XXXXXX")" || return 1
  if printf '%s' "$content" >"$stage" && chmod 0400 "$stage" \
      && _dbroles_chown "$uid:$uid" "$stage" && _dbroles_mv "$stage" "$file"; then
    return 0
  fi
  rm -f "$stage"
  _dbroles_fail "could not write ${file##*/}"
}

selfhost_db_roles_backfill() {
  local env="$1" dir mode owner pgpass_pw stage app
  [[ -n "$env" ]] || { _dbroles_fail "usage: selfhost_db_roles_backfill ENV_FILE"; return 1; }
  [[ ! -L "$env" ]] || { _dbroles_fail ".env is a symlink"; return 1; }
  [[ -f "$env" ]] || { _dbroles_fail ".env is not a regular file"; return 1; }
  grep -q '^POSTGRES_APP_PASSWORD=' "$env" && return 0
  mode="$(_dbroles_mode "$env")" || { _dbroles_fail "cannot read the .env mode"; return 1; }
  (( (8#$mode & 8#077) == 0 )) || { _dbroles_fail ".env is readable by group or others"; return 1; }
  owner="$(_dbroles_owner_password "$env")" || return 1

  if [[ ! -e "${env%/*}/.env.pre-db-roles" ]]; then
    if ! { cp -p "$env" "${env%/*}/.env.pre-db-roles" && chmod 0600 "${env%/*}/.env.pre-db-roles"; }; then
      _dbroles_fail "could not keep .env.pre-db-roles"; return 1
    fi
  fi

  dir="${CONCORD_DB_DIR:-/etc/concord-db}/secrets"
  if ! { mkdir -p "$dir" && chmod 0755 "$dir"; }; then
    _dbroles_fail "could not create the secrets directory"; return 1
  fi
  pgpass_pw="$(printf '%s' "$owner" | sed 's/\\/\\\\/g; s/:/\\:/g')"
  _dbroles_secret "$dir/owner-password" "$SELFHOST_DB_ROLES_POSTGRES_UID" "$owner" || return 1
  _dbroles_secret "$dir/owner-pgpass" "$SELFHOST_DB_ROLES_CP_UID" \
    "postgres:5432:concord:concord:${pgpass_pw}"$'\n' || return 1

  app="$(_dbroles_gen_secret)"
  [[ "$app" =~ ^[0-9a-f]{64}$ ]] || { _dbroles_fail "could not generate POSTGRES_APP_PASSWORD"; return 1; }
  stage="$(mktemp "${env%/*}/.env.db-roles.XXXXXX")" || return 1
  if awk -v m="$SELFHOST_DB_ROLES_MARKER" '/^POSTGRES_PASSWORD=/{print "POSTGRES_PASSWORD=" m; next} {print}' \
        "$env" >"$stage" \
      && printf 'POSTGRES_APP_PASSWORD=%s\n' "$app" >>"$stage" \
      && chmod 0600 "$stage" && _dbroles_mv "$stage" "$env"; then
    _dbroles_log "moved POSTGRES_PASSWORD to owner-password and owner-pgpass; added POSTGRES_APP_PASSWORD"
    return 0
  fi
  rm -f "$stage"
  _dbroles_fail "could not rewrite .env"
}

selfhost_cp_migrate_and_ensure() {
  local env="$1" i app stored canlogin verifier
  [[ "${ACTIVITY_HISTORY_CONTRACT_MODE:-}" == selfhost ]] || return 0
  app="$(sed -n 's/^POSTGRES_APP_PASSWORD=//p' "$env" 2>/dev/null)"
  [[ "$app" =~ ^[0-9a-f]{64}$ ]] || { _dbroles_fail "POSTGRES_APP_PASSWORD is missing or malformed"; return 1; }

  _dbroles_compose up --detach postgres || { _dbroles_fail "postgres did not start"; return 1; }
  for ((i = 0; i < SELFHOST_DB_ROLES_READY_TRIES; i++)); do
    _dbroles_compose exec -T postgres pg_isready -U concord -d concord >/dev/null 2>&1 && break
    sleep 1
  done
  (( i < SELFHOST_DB_ROLES_READY_TRIES )) || { _dbroles_fail "postgres is not ready"; return 1; }

  _dbroles_compose --profile cp-migrate run --rm --no-deps control-plane-migrate \
    || { _dbroles_fail "migrate failed"; return 1; }

  stored="$(printf "SELECT rolcanlogin::text || ' ' || coalesce(rolpassword, '') FROM pg_authid WHERE rolname = '%s';\n" \
      "$SELFHOST_DB_ROLES_APP_ROLE" \
    | _dbroles_compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -At)" \
    || { _dbroles_fail "login ensure failed"; return 1; }
  canlogin="${stored%% *}"
  if [[ "$canlogin" == true ]] \
      && printf '%s\n%s\n' "$app" "${stored#* }" | python3 -I "$SELFHOST_DB_ROLES_VERIFIER" --check >/dev/null 2>&1; then
    _dbroles_log "login unchanged"
    return 0
  fi
  verifier="$(printf '%s' "$app" | python3 -I "$SELFHOST_DB_ROLES_VERIFIER")" \
    || { _dbroles_fail "login ensure failed"; return 1; }
  printf "ALTER ROLE %s LOGIN PASSWORD '%s';\n" "$SELFHOST_DB_ROLES_APP_ROLE" "$verifier" \
    | _dbroles_compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -q >/dev/null \
    || { _dbroles_fail "login ensure failed"; return 1; }
  _dbroles_log "login updated"
}
