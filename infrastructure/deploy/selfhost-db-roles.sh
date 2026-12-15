#!/usr/bin/env bash
# Self-host control-plane database roles (#220). Sourced by concord-ctl.sh,
# concord-selfhost and install-selfhost.sh, where it defines functions only.
# Run directly, it has one root-only subcommand:
#
#   sudo infrastructure/deploy/selfhost-db-roles.sh init-secrets
#
# The installer and `concord-selfhost up` run as the operator, who cannot
# create files owned by the postgres (70) or control-plane (10006) uids. So
# root prepares the owner secret files once, and `up` refuses until it has.
#
#   selfhost_db_roles_init_secrets ENV_FILE                  (root)
#       Creates ${CONCORD_DB_DIR:-/etc/concord-db}/secrets (0700, root) with
#       owner-password (0400, uid 70) and owner-pgpass (0400, uid 10006).
#       Fresh install (POSTGRES_PASSWORD is the marker): the owner password is
#       a new CSPRNG value. Existing install (POSTGRES_PASSWORD holds the real
#       owner password, no POSTGRES_APP_PASSWORD): the one-time back-fill. It
#       keeps a byte-identical .env.pre-db-roles (0600, never overwritten),
#       writes the files from that password and rewrites ENV_FILE with the
#       marker. Either way a missing POSTGRES_APP_PASSWORD gets a new CSPRNG
#       value. Files go before ENV_FILE, so an interrupted run is completed by
#       the next one. Existing files are kept: a wrong mode or owner is fixed,
#       other content, a symlink or a hard link is refused. No password is
#       printed or passed as an argument.
#
#   selfhost_db_roles_assert_fresh                           (installer)
#       Refuses when the secrets directory already exists.
#
#   selfhost_db_roles_require ENV_FILE                       (operator)
#       `up` calls this before it starts anything. It refuses, printing the
#       init-secrets line, until ENV_FILE holds the marker and one
#       POSTGRES_APP_PASSWORD and the secret files exist.
#
#   selfhost_cp_migrate_and_ensure ENV_FILE
#       No-op unless ACTIVITY_HISTORY_CONTRACT_MODE=selfhost. Waits for
#       postgres, runs control-plane-migrate (`migrations apply` as the owner),
#       then gives the runtime login role LOGIN and the SCRAM verifier of
#       POSTGRES_APP_PASSWORD when the stored one differs. SQL goes on stdin;
#       no password or verifier is ever an argument. Logs name variables only.
#
# It also holds the environment-file writer rules that install-selfhost.sh
# shares with init-secrets (selfhost_env_*). Callers set COMPOSE_CMD
# (word-split, as in concord-ctl.sh).

SELFHOST_DB_ROLES_MARKER="owner-password-in-secret-file"
# database.RuntimeRoleNames("concord"): the runtime login role of the self-host database.
SELFHOST_DB_ROLES_APP_ROLE="concord_app_7a039460d488c46aab1a70265bf960d0"
SELFHOST_DB_ROLES_POSTGRES_UID=70
SELFHOST_DB_ROLES_CP_UID=10006
SELFHOST_DB_ROLES_READY_TRIES="${SELFHOST_DB_ROLES_READY_TRIES:-60}"
SELFHOST_DB_ROLES_DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SELFHOST_DB_ROLES_VERIFIER="${SELFHOST_DB_ROLES_VERIFIER:-$SELFHOST_DB_ROLES_DEPLOY_DIR/selfhost-scram-verifier.py}"

# ── Environment-file writer rules (shared with install-selfhost.sh) ─────────
#
#   selfhost_env_stage DEST
#       Creates an empty 0600 staging file beside DEST (umask 077 and mktemp,
#       so nothing else can open it first) and prints its path. Inside a Git
#       work tree DEST and the staging file must both be gitignored.
#   selfhost_env_publish_new STAGED DEST
#       Publishes STAGED as DEST without replacement (ln -T refuses an
#       existing file, symlink or directory), then removes STAGED.
#   selfhost_env_replace STAGED DEST
#       Replaces the regular file DEST with STAGED by one rename. Run as root,
#       STAGED first takes DEST's owner and group, so the operator keeps
#       owning the file.
#   selfhost_env_ignored PATH
#       Inside a Git work tree, PATH must be gitignored.
# Messages are fixed text prefixed with SELFHOST_ENV_WRITER and name no value.

_selfhost_env_refuse() { printf '%s: %s\n' "${SELFHOST_ENV_WRITER:-installer}" "$1" >&2; return 1; }

selfhost_env_ignored() {
  local dir="${1%/*}"
  [[ "$dir" != "$1" ]] || dir=.
  if git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
      && ! git -C "$dir" check-ignore -q -- "$1"; then
    return 1
  fi
}

selfhost_env_stage() {
  local dest="$1" staged
  selfhost_env_ignored "$dest" \
    || { _selfhost_env_refuse 'environment destination is not gitignored'; return 1; }
  staged="$(umask 077; mktemp "${dest}.new.XXXXXX.env")" || return 1
  if ! selfhost_env_ignored "$staged"; then
    rm -f -- "$staged"
    _selfhost_env_refuse 'environment staging is not gitignored'; return 1
  fi
  if ! chmod 600 "$staged"; then rm -f -- "$staged"; return 1; fi
  printf '%s\n' "$staged"
}

selfhost_env_publish_new() {
  if ! ln -T -- "$1" "$2" 2>/dev/null; then
    _selfhost_env_refuse 'environment publication refused'; return 1
  fi
  rm -f -- "$1"
}

selfhost_env_replace() {
  local staged="$1" dest="$2" owner
  [[ -f "$dest" && ! -L "$dest" ]] || { _selfhost_env_refuse 'environment replacement refused'; return 1; }
  if [[ "$(id -u)" == 0 ]]; then
    owner="$(stat -c '%u:%g' -- "$dest")" && chown -- "$owner" "$staged" || return 1
  fi
  chmod 600 "$staged" && _dbroles_mv "$staged" "$dest"
}

# ── Database roles ────────────────────────────────────────────────────────

_dbroles_fail() { printf 'selfhost-db-roles: %s\n' "$1" >&2; return 1; }
_dbroles_log() { printf 'selfhost-db-roles: %s\n' "$1" >&2; }
# Seams the tests replace.
_dbroles_mv() { mv -fT -- "$@"; }
_dbroles_chown() { if [[ "$(id -u)" == 0 ]]; then chown -- "$@"; fi; }
_dbroles_gen_secret() { openssl rand -hex 32; }
_dbroles_compose() { $COMPOSE_CMD "$@"; }  # word-split on purpose

_dbroles_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
_dbroles_stat() { stat -c '%u %a %h' -- "$1" 2>/dev/null || stat -f '%u %Lp %l' -- "$1"; }
_dbroles_secrets_dir() { printf '%s/secrets' "${CONCORD_DB_DIR:-/etc/concord-db}"; }

# selfhost_db_roles_init_cmd — the exact root command `up` and the installer print.
selfhost_db_roles_init_cmd() {
  printf 'sudo %q init-secrets\n' "$SELFHOST_DB_ROLES_DEPLOY_DIR/selfhost-db-roles.sh"
}

_dbroles_need_init() {
  _dbroles_log "$1"
  printf '  Prepare the database secrets once as root (safe to re-run), then re-run up:\n    %s\n' \
    "$(selfhost_db_roles_init_cmd)" >&2
  return 1
}

# _dbroles_one NAME ENV — the value of the single canonical NAME= line, or
# nothing when there is none. Refuses an `export` or indented form and a
# duplicate, so no second assignment Compose could read sits beside it.
_dbroles_one() {
  local name="$1" env="$2"
  if grep -Eq "^([[:space:]]*export[[:space:]]+|[[:space:]]+)${name}[[:space:]]*=|^${name}[[:space:]]+=" "$env"; then
    _dbroles_fail "$name is in export form or another non-canonical form"; return 1
  fi
  [[ "$(grep -c "^${name}=" "$env")" -le 1 ]] || { _dbroles_fail "$name must appear exactly once"; return 1; }
  sed -n "s/^${name}=//p" "$env"
}

# _dbroles_check_env ENV — ENV is a regular 0600-or-tighter file in a
# directory only its owner or root can change.
_dbroles_check_env() {
  local env="$1" dir mode uid parent_uid parent_mode
  [[ ! -L "$env" ]] || { _dbroles_fail ".env is a symlink"; return 1; }
  [[ -f "$env" ]] || { _dbroles_fail ".env is not a regular file"; return 1; }
  mode="$(_dbroles_mode "$env")" || { _dbroles_fail "cannot read the .env mode"; return 1; }
  (( (8#${mode} & 8#077) == 0 )) || { _dbroles_fail ".env is readable by group or others"; return 1; }
  dir="$(cd -P -- "$(dirname -- "$env")" && pwd)" || return 1
  read -r uid _ _ < <(_dbroles_stat "$env")
  read -r parent_uid parent_mode _ < <(_dbroles_stat "$dir")
  if [[ "$parent_uid" != 0 && "$parent_uid" != "$uid" ]] || (( (8#${parent_mode} & 8#022) != 0 )); then
    _dbroles_fail "the .env directory is writable by other users"; return 1
  fi
}

# _dbroles_prepare_dir — the secrets directory, 0700 and root-owned under a
# root-owned 0755 parent. A wrong mode is fixed; a symlink or another owner
# is refused. Outside root (tests) the owner checks use the current uid.
_dbroles_prepare_dir() {
  local base="${CONCORD_DB_DIR:-/etc/concord-db}" dir me uid mode d
  dir="$(_dbroles_secrets_dir)"; me="$(id -u)"
  for d in "$base" "$dir"; do
    if [[ -L "$d" ]]; then _dbroles_fail "${d} is a symlink"; return 1; fi
    if [[ ! -e "$d" ]]; then
      if [[ "$d" == "$dir" ]]; then mkdir -m 0700 -- "$d"; else mkdir -m 0755 -- "$d"; fi \
        || { _dbroles_fail "could not create ${d}"; return 1; }
    fi
    [[ -d "$d" ]] || { _dbroles_fail "${d} is not a directory"; return 1; }
    read -r uid mode _ < <(_dbroles_stat "$d")
    [[ "$uid" == "$me" ]] || { _dbroles_fail "${d} is owned by uid ${uid}"; return 1; }
    if [[ "$d" == "$dir" && "$mode" != 700 ]]; then
      chmod 0700 -- "$d" || { _dbroles_fail "could not set the mode of ${d}"; return 1; }
    elif [[ "$d" == "$base" ]] && (( (8#${mode} & 8#022) != 0 )); then
      _dbroles_fail "${d} is writable by other users"; return 1
    fi
  done
}

# _dbroles_secret FILE UID CONTENT — CONTENT in FILE at 0400, owned by UID,
# staged and renamed. An existing FILE must already hold CONTENT; its mode
# and owner are then corrected. A symlink, non-regular file or hard link is
# refused.
_dbroles_secret() {
  local file="$1" uid="$2" content="$3" stage owner mode links
  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" ]] || { _dbroles_fail "${file##*/} is not a regular file"; return 1; }
    read -r owner mode links < <(_dbroles_stat "$file")
    [[ "$links" == 1 ]] || { _dbroles_fail "${file##*/} has other hard links"; return 1; }
    [[ "$(cat -- "$file"; printf x)" == "${content}x" ]] \
      || { _dbroles_fail "${file##*/} exists with other content"; return 1; }
    if [[ "$mode" != 400 ]]; then chmod 0400 -- "$file" || return 1; fi
    if [[ "$(id -u)" == 0 && "$owner" != "$uid" ]]; then _dbroles_chown "$uid:$uid" "$file" || return 1; fi
    return 0
  fi
  stage="$(umask 077; mktemp "${file%/*}/.${file##*/}.XXXXXX")" || return 1
  # printf is a builtin: CONTENT never reaches an argument vector.
  if printf '%s' "$content" >"$stage" && chmod 0400 "$stage" \
      && _dbroles_chown "$uid:$uid" "$stage" && _dbroles_mv "$stage" "$file"; then
    return 0
  fi
  rm -f -- "$stage"
  _dbroles_fail "could not write ${file##*/}"
}

# _dbroles_keep_pre ENV — the byte-identical, never overwritten copy of the
# pre-upgrade ENV, published without replacement like the installer's .env.
_dbroles_keep_pre() {
  local env="$1" pre stage
  pre="${env%/*}/.env.pre-db-roles"
  [[ "$pre" != "$env" ]] || pre="./.env.pre-db-roles"
  if [[ -e "$pre" || -L "$pre" ]]; then
    [[ -f "$pre" && ! -L "$pre" ]] || { _dbroles_fail ".env.pre-db-roles is not a regular file"; return 1; }
    return 0
  fi
  selfhost_env_ignored "$pre" || { _dbroles_fail ".env.pre-db-roles is not gitignored"; return 1; }
  stage="$(SELFHOST_ENV_WRITER=selfhost-db-roles selfhost_env_stage "$env")" || return 1
  if cat -- "$env" >"$stage" && touch -r "$env" -- "$stage" \
      && { [[ "$(id -u)" != 0 ]] || chown -- "$(stat -c '%u:%g' -- "$env")" "$stage"; } \
      && ln -T -- "$stage" "$pre" 2>/dev/null; then
    rm -f -- "$stage"; return 0
  fi
  rm -f -- "$stage"
  _dbroles_fail "could not keep .env.pre-db-roles"
}

selfhost_db_roles_init_secrets() {
  local env="$1" dir pw app owner pgpass_pw stage
  [[ -n "$env" ]] || { _dbroles_fail "usage: selfhost_db_roles_init_secrets ENV_FILE"; return 1; }
  _dbroles_check_env "$env" || return 1
  pw="$(_dbroles_one POSTGRES_PASSWORD "$env")" || return 1
  [[ -n "$pw" ]] || { _dbroles_fail "POSTGRES_PASSWORD must appear exactly once"; return 1; }
  app="$(_dbroles_one POSTGRES_APP_PASSWORD "$env")" || return 1
  if grep -q '^POSTGRES_APP_PASSWORD=' "$env" && [[ ! "$app" =~ ^[0-9a-f]{64}$ ]]; then
    _dbroles_fail "POSTGRES_APP_PASSWORD is malformed"; return 1
  fi
  if [[ -n "$app" && "$pw" != "$SELFHOST_DB_ROLES_MARKER" ]]; then
    _dbroles_fail "POSTGRES_APP_PASSWORD is set but POSTGRES_PASSWORD is not the marker"; return 1
  fi
  _dbroles_prepare_dir || return 1
  dir="$(_dbroles_secrets_dir)"

  if [[ "$pw" == "$SELFHOST_DB_ROLES_MARKER" ]]; then
    if [[ -e "$dir/owner-password" || -L "$dir/owner-password" ]]; then
      [[ -f "$dir/owner-password" && ! -L "$dir/owner-password" && -s "$dir/owner-password" ]] \
        || { _dbroles_fail "owner-password is not a usable regular file"; return 1; }
      owner="$(cat -- "$dir/owner-password")" || return 1
    else
      [[ ! -e "$dir/owner-pgpass" && ! -L "$dir/owner-pgpass" ]] \
        || { _dbroles_fail "owner-pgpass exists without owner-password"; return 1; }
      owner="$(_dbroles_gen_secret)"
      [[ "$owner" =~ ^[0-9a-f]{64}$ ]] || { _dbroles_fail "could not generate the owner password"; return 1; }
    fi
  else
    owner="$pw"
    _dbroles_keep_pre "$env" || return 1
  fi

  pgpass_pw="$(printf '%s' "$owner" | sed 's/\\/\\\\/g; s/:/\\:/g')"
  _dbroles_secret "$dir/owner-password" "$SELFHOST_DB_ROLES_POSTGRES_UID" "$owner" || return 1
  _dbroles_secret "$dir/owner-pgpass" "$SELFHOST_DB_ROLES_CP_UID" \
    "postgres:5432:concord:concord:${pgpass_pw}"$'\n' || return 1

  if [[ "$pw" == "$SELFHOST_DB_ROLES_MARKER" && -n "$app" ]]; then
    _dbroles_log "owner-password and owner-pgpass ready; the environment file is unchanged"
    return 0
  fi
  if [[ -z "$app" ]]; then
    app="$(_dbroles_gen_secret)"
    [[ "$app" =~ ^[0-9a-f]{64}$ ]] || { _dbroles_fail "could not generate POSTGRES_APP_PASSWORD"; return 1; }
  fi
  stage="$(SELFHOST_ENV_WRITER=selfhost-db-roles selfhost_env_stage "$env")" || return 1
  if awk -v m="$SELFHOST_DB_ROLES_MARKER" '/^POSTGRES_PASSWORD=/{print "POSTGRES_PASSWORD=" m; next} {print}' \
        "$env" >"$stage" \
      && { grep -q '^POSTGRES_APP_PASSWORD=' "$stage" || printf 'POSTGRES_APP_PASSWORD=%s\n' "$app" >>"$stage"; } \
      && SELFHOST_ENV_WRITER=selfhost-db-roles selfhost_env_replace "$stage" "$env"; then
    _dbroles_log "owner-password and owner-pgpass ready; POSTGRES_PASSWORD is the marker; POSTGRES_APP_PASSWORD set"
    return 0
  fi
  rm -f -- "$stage"
  _dbroles_fail "could not rewrite .env"
}

selfhost_db_roles_require() {
  local env="$1" dir pw app f
  [[ -f "$env" && ! -L "$env" ]] || { _dbroles_fail ".env is missing or not a regular file"; return 1; }
  pw="$(_dbroles_one POSTGRES_PASSWORD "$env")" || return 1
  app="$(_dbroles_one POSTGRES_APP_PASSWORD "$env")" || return 1
  if [[ -z "$app" || "$pw" != "$SELFHOST_DB_ROLES_MARKER" ]]; then
    [[ -z "$app" ]] || { _dbroles_fail "POSTGRES_APP_PASSWORD is set but POSTGRES_PASSWORD is not the marker"; return 1; }
    _dbroles_need_init "the database owner password has not been moved to its secret files"; return 1
  fi
  [[ "$app" =~ ^[0-9a-f]{64}$ ]] || { _dbroles_fail "POSTGRES_APP_PASSWORD is malformed"; return 1; }
  dir="$(_dbroles_secrets_dir)"
  [[ -d "$dir" && ! -L "$dir" ]] || { _dbroles_need_init "the database secret files are missing"; return 1; }
  # The directory is root-only on a prepared host, so the operator sees the
  # files only as root or in tests; Docker refuses a missing secret file.
  if [[ -x "$dir" ]]; then
    for f in owner-password owner-pgpass; do
      [[ -f "$dir/$f" && ! -L "$dir/$f" && -s "$dir/$f" ]] \
        || { _dbroles_need_init "the database secret files are missing"; return 1; }
    done
  fi
}

# selfhost_db_roles_assert_fresh — the installer's fresh-host check: an
# existing secrets directory (or a symlink there) is an earlier install.
selfhost_db_roles_assert_fresh() {
  local dir
  dir="$(_dbroles_secrets_dir)"
  if [[ -e "$dir" || -L "$dir" ]]; then
    printf '%s\n' 'installer: existing database secrets directory refused' >&2
    return 1
  fi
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

# selfhost_db_roles_rollback ENV_FILE — prepare a database that 000229-000230
# reached for the release before them. A pg_restore --clean cannot drop keys
# that newer tables reference, and 000229 refuses to adopt runtime roles it
# did not record, so this empties the public schema, restores PostgreSQL's
# default public, temporary and large-object grants, drops the three runtime
# roles and puts .env.pre-db-roles back as ENV_FILE. The secret files stay, so
# a later update reuses them. The caller has stopped every other service.
selfhost_db_roles_rollback() {
  local env="$1" pre="${1%/*}/.env.pre-db-roles" i running
  [[ -f "$pre" && ! -L "$pre" ]] || { _dbroles_fail "no $pre to roll back to"; return 1; }
  running="$(_dbroles_compose ps --status running --services)" \
    || { _dbroles_fail "cannot list running services"; return 1; }
  if [[ -n "$running" ]] && grep -qvx postgres <<<"$running"; then
    _dbroles_fail "stop the stack before rollback (concord-selfhost down)"
    return 1
  fi
  _dbroles_compose up --detach postgres || { _dbroles_fail "postgres did not start"; return 1; }
  for ((i = 0; i < SELFHOST_DB_ROLES_READY_TRIES; i++)); do
    _dbroles_compose exec -T postgres pg_isready -U concord -d concord >/dev/null 2>&1 && break
    sleep 1
  done
  (( i < SELFHOST_DB_ROLES_READY_TRIES )) || { _dbroles_fail "postgres is not ready"; return 1; }
  _dbroles_compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -q >/dev/null <<'SQL' \
    || { _dbroles_fail "rollback SQL failed; nothing was changed"; return 1; }
BEGIN;
DROP SCHEMA public CASCADE;
CREATE SCHEMA public AUTHORIZATION pg_database_owner;
GRANT USAGE ON SCHEMA public TO PUBLIC;
GRANT EXECUTE ON FUNCTION pg_catalog.lo_creat(integer), pg_catalog.lo_create(oid),
    pg_catalog.lo_from_bytea(oid, bytea) TO PUBLIC;
DO $$
DECLARE r text;
BEGIN
    EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO PUBLIC', current_database());
    FOREACH r IN ARRAY ARRAY['concord_app_', 'concord_admin_rt_', 'concord_rt_'] LOOP
        r := r || left(encode(sha256(convert_to(current_database(), 'UTF8')), 'hex'), 32);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('DROP OWNED BY %I', r);
            EXECUTE format('DROP ROLE %I', r);
        END IF;
    END LOOP;
END $$;
COMMIT;
SQL
  _dbroles_compose stop postgres || { _dbroles_fail "cannot stop postgres"; return 1; }
  cp -p -- "$pre" "$env" || { _dbroles_fail "cannot copy $pre to $env"; return 1; }
  _dbroles_log "database emptied and .env restored from .env.pre-db-roles"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  if [[ "${1:-}" != init-secrets || $# -ne 1 ]]; then
    _dbroles_log "usage: selfhost-db-roles.sh init-secrets"
    exit 1
  fi
  if [[ $EUID -ne 0 ]]; then
    _dbroles_log "init-secrets must be run as root (use sudo):"
    printf '    %s\n' "$(selfhost_db_roles_init_cmd)" >&2
    exit 1
  fi
  umask 077
  selfhost_db_roles_init_secrets "${SELFHOST_DB_ROLES_ENV_FILE:-$(cd "$SELFHOST_DB_ROLES_DEPLOY_DIR/../.." && pwd)/.env}"
fi
