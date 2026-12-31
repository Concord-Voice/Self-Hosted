#!/usr/bin/env bash
# Self-host backup and restore (#184). Sourced by concord-selfhost after
# selfhost-storage.sh; relies on its `compose` function and resolved model.
#
# Archive: concord-backup-<UTC>.tar.gz.sealed (0600), a .tar.gz encrypted to the
# operator's public key by selfhost-backup-archive.py (#868), holding
#   manifest.json   schema, release, storage mode, UTC time, sha256 per part
#   postgres.dump   pg_dump --format=custom of the concord database
#   minio.tar       bundled MinIO volume (bundled mode only; BYO S3 is the operator's)
#   env             the root .env
# There is no unencrypted mode: without a confirmed key, backup refuses. Staging
# is encrypted with a key that exists only in this shell, so a killed run leaves
# nothing readable.
# ponytail: MinIO is copied live (crash-consistent, not quiesced); stop the
# stack first if a frozen object store matters more than uptime.

readonly BACKUP_PG_SERVICE=postgres
readonly BACKUP_HELPER_IMAGE=concordvoice-postgres:16-alpine
readonly BACKUP_RESERVE_BYTES=$((1024 * 1024 * 1024))
readonly BACKUP_KEY_DIR="${CONCORD_BACKUP_KEY_DIR_OVERRIDE:-/etc/concord-backup}"
readonly BACKUP_STATE_DIR="${CONCORD_BACKUP_STATE_DIR_OVERRIDE:-/var/lib/concord-backup}"
readonly BACKUP_UNIT_DIR="${CONCORD_BACKUP_UNIT_DIR_OVERRIDE:-/etc/systemd/system}"
unset BACKUP_STAGE_KEY  # an exported one would put ours in every child's environment
readonly ERASURE_RECOVERY_QUARANTINE_NAME='.concord-erasure-recovery-quarantine'

_backup_fail() { printf 'selfhost-backup: %s\n' "$1" >&2; return 1; }
_backup_is_root() { [[ "$(id -u)" == 0 ]]; }  # seam the tests replace
_backup_owner_uid() { stat -c %u -- "$1"; }   # seam the tests replace

_backup_cli() { printf '%s/concord-selfhost' "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}"; }

# _backup_tool COMMAND ARGS... — the archive format, its keys and its expiry.
_backup_tool() {
  python3 -I -B "$(dirname -- "${BASH_SOURCE[0]}")/selfhost-backup-archive.py" "$BACKUP_STATE_DIR" "$BACKUP_KEY_DIR" "$@"
}

# The staging key is only ever in this shell and in pipes: never an argument,
# an exported variable or a file. printf is a builtin.
_backup_new_stage_key() {
  BACKUP_STAGE_KEY="$(openssl rand -hex 32)" && [[ "$BACKUP_STAGE_KEY" =~ ^[0-9a-f]{64}$ ]] \
    || { _backup_fail 'cannot create a staging key'; return 1; }
}
_backup_stage_cipher() {
  openssl enc -aes-256-ctr -pbkdf2 -md sha384 -pass fd:3 "$@" 3< <(printf '%s\n' "$BACKUP_STAGE_KEY")
}

# The erasure journal has no production witness adapter yet, so a local marker
# can only close a deployment. Its absence never proves a restore safe, and
# every legacy capture or opening checks the database directly. The marker has
# two forms: a pending restore, which any verified archive may finish, and a
# permanent quarantine, which this wrapper never clears.
_erasure_recovery_quarantine_path() { printf '%s/%s\n' "$PROJECT_ROOT" "$ERASURE_RECOVERY_QUARANTINE_NAME"; }

_erasure_recovery_quarantine_present() {
  local path
  path="$(_erasure_recovery_quarantine_path)" || return 1
  [[ -e "$path" || -L "$path" ]]
}

# A pending marker names the manifest of the restore that wrote it. Any fully
# verified archive may take it over, because that restore repeats both database
# checks. A scoped observation replaces it with a hard quarantine, which no
# archive can take over.
_erasure_recovery_is_pending() {
  local path="$1" record
  [[ -f "$path" && ! -L "$path" ]] || return 1
  record="$(head -c 128 -- "$path" | tr '\0' '?')" || return 1
  [[ "$record" =~ ^pending-restore\ [[:xdigit:]]{64}$ ]]
}

_erasure_recovery_pending_matches() {
  local path="$1" digest="$2"
  [[ -f "$path" && ! -L "$path" && "$digest" =~ ^[[:xdigit:]]{64}$ ]] &&
    printf 'pending-restore %s\n' "$digest" | cmp -s - "$path"
}

_erasure_recovery_quarantine() {
  local path stage digest="$1" replace=false record='Erasure recovery requires independently sealed verification before startup.'
  path="$(_erasure_recovery_quarantine_path)" || return 1
  if [[ -n "$digest" ]]; then
    [[ "$digest" =~ ^[[:xdigit:]]{64}$ ]] || return 1
    if _erasure_recovery_quarantine_present; then
      _erasure_recovery_is_pending "$path" || { _erasure_recovery_refuse_quarantine; return 1; }
      replace=true
    fi
    record="pending-restore $digest"
  fi
  [[ -n "$digest" ]] || replace=true
  stage="$(umask 077; mktemp "$PROJECT_ROOT/.concord-erasure-recovery-quarantine.XXXXXX")" || {
    _backup_fail 'cannot persist the erasure recovery quarantine'
    return 1
  }
  # Restore runs as root, but the deploy user must read the marker: one it can't
  # read counts as the permanent form. It holds no secret. Create it exclusively
  # (no chmod), so root never follows a link planted at this path.
  if ! rm -f -- "$stage" || ! (umask 022; set -C; printf '%s\n' "$record" >"$stage") ||
      { [[ "$replace" == false ]] && ! ln -T -- "$stage" "$path"; } ||
      { [[ "$replace" == true ]] && ! mv -fT -- "$stage" "$path"; }; then
    rm -f -- "$stage"
    _backup_fail 'cannot persist the erasure recovery quarantine'
    return 1
  fi
  rm -f -- "$stage"
}

_erasure_recovery_clear_quarantine() {
  local path
  path="$(_erasure_recovery_quarantine_path)" || return 1
  _erasure_recovery_pending_matches "$path" "$1" || {
    _backup_fail 'restore marker changed during recovery, keeping applications stopped'
    return 1
  }
  rm -f -- "$path" || {
    _backup_fail 'cannot clear the erasure recovery quarantine after verification'
    return 1
  }
}

_erasure_recovery_refuse_quarantine() {
  _erasure_recovery_quarantine_present || return 0
  if _erasure_recovery_is_pending "$(_erasure_recovery_quarantine_path)"; then
    _backup_fail 'an interrupted restore is pending; run restore again with the same archive or another verified backup of this release'
    return 1
  fi
  _backup_fail 'erasure recovery quarantine is present; do not start or restore this deployment without independently sealed recovery evidence'
  return 1
}

# Admissions start at 273, before the journal or reclaim tables exist.
# Use only fixed predicates for each shipped schema prefix. Empty or
# unexpected probe results never establish a legacy deployment.
_erasure_recovery_live_scope() {
  local relations state predicate
  relations="$(compose exec -T "$BACKUP_PG_SERVICE" psql -X -U concord -d concord -v ON_ERROR_STOP=1 -Atc \
    "SELECT (to_regclass('public.erasure_history_operations') IS NOT NULL)::int::text ||
            (to_regclass('public.erasure_history_item_audience_limits') IS NOT NULL)::int::text ||
            (to_regclass('public.erasure_history_mutations') IS NOT NULL)::int::text ||
            (to_regclass('public.erasure_media_reclaim_states') IS NOT NULL)::int::text")" || {
      _backup_fail 'cannot inspect the erasure history schema'
      return 1
    }
  case "$relations" in
    0000) printf '%s\n' legacy; return 0 ;;
    1000|1100|1110|1111) ;;
    *) _backup_fail 'erasure history schema is incomplete or unknown'; return 1 ;;
  esac
  predicate='EXISTS (SELECT 1 FROM public.erasure_history_operations WHERE admitted_at IS NOT NULL)'
  if [[ "$relations" == 11* ]]; then
    predicate+=' OR EXISTS (SELECT 1 FROM public.erasure_history_item_audience_limits)'
  fi
  if [[ "$relations" == 111* ]]; then
    predicate+=' OR EXISTS (SELECT 1 FROM public.erasure_history_mutations)'
  fi
  if [[ "$relations" == 1111 ]]; then
    predicate+=' OR EXISTS (SELECT 1 FROM public.erasure_media_reclaim_states)'
  fi
  state="$(compose exec -T "$BACKUP_PG_SERVICE" psql -X -U concord -d concord -v ON_ERROR_STOP=1 -Atc \
    "SELECT CASE WHEN $predicate THEN 'scoped' ELSE 'legacy' END")" || {
      _backup_fail 'cannot determine whether the database contains scoped erasure history'
      return 1
    }
  [[ "$state" == legacy || "$state" == scoped ]] || {
    _backup_fail 'erasure history probe returned an invalid result'
    return 1
  }
  printf '%s\n' "$state"
}

_erasure_recovery_require_legacy() {
  local state
  state="$(_erasure_recovery_live_scope)" || return 1
  [[ "$state" == legacy ]] && return 0
  _erasure_recovery_quarantine '' || return 1
  _backup_fail 'scoped erasure history is unsupported without independently sealed recovery evidence; deployment remains closed'
  return 1
}

# In a standalone checkout the deploy owner starts the application. The Host
# Agent must keep that directory root-owned, so only a separate local setting
# may select its startup account. Never read this identity from a backup.
_restore_owner() {
  local dir="${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}" uid name='' home='' configured
  RESTORE_OWNER='' RESTORE_OWNER_HOME='' RESTORE_AGENT=0
  if uid="$(_backup_owner_uid "$dir" 2>/dev/null)" && [[ "$uid" =~ ^[0-9]+$ ]]; then
    if [[ "$uid" == 0 ]]; then
      if configured="$(python3 -I -B "$dir/selfhost-restore-user.py" "$PROJECT_ROOT")"; then
        IFS=: read -r name home <<<"$configured"
        RESTORE_AGENT=1
      fi
    else
      IFS=: read -r name _ _ _ _ home _ < <(getent passwd "$uid") || name=''
    fi
  fi
  if [[ -z "$name" || "$name" == root || -z "$home" ]]; then
    _backup_fail 'restore needs a named deployment user. Run concord-selfhost configure-restore-user USER for a root-owned installation'
    return 1
  fi
  RESTORE_OWNER="$name" RESTORE_OWNER_HOME="$home"
}

_restore_preflight() {
  require_security_log_boundary && require_db_roles_secrets && require_nats_credentials || return 1
  [[ -x "$SCRIPT_DIR/concord-ctl.sh" && -x /usr/bin/flock ]] || {
    _backup_fail 'guarded startup requires concord-ctl.sh and flock'
    return 1
  }
  # shellcheck source=selfhost-proxy.sh
  source "$SCRIPT_DIR/selfhost-proxy.sh" || return 1
}

# Compose down releases the bridge. Only root can atomically refresh proxy
# settings in the trusted project directory. Seed the measured bridge under
# the same lock as up. Release it before up rechecks the live network.
_restore_prepare_proxy() (
  # shellcheck disable=SC2034  # consumed by the sourced proxy functions
  local CONFIG_ROOT="$PROJECT_ROOT" DEPLOY_DIR="$PROJECT_ROOT" COMPOSE_CMD=selfhost_storage_compose
  selfhost_prepare_trusted_proxy_provenance
)

# _restore_as_owner VERB — run concord-selfhost VERB as RESTORE_OWNER, with
# that user's groups (docker) and home, from the project root.
_restore_as_owner() {
  (
    cd -- "$PROJECT_ROOT" || exit 1
    if (( ${RESTORE_AGENT:-0} )); then
      exec runuser -u "$RESTORE_OWNER" -- env -i HOME="$RESTORE_OWNER_HOME" \
        PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$SCRIPT_DIR/concord-selfhost" "$1"
    fi
    runuser -u "$RESTORE_OWNER" -- env HOME="$RESTORE_OWNER_HOME" \
      "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}/concord-selfhost" "$1"
  )
}

# _backup_git ARGS... — git on the deploy checkout. As root it runs as the
# deploy owner: git refuses a repository another user owns unless SUDO_UID
# names that owner, and root must not load the owner's git config anyway.
_backup_git() {
  if _backup_is_root && [[ "$(_backup_owner_uid "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}")" != 0 ]]; then
    [[ -n "${RESTORE_OWNER:-}" ]] || _restore_owner >/dev/null 2>&1 || true
    if [[ -n "${RESTORE_OWNER:-}" ]]; then
      runuser -u "$RESTORE_OWNER" -- git -C "$PROJECT_ROOT" "$@"
      return
    fi
  fi
  git -C "$PROJECT_ROOT" "$@"
}

# _backup_release — identity a restore must match. A git checkout uses its
# commit, since one VERSION spans many commits and schemas; a packaged install
# without git uses VERSION. A checkout whose commit cannot be read prints
# nothing, never VERSION, so restore refuses instead of comparing a version
# with a commit.
_backup_release() {
  if [[ -e "$PROJECT_ROOT/.git" ]]; then
    _backup_git rev-parse HEAD 2>/dev/null
  elif [[ -f "$PROJECT_ROOT/VERSION" ]]; then
    tr -d '[:space:]' <"$PROJECT_ROOT/VERSION"
  fi
}

_backup_minio_volume() { printf '%s_minio-data' "$SELFHOST_STORAGE_PROJECT_NAME"; }

# _backup_json OK [NAME] — fixed keys; NAME is our own generated file name.
_backup_json() {
  if [[ -n "${2:-}" ]]; then
    printf '{"schema":1,"ok":%s,"archive":"%s"}\n' "$1" "$2"
  else
    printf '{"schema":1,"ok":%s}\n' "$1"
  fi
}

verb_backup() {
  local out="$PROJECT_ROOT/backups" json=0 stage name release rc=0
  while (( $# )); do
    case "$1" in
      --out) [[ -n "${2:-}" ]] || { _backup_fail '--out needs a directory'; return 1; }; out="$2"; shift 2 ;;
      --json) json=1; shift ;;
      *) _backup_fail 'backup accepts only --out DIR and --json'; return 1 ;;
    esac
  done
  if (( json )); then
    _backup_run "$out" >&2 || rc=$?
    if (( rc == 0 )); then _backup_json true "$BACKUP_LAST_NAME"; else _backup_json false; fi
    return "$rc"
  fi
  _backup_run "$out"
}

# _backup_prepare_dir DIR — create DIR 0700, or accept an existing one only if
# it is ours and closed to group and others. Never chmod a directory we did
# not create: `--out /tmp` must not lock every other user out of /tmp.
_backup_prepare_dir() {
  if [[ ! -e "$1" ]]; then
    (umask 077; mkdir -p -- "$1") || { _backup_fail 'cannot create the backup directory'; return 1; }
  fi
  if _backup_is_root && ! trusted_root_path "$(realpath -- "$1")"; then
    _backup_fail 'root can back up only to a directory where every parent belongs to root and is closed to others. If another account owns infrastructure/deploy, run this as that account'
    return 1
  fi
  local owner_mode
  owner_mode="$(stat -c '%u %a' -- "$1" 2>/dev/null)" || owner_mode=''
  [[ -d "$1" && ! -L "$1" && "$owner_mode" =~ ^[0-9]+\ [0-7]00$ && "${owner_mode%% *}" == "$(id -u)" ]] \
    || { _backup_fail 'backup directory must be owned by this user with no group or other access (0700)'; return 1; }
}

_backup_pg_bytes() {
  compose exec -T "$BACKUP_PG_SERVICE" psql -U concord -d concord -Atc "SELECT pg_database_size('concord')"
}

_backup_minio_bytes() {
  docker run --rm --network none -u 0 -v "$(_backup_minio_volume):/data:ro" \
    --entrypoint du "$BACKUP_HELPER_IMAGE" -sb /data
}

_backup_available_bytes() {
  local report
  # No pipefail here: a failing df must not look like an empty answer.
  report="$(df -PB1 -- "$1")" || return 1
  printf '%s\n' "$report" | awk 'END { print $4 }'
}

# _backup_begin DIR — the key, retention and count checks. Prints the capture
# time. The refusal without a key gives the exact command.
_backup_begin() {
  local rc=0 cli
  _backup_tool begin "$1" || rc=$?
  case "$rc" in
    0) return 0 ;;
    3|4) ;;
    *) return 1 ;;
  esac
  printf -v cli '%q' "$(_backup_cli)"
  if (( rc == 3 )); then
    _backup_fail 'backups are encrypted, and this server has no backup key yet. Create one, then follow its instructions:' || true
    printf '    sudo %s backup-key init --export-dir DIR\n' "$cli" >&2
  else
    _backup_fail 'the backup key is not confirmed yet. Move it off this server, then run:' || true
    printf '    sudo %s backup-key confirm\n' "$cli" >&2
  fi
  return 1
}

# _backup_admit checks staging headroom before any data copy.
_backup_admit() {
  local out="$1" pg minio=0 available
  pg="$(_backup_pg_bytes)" || { _backup_fail 'cannot determine database size'; return 1; }
  if [[ "$SELFHOST_STORAGE_MODE_RESOLVED" == bundled ]]; then
    minio="$(_backup_minio_bytes)" || { _backup_fail 'cannot determine bundled storage size'; return 1; }
    minio="${minio%%[[:space:]]*}"
  fi
  available="$(_backup_available_bytes "$out")" || { _backup_fail 'cannot determine free space'; return 1; }
  local gate_rc=0
  python3 - "$pg" "$minio" "$available" "$BACKUP_RESERVE_BYTES" <<'PY' || gate_rc=$?
import re, sys
values = sys.argv[1:]
if not all(re.fullmatch(r"[0-9]+", value) for value in values):
    sys.exit(2)  # a size probe returned something that is not a byte count
source = int(values[0]) + int(values[1])
required = source * 2 + int(values[3])
if int(values[2]) < required:
    sys.exit(1)  # genuinely not enough free space
PY
  case "$gate_rc" in
    0) ;;
    2) _backup_fail 'a backup size or free-space probe returned a value that is not numeric'; return 1 ;;
    *) _backup_fail 'insufficient free space for backup staging'; return 1 ;;
  esac
}

_backup_run() {
  local out="$1" release BACKUP_STAGE_KEY=''
  BACKUP_LAST_NAME=''
  selfhost_storage_resolve "$PROJECT_ROOT" || return 1
  release="$(_backup_release)" && [[ -n "$release" ]] || { _backup_fail 'release identity unavailable'; return 1; }
  [[ -f "$PROJECT_ROOT/.env" ]] || { _backup_fail 'no .env: nothing installed to back up'; return 1; }
  _backup_prepare_dir "$out" || return 1
  # The lock marks the staging as ours: an expiry pass removes staging that no
  # backup has locked.
  exec 8<"$out" || return 1
  flock -w 60 8 || { exec 8<&-; _backup_fail 'another backup is running'; return 1; }
  local rc=0
  _backup_locked "$out" "$release" || rc=$?
  exec 8<&-
  return "$rc"
}

_backup_locked() {
  local out="$1" release="$2" stage captured rc=0
  captured="$(_backup_begin "$out")" || return 1
  _backup_admit "$out" || return 1
  _erasure_recovery_refuse_quarantine || return 1
  _erasure_recovery_require_legacy || return 1
  _backup_new_stage_key || return 1
  stage="$(umask 077; mktemp -d "$out/.staging.XXXXXX")" || { _backup_fail 'cannot create staging'; return 1; }
  _backup_body "$out" "$stage" "$release" "$captured" || rc=$?
  rm -rf -- "$stage"
  return "$rc"
}

# Each part goes through a pipe into its encrypted staging file. The subshells
# set pipefail, so a failed dump is never a short but valid part.
_backup_body() {
  local out="$1" stage="$2" release="$3" captured="$4" name

  echo 'Dumping the database...'
  (
    set -o pipefail
    compose exec -T "$BACKUP_PG_SERVICE" pg_dump -U concord -d concord --format=custom \
      | _backup_stage_cipher -out "$stage/postgres.dump"
  ) || { _backup_fail 'pg_dump failed'; return 1; }
  # openssl writes 16 bytes before the first byte of data.
  [[ "$(stat -c %s -- "$stage/postgres.dump")" -gt 16 ]] || { _backup_fail 'pg_dump produced no data'; return 1; }

  if [[ "$SELFHOST_STORAGE_MODE_RESOLVED" == bundled ]]; then
    echo 'Copying bundled MinIO data...'
    (
      set -o pipefail
      # No log driver: Docker would keep a readable copy of the stream in the container's log.
      docker run --rm --log-driver none --network none -u 0 -v "$(_backup_minio_volume):/data:ro" \
        --entrypoint tar "$BACKUP_HELPER_IMAGE" -C /data -cf - . | _backup_stage_cipher -out "$stage/minio.tar"
    ) || { _backup_fail 'MinIO copy failed'; return 1; }
  fi
  # cat, because openssl takes a read error for the end of the file.
  ( set -o pipefail; cat -- "$PROJECT_ROOT/.env" | _backup_stage_cipher -out "$stage/env" ) || { _backup_fail 'cannot copy .env'; return 1; }

  echo 'Encrypting the archive...'
  name="$(_backup_tool create "$out" "$stage" "$captured" "$release" "$SELFHOST_STORAGE_MODE_RESOLVED" \
    3< <(printf '%s\n' "$BACKUP_STAGE_KEY"))" || { _backup_fail 'cannot write the archive'; return 1; }
  # shellcheck disable=SC2034  # read by verb_backup and selfhost-update.sh
  BACKUP_LAST_NAME="$name"
  echo "Backup written and read back: $out/$name"
  echo 'Reading it back shows that the file is complete. Only a restore shows that the database loads.'
}

# verb_backup_open ARCHIVE — the original .tar.gz, for an older release.
verb_backup_open() {
  [[ $# == 1 && -f "$1" ]] || { _backup_fail 'usage: concord-selfhost backup-open ARCHIVE'; return 1; }
  local name
  name="$(_backup_tool export "$1")" || return 1
  echo "Wrote $(dirname -- "$1")/$name. It is NOT encrypted: delete it when you no longer need it."
}

verb_backup_key() {
  local action="${1:-}"
  case "$action" in
    init) [[ $# == 3 && "$2" == --export-dir && -n "$3" ]] || action='' ;;
    confirm) [[ $# == 1 ]] || action='' ;;
    *) action='' ;;
  esac
  [[ -n "$action" ]] || { _backup_fail 'usage: concord-selfhost backup-key init --export-dir DIR | confirm'; return 1; }
  _backup_is_root || {
    _backup_fail 'backup-key must be run as root (use sudo)'
    return 1
  }
  if [[ "$action" == init ]]; then
    local file
    file="$(_backup_tool key-init "$3")" || return 1
    printf 'Wrote the private key to %s/%s, encrypted with your passphrase.\n' "$3" "$file"
    printf 'Now move that file to another machine and delete it here. Without it, nobody can open a backup. Then run:\n'
    printf '    sudo %q backup-key confirm\n' "$(_backup_cli)"
    return 0
  fi
  _backup_key_confirm
}

# The backup and the timer run as the owner of the deploy directory, so root
# never runs a script that another account can edit.
_backup_as_owner() {
  if [[ "$1" == 0 ]]; then "$(_backup_cli)" backup; else _restore_as_owner backup; fi
}

_backup_key_confirm() {
  local uid rc=0 owner=root
  command -v systemctl >/dev/null || { _backup_fail 'systemd is required: it runs the hourly removal of old backups'; return 1; }
  uid="$(_backup_owner_uid "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}")" && [[ "$uid" =~ ^[0-9]+$ ]] \
    || { _backup_fail 'cannot read the owner of the deploy directory'; return 1; }
  if [[ "$uid" != 0 ]]; then
    _restore_owner || return 1
    owner="$RESTORE_OWNER"
  elif ! trusted_root_path "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}/selfhost-backup-archive.py"; then
    _backup_fail 'the hourly removal would run as root, but another account can change the install path. Make every directory above it root-owned'
    return 1
  fi
  echo 'After this, only the newest seven backups in ./backups stay. Older ones, and any that is 30 days old, are deleted.'
  _backup_tool key-confirm "$uid" || rc=$?
  case "$rc" in
    0) ;;
    3) _backup_fail 'there is no key to confirm. Run backup-key init first'; return 1 ;;
    *) return 1 ;;
  esac
  echo 'The key is in use. Taking the first encrypted backup...'
  # The timer removes old archives, so it starts only when a new one exists.
  _backup_as_owner "$uid" || { _backup_fail "the first backup with this key failed. The hourly removal of old backups is $(systemctl is-enabled --quiet concord-backup-expiry.timer 2>/dev/null && echo 'on, from an earlier confirm' || echo off). Fix the cause and run backup-key confirm again"; return 1; }
  _backup_install_timer "$owner" || { _backup_fail 'cannot turn on the hourly removal of old backups. Fix the cause and run backup-key confirm again'; return 1; }
  echo 'Backups are encrypted, and each one is removed within 30 days of its capture.'
}

_backup_install_timer() {
  local owner="$1" tool root quoted
  tool="${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}/selfhost-backup-archive.py"
  for root in "$tool" "$PROJECT_ROOT"; do
    [[ "$root" =~ ^/[A-Za-z0-9_./@+:,=-]+$ ]] || { _backup_fail 'the install path has a character that a systemd unit cannot hold safely'; return 1; }
  done
  quoted="$tool $BACKUP_STATE_DIR $BACKUP_KEY_DIR expire $PROJECT_ROOT"
  cat >"$BACKUP_UNIT_DIR/concord-backup-expiry.service" <<UNIT || return 1
[Unit]
Description=Remove Concord Voice backups that reached their age limit

[Service]
Type=oneshot
User=$owner
UMask=0077
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateDevices=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictSUIDSGID=yes
ExecStart=/usr/bin/python3 -I -B $quoted
UNIT
  cat >"$BACKUP_UNIT_DIR/concord-backup-expiry.timer" <<'UNIT' || return 1
[Unit]
Description=Hourly check for old Concord Voice backups

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  chmod 0644 "$BACKUP_UNIT_DIR/concord-backup-expiry.service" "$BACKUP_UNIT_DIR/concord-backup-expiry.timer" || return 1
  systemctl daemon-reload && systemctl enable --now concord-backup-expiry.timer || return 1
  # The first pass also fails on a warning. The timer is on either way.
  systemctl start concord-backup-expiry.service \
    || echo 'The hourly removal is on, but its first pass has warnings. Run concord-selfhost health to see them.' >&2
}

verb_restore() {
  local archive='' confirm=0 json=0 rc=0
  while (( $# )); do
    case "$1" in
      --confirm) confirm=1; shift ;;
      --json) json=1; shift ;;
      -*) _backup_fail 'restore accepts ARCHIVE --confirm [--json]'; return 1 ;;
      *) [[ -z "$archive" ]] || { _backup_fail 'one archive only'; return 1; }; archive="$1"; shift ;;
    esac
  done
  [[ -n "$archive" ]] || { _backup_fail 'restore needs an archive path'; return 1; }
  (( confirm )) || { _backup_fail 'restore replaces the database and stored files; re-run with --confirm'; return 1; }
  # Restore runs as root (#220): it reads the root-only owner-password secret
  # itself, never from argv or output. It restores only an archive made by
  # this same release; to undo an update, restore with the earlier release.
  if ! _backup_is_root; then
    local json_flag=''
    (( json )) && json_flag=' --json'
    # `|| true`: callers run under errexit, and _backup_fail returns 1, which
    # would exit before the sudo line prints.
    _backup_fail 'restore must be run as root (use sudo):' || true
    printf '    sudo %q restore %q --confirm%s\n' "${SCRIPT_DIR:-$PROJECT_ROOT/infrastructure/deploy}/concord-selfhost" \
      "$archive" "$json_flag" >&2
    return 1
  fi
  _restore_owner || return 1
  if (( RESTORE_AGENT )); then _restore_preflight || return 1; fi
  if (( json )); then
    _restore_run "$archive" >&2 || rc=$?
    if (( rc == 0 )); then _backup_json true; else _backup_json false; fi
    return "$rc"
  fi
  _restore_run "$archive"
}

_restore_run() (
  local archive="$1" stage release BACKUP_STAGE_KEY=''
  # The admission probe cannot keep its descriptor after Python exits.
  # Pin the canonical lock again through stop, data restore and proxy setup.
  if (( RESTORE_AGENT )); then
    exec 9</var/lib/concord/deploy-transaction.lock || return 1
    /usr/bin/flock -n 9 || { _backup_fail 'deployment lock is busy'; return 1; }
  fi
  selfhost_storage_resolve "$PROJECT_ROOT" || return 1
  [[ -f "$archive" ]] || { _backup_fail 'archive not found'; return 1; }
  release="$(_backup_release)" && [[ -n "$release" ]] || { _backup_fail 'release identity unavailable'; return 1; }
  _backup_new_stage_key || return 1
  stage="$(umask 077; mktemp -d)" || { _backup_fail 'cannot create staging'; return 1; }
  local rc=0
  _restore_body "$archive" "$stage" "$release" || rc=$?
  rm -rf -- "$stage"
  return "$rc"
)

# _restore_stage_jwt_secret ARCHIVED_ENV CURRENT_ENV STAGED_ENV — the archive may predate
# a recovery-token use, so preserving its signing secret would revive that token
# when Redis is empty. Every other .env byte must still match exactly.
_restore_stage_jwt_secret() {
  local archived_env="$1" current_env="$2" staged_env="$3" rc=0
  # The archived copy arrives through a pipe, so that no readable file holds it.
  [[ -r "$archived_env" && -f "$current_env" && ! -L "$current_env" && -f "$staged_env" ]] || {
    _backup_fail 'restore environment refused'
    return 1
  }
  # Validate the live installation before stopping anything. Stage the new
  # environment for the configured operator. Never change the original on
  # a refused restore or copy ownership from an archive.
  local startup_user=''
  if (( ${RESTORE_AGENT:-0} )); then
    startup_user="$RESTORE_OWNER"
    selfhost_proxy_write_env "$current_env" 127.0.0.1/32 --check || {
      _backup_fail 'cannot validate the proxy settings for restart'
      return 1
    }
  fi
  # Exit 2: the files differ outside JWT_SECRET. Exit 3: an I/O error.
  python3 - "$archived_env" "$current_env" "$staged_env" "$startup_user" <<'PY' || rc=$?
import os, pwd, re, secrets, stat, sys
archived_path, current_path, staged_path, startup_user = sys.argv[1:]
# Any assignment form Compose could read counts, so `export JWT_SECRET=` or an
# indented copy cannot sit beside the canonical line and keep the old secret.
ANY_JWT = re.compile(rb"^[ \t]*(export[ \t]+)?JWT_SECRET[ \t]*=")
def replace(text, value):
    lines = text.splitlines(keepends=True)
    indexes = [index for index, line in enumerate(lines) if ANY_JWT.match(line)]
    if len(indexes) != 1 or not lines[indexes[0]].startswith(b"JWT_SECRET="):
        raise ValueError()
    index = indexes[0]
    ending = b"\r\n" if lines[index].endswith(b"\r\n") else b"\n" if lines[index].endswith(b"\n") else b""
    lines[index] = b"JWT_SECRET=" + value + ending
    return b"".join(lines)
try:
    archived = open(archived_path, "rb").read()
    current = open(current_path, "rb").read()
except OSError:
    sys.exit(3)
try:
    if replace(archived, b"<JWT_SECRET>") != replace(current, b"<JWT_SECRET>"):
        sys.exit(2)
except ValueError:
    sys.exit(2)
try:
    source = os.lstat(current_path)
    uid, gid = source.st_uid, source.st_gid
    if startup_user:
        user = pwd.getpwnam(startup_user)
        if (not stat.S_ISREG(source.st_mode) or source.st_nlink != 1 or
                stat.S_IMODE(source.st_mode) != 0o600 or user.pw_uid == 0 or uid not in (0, user.pw_uid)):
            sys.exit(4)
        # An active cluster requires an operator-owned activation receipt.
        # A root-controlled executable directory cannot store that receipt.
        flags = [line for line in current.splitlines()
                 if re.match(rb"^\s*(?:export\s+)?ACTIVITY_HISTORY_CLUSTER_ENABLED\s*=", line)]
        if len(flags) != 1 or flags[0] not in (b"ACTIVITY_HISTORY_CLUSTER_ENABLED=false",
                                              b'ACTIVITY_HISTORY_CLUSTER_ENABLED="false"',
                                              b"ACTIVITY_HISTORY_CLUSTER_ENABLED='false'"):
            sys.exit(5)
        uid, gid = user.pw_uid, user.pw_gid
    with open(staged_path, "wb") as output:
        output.write(replace(current, secrets.token_hex(32).encode()))
        output.flush()
        os.fchown(output.fileno(), uid, gid)
        os.fchmod(output.fileno(), 0o600)
        os.fsync(output.fileno())
except OSError:
    sys.exit(3)
PY
  case "$rc" in
    0) return 0 ;;
    2) _backup_fail 'the backup .env differs from this install outside JWT_SECRET' ;;
    4) _backup_fail 'restore requires a private 0600 environment owned by root or the deployment user' ;;
    5) _backup_fail 'Host Agent restore requires Activity History to be disabled' ;;
    *) _backup_fail 'cannot write the restored environment with a new signing secret' ;;
  esac
  return 1
}

# _restore_start_redis — start only the legacy Redis service and prove its
# password-protected command path works before restoring authorization state.
_restore_start_redis() {
  local i reply=''
  echo 'Starting Redis for authorization cleanup...'
  compose up -d redis || { _restore_auth_incomplete 'cannot start Redis for authorization cleanup'; return 1; }
  for ((i = 0; i < 30; i++)); do
    reply="$(compose exec -T redis redis-cli --raw PING 2>/dev/null)" || reply=''
    [[ "$reply" == PONG ]] && return 0
    sleep 1
  done
  _restore_auth_incomplete 'Redis authentication did not become ready'
  return 1
}

# _restore_purge_redis_authority — remove only opaque authorization state that
# can survive a same-host Redis volume across a database restore, plus the
# credential-epoch cache, whose newer values would refuse the restored epochs.
# Each Redis script processes one bounded SCAN page and unlinks at most 500
# keys per call, below Lua's unpack limit; unrelated keys are never deleted.
_restore_purge_redis_authority() {
  local cursor=0 reply scans=0 found=0
  local prefixes=(
    'admin_session:'
    'admin_enroll:'
    'admin_login_challenge:'
    'admin_enroll_challenge:'
    'admin_server_stepup:'
    'ws_ticket:'
    'recovery_code:'
    'email_verify:'
    'sso_token:'
    'cred_epoch:'
  )
  local purge_script='local r=redis.call("SCAN",ARGV[1],"COUNT",10000); local del={}; for _,k in ipairs(r[2]) do for i=2,#ARGV do local p=ARGV[i]; if string.sub(k,1,string.len(p))==p then table.insert(del,k); break end end end; for j=1,#del,500 do redis.call("UNLINK",unpack(del,j,math.min(j+499,#del))) end; return r[1]'
  local verify_script='local r=redis.call("SCAN",ARGV[1],"COUNT",10000); local found=0; for _,k in ipairs(r[2]) do for i=2,#ARGV do local p=ARGV[i]; if string.sub(k,1,string.len(p))==p then found=found+1; break end end end; return r[1]..":"..found'

  echo 'Purging restored Redis authorization state...'
  while (( scans < 100000 )); do
    reply="$(compose exec -T redis redis-cli --raw EVAL "$purge_script" 0 "$cursor" "${prefixes[@]}" 2>/dev/null)" || {
      _restore_auth_incomplete 'cannot purge Redis authorization state'
      return 1
    }
    [[ "$reply" =~ ^[0-9]+$ ]] || {
      _restore_auth_incomplete 'Redis purge returned an invalid cursor'
      return 1
    }
    cursor="$reply"
    ((scans += 1))
    [[ "$cursor" == 0 ]] && break
  done
  [[ "$cursor" == 0 ]] || {
    _restore_auth_incomplete 'Redis purge did not finish'
    return 1
  }

  cursor=0
  scans=0
  while (( scans < 100000 )); do
    reply="$(compose exec -T redis redis-cli --raw EVAL "$verify_script" 0 "$cursor" "${prefixes[@]}" 2>/dev/null)" || {
      _restore_auth_incomplete 'cannot verify Redis authorization cleanup'
      return 1
    }
    [[ "$reply" =~ ^([0-9]+):([0-9]+)$ ]] || {
      _restore_auth_incomplete 'Redis verification returned an invalid cursor'
      return 1
    }
    cursor="${BASH_REMATCH[1]}"
    found=$((found + BASH_REMATCH[2]))
    ((scans += 1))
    [[ "$cursor" == 0 ]] && break
  done
  [[ "$cursor" == 0 && "$found" == 0 ]] || {
    _restore_auth_incomplete 'Redis authorization state remains after cleanup'
    return 1
  }
}

_restore_body() {
  local archive="$1" stage="$2" release="$3" i staged_env='' digest inherited=false grants revokes
  # The tool asks for the archive key, checks the whole file and the manifest,
  # and writes each part by name into the encrypted staging.
  digest="$(_backup_tool open "$archive" "$stage" "$release" "$SELFHOST_STORAGE_MODE_RESOLVED" \
    3< <(printf '%s\n' "$BACKUP_STAGE_KEY"))" || return 1
  [[ "$digest" =~ ^[[:xdigit:]]{64}$ ]] || return 1
  # A killed restore can leave its readable .env copy behind.
  rm -f -- "$PROJECT_ROOT"/.env.restore.tmp-??????
  staged_env="$(umask 077; mktemp "$PROJECT_ROOT/.env.restore.tmp-XXXXXX")" || {
    _backup_fail 'cannot stage the restored environment'
    return 1
  }
  _restore_stage_jwt_secret <(_backup_stage_cipher -d -in "$stage/env") "$PROJECT_ROOT/.env" "$staged_env" || {
    rm -f -- "$staged_env"
    return 1
  }

  # Persist quarantine before the first restore-side state transition. It is
  # removed only after direct checks prove both the replaced and restored
  # databases are legacy; it is never a success receipt.
  _erasure_recovery_quarantine_present && inherited=true
  _erasure_recovery_quarantine "$digest" || { rm -f -- "$staged_env"; return 1; }

  echo 'Stopping the stack...'
  compose stop || { rm -f -- "$staged_env"; _restore_unchanged "$digest" "$inherited" 'stop failed; nothing was restored'; return 1; }
  echo 'Rotating the signing secret...'
  mv -f -- "$staged_env" "$PROJECT_ROOT/.env" \
    || { rm -f -- "$staged_env"; _restore_unchanged "$digest" "$inherited" 'cannot install the new signing secret'; return 1; }
  staged_env=''
  _restore_start_redis || return 1
  echo 'Restoring the database...'
  compose up -d "$BACKUP_PG_SERVICE" || { _restore_auth_incomplete 'cannot start postgres before authorization cleanup'; return 1; }
  for ((i = 0; ; i++)); do
    compose exec -T "$BACKUP_PG_SERVICE" pg_isready -U concord >/dev/null 2>&1 && break
    (( i < 30 )) || { _restore_auth_incomplete 'postgres did not become ready before authorization cleanup'; return 1; }
    sleep 2
  done
  _erasure_recovery_require_legacy || return 1
  # The archive sets the default grants, so a repeated restore also ends with
  # them if this one is interrupted.
  grants="$(_restore_default_grants GRANT TO)" && revokes="$(_restore_default_grants REVOKE FROM)" \
    && _restore_psql <<<"$revokes" \
    || { _restore_auth_incomplete 'cannot clear the default grants before the database restore'; return 1; }
  # --single-transaction: a failed restore leaves the database as it was.
  ( set -o pipefail
    _backup_stage_cipher -d -in "$stage/postgres.dump" \
      | compose exec -T "$BACKUP_PG_SERVICE" pg_restore -U concord -d concord --clean --if-exists \
        --no-owner --single-transaction ) \
    || { { [[ -n $grants ]] && _restore_psql <<<"$grants"; } || _backup_fail 'cannot set the default grants again; a completed restore sets them'
      _restore_auth_incomplete 'pg_restore failed; the database is unchanged but authorization cleanup did not run'; return 1; }
  _erasure_recovery_require_legacy || return 1
  # An older backup can revive a refresh token revoked after it was taken.
  # Use a past timestamp so the 30-second grace-refresh path cannot recover it.
  compose exec -T "$BACKUP_PG_SERVICE" psql -U concord -d concord -v ON_ERROR_STOP=1 \
    -c "UPDATE refresh_tokens SET revoked_at = now() - interval '1 hour' WHERE revoked_at IS NULL" >/dev/null \
    || { _restore_auth_incomplete 'cannot revoke restored sessions'; return 1; }
  _restore_purge_redis_authority || return 1
  if [[ "$SELFHOST_STORAGE_MODE_RESOLVED" == bundled ]]; then
    echo 'Restoring bundled MinIO data...'
    # Unpack beside the live data and swap only after tar succeeds, so a bad
    # stream leaves the existing objects in place.
    # shellcheck disable=SC2016  # $new expands in the container
    ( set -o pipefail
      _backup_stage_cipher -d -in "$stage/minio.tar" | docker run --rm -i --network none -u 0 -v "$(_backup_minio_volume):/data" \
      --entrypoint sh "$BACKUP_HELPER_IMAGE" -c '
        set -e
        new=/data/.concord-restore
        rm -rf "$new"; mkdir "$new"
        tar -C "$new" -xf - || { rm -rf "$new"; exit 1; }
        find /data -mindepth 1 -maxdepth 1 ! -name .concord-restore -exec rm -rf {} +
        find "$new" -mindepth 1 -maxdepth 1 -exec mv {} /data/ \;
        rmdir "$new"' ) \
      || { _restore_incomplete 'MinIO restore failed after the database was restored'; return 1; }
  fi
  # Guarded up seeds the services network only for an empty project. An old
  # stopped media container can also outlive its retirement in the restored DB.
  # Remove the project containers and networks while keeping the named volumes.
  compose down \
    || { _restore_incomplete 'cannot remove restore containers before guarded startup. Backing services may remain'; return 1; }
  if (( RESTORE_AGENT )); then
    _restore_prepare_proxy || { _restore_incomplete 'cannot prepare the services network before startup'; return 1; }
  fi
  _erasure_recovery_clear_quarantine "$digest" || return 1
  if (( RESTORE_AGENT )); then
    # Guarded up acquires this same lock itself. Do not bypass its checks.
    exec 9<&-
  fi
  echo "Starting the stack as $RESTORE_OWNER..."
  _restore_as_owner up || return 1
  _restore_as_owner health || return 1
  echo 'Restore complete. Every user must sign in again. Password, MFA, key, invite and ownership-transfer changes made after this backup were rolled back; re-apply them (see the restore runbook).'
}

# _restore_psql — run the SQL on stdin as the owner in one transaction.
_restore_psql() {
  compose exec -T "$BACKUP_PG_SERVICE" psql -U concord -d concord -X -v ON_ERROR_STOP=1 -1 -qAt -f -
}

# _restore_default_grants GRANT TO | REVOKE FROM — print one statement for each
# default grant in the public schema to a role other than the owner.
_restore_default_grants() {
  _restore_psql <<SQL
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public $1 %s ON %s $2 %s;',
  pg_get_userbyid(d.defaclrole), a.privilege_type,
  CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS' ELSE 'TYPES' END,
  CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END)
FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
WHERE d.defaclnamespace = 'public'::regnamespace AND a.grantee <> d.defaclrole;
SQL
}

# _restore_unchanged DIGEST INHERITED MSG — this run failed before it changed
# any state. Clear only the marker it created; an inherited marker still
# describes an earlier interrupted restore and keeps normal startup blocked.
_restore_unchanged() {
  _backup_fail "$3"
  if [[ "$2" == false ]] && _erasure_recovery_clear_quarantine "$1"; then
    printf 'selfhost-backup: this restore changed no data. Services may be stopped; retry restore, or run concord-selfhost up to keep the current data\n' >&2
  else
    printf 'selfhost-backup: an interrupted restore is still pending; DO NOT run concord-selfhost up; re-run restore with the same archive or another verified backup of this release\n' >&2
  fi
}

# _restore_auth_incomplete MSG — JWT rotation or database restore has started,
# but its matching opaque authorization cleanup did not complete.
_restore_auth_incomplete() {
  _backup_fail "$1"
  printf 'selfhost-backup: authorization invalidation is incomplete; DO NOT run concord-selfhost up; fix the failure and re-run restore with the same archive or another verified backup of this release\n' >&2
}

# _restore_incomplete MSG — persistent state has changed but the restore did
# not reach its completed state.
_restore_incomplete() {
  _backup_fail "$1"
  printf 'selfhost-backup: the stack is stopped; the restore is incomplete; DO NOT run concord-selfhost up; fix the failure and re-run restore with the same archive or another verified backup of this release\n' >&2
}

# _backup_health — warning names for health. It never fails: update and restore
# end with health, and a warning must not make them report a failure.
_backup_health() { _backup_tool health 2>/dev/null || echo backup_expiry_failed; }
