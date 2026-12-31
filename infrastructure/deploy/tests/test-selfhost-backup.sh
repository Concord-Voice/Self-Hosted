#!/usr/bin/env bash
# Unit tests for infrastructure/deploy/selfhost-backup.sh (#184).
# Compose, Docker and the storage resolver are function stubs: no daemon.
set -uo pipefail
# shellcheck disable=SC2015  # pass/fail one-liners: pass never fails

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }

# A synthetic operator key. The private half stays outside the tool's reach.
KEYS="$WORK/keys" STATE="$WORK/state"
export CONCORD_BACKUP_KEY_DIR_OVERRIDE="$KEYS" CONCORD_BACKUP_STATE_DIR_OVERRIDE="$STATE" CONCORD_BACKUP_UNIT_DIR_OVERRIDE="$WORK/units"
mkdir -p "$KEYS" "$STATE" "$WORK/units"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$WORK/private.pem" 2>/dev/null
openssl pkey -in "$WORK/private.pem" -pubout -out "$KEYS/current.pub"
OAEP=(-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256)

unwrap() { openssl base64 -d -A | openssl pkeyutl -decrypt -inkey "$WORK/private.pem" "${OAEP[@]}"; }
# archive_key FILE — what the operator's other machine prints for this archive.
archive_key() {
  sed -n 2p "$1" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["wrapped_key"], end="")' 2>/dev/null | unwrap 2>/dev/null
}
# opened FILE DIR — the contents of a sealed archive.
opened() {
  python3 - "$DEPLOY/selfhost-backup-archive.py" "$1" "$(archive_key "$1")" >"$WORK/opened.tar.gz" <<'PY'
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("archive", sys.argv[1]); a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
a.unseal(open(sys.argv[2], "rb"), sys.argv[3].encode(), int(time.time()), 1)
PY
  mkdir -p "$2" && tar -C "$2" -xzf "$WORK/opened.tar.gz"
}
# seal_file TAR OUT — any bytes as a valid sealed archive: anyone with the
# public key can make one, so restore must check the contents too.
seal_file() {
  python3 - "$DEPLOY/selfhost-backup-archive.py" "$1" "$2" "$KEYS/current.pub" <<'PY'
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("archive", sys.argv[1]); a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
now = int(time.time())
with open(sys.argv[2], "rb") as f, open(sys.argv[3], "wb") as out:
    a.seal(f, out.fileno(), sys.argv[4], now, now + 86400)
PY
}

# fixture MODE — fresh project root plus stubs; every call lands in $WORK/calls.
fixture() {
  ROOT="$WORK/root-$RANDOM$RANDOM"
  mkdir -p "$ROOT/infrastructure/deploy"
  printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=archive-jwt-secret\n' >"$ROOT/.env" # pragma: allowlist secret
  printf 'v9.9.9\n' >"$ROOT/VERSION"
  : >"$WORK/calls"
  STUB_MODE="$1"
  # The wrapper consults the directory owner. Test the ordinary checkout
  # contract even when this suite happens to run as root in a Linux container.
  STUB_OWNER_UID="$(getent passwd | awk -F: '$3 != 0 { print $3; exit }')"
}

# run_fn FUNC ARGS... — run in a subshell with stubs, return its rc.
# shellcheck disable=SC2034,SC2329  # stubs and globals are read by the sourced helper
run_fn() {
  (
    # concord-selfhost runs every verb under `set -euo pipefail`; a case that
    # depends on that sets RUN_ERREXIT=1.
    if [[ "${RUN_ERREXIT:-0}" == 1 ]]; then set -euo pipefail; fi
    PROJECT_ROOT="$ROOT"
    dependency_containers=0
    rm -f -- "$WORK/scope-after"
    erasure_scope="${STUB_ERASURE_SCOPE_BEFORE:-${STUB_ERASURE_SCOPE:-legacy}}"
    # shellcheck source=../selfhost-backup.sh
    source "$DEPLOY/selfhost-backup.sh"
    # The suite runs unprivileged; STUB_ROOT=0 exercises the non-root refusal.
    _backup_is_root() { [[ "${STUB_ROOT:-1}" == 1 ]]; }
    trusted_root_path() { [[ "${STUB_TRUSTED_PATH:-1}" == 1 ]]; }  # defined by concord-selfhost
    # The deploy directory owner is read for real unless a case forces it.
    if [[ -n "${STUB_OWNER_UID+x}" ]]; then
      _backup_owner_uid() { [[ "$STUB_OWNER_UID" != fail ]] && printf '%s\n' "$STUB_OWNER_UID"; }
    fi
    # Package installs obtain their startup identity from the root-owned helper.
    # Keep that helper's filesystem contract outside this ordinary unit suite.
    python3() {
      if [[ "${1:-}" == -I && "${3:-}" == *selfhost-restore-user.py ]]; then
        [[ -n "${STUB_CONFIGURED_OWNER:-}" ]] || return 1
        printf '%s\n' "$STUB_CONFIGURED_OWNER"
        return 0
      fi
      command python3 "$@"
    }
    # Record the user switch, then run the verb in-process like main.
    # A git call runs git itself (as the suite's user); a verb runs main.
    runuser() {
      printf 'runuser %s\n' "$*" >>"$WORK/calls"
      local a=("$@") i
      for ((i = 0; i < ${#a[@]}; i++)); do
        if [[ "${a[i]}" == -- && "${a[i + 1]:-}" == git ]]; then "${a[@]:i+1}"; return; fi
      done
      main "${@: -1}"
    }
    selfhost_storage_resolve() {
      SELFHOST_STORAGE_MODE_RESOLVED="$STUB_MODE"
      SELFHOST_STORAGE_PROJECT_NAME=proj
    }
    compose() {
      printf 'compose %s\n' "$*" >>"$WORK/calls"
      case "$*" in
        'exec -T postgres pg_dump '*) printf 'PGDUMP-DATA' ;;
        *'to_regclass('*erasure_media_reclaim_states*) printf '%s\n' "${STUB_ERASURE_RELATION-1111}" ;;
        *'FROM public.erasure_history_operations'*)
          [[ ! -s "$WORK/scope-after" ]] || erasure_scope="$(cat "$WORK/scope-after")"
          if [[ "$erasure_scope" == reclaim ]]; then
            if [[ "$*" == *'FROM public.erasure_media_reclaim_states'* ]]; then echo scoped; else echo legacy; fi
          else
            printf '%s\n' "$erasure_scope"
          fi ;;
        *' psql '*pg_database_size*) printf '%s\n' "${STUB_PG_BYTES:-1}" ;;
        'exec -T postgres pg_restore '*)
          printf '%s' "${STUB_ERASURE_SCOPE_AFTER:-}" >"$WORK/scope-after"  # this runs in a pipeline
          cat >"$WORK/restored.dump"
          [[ "${STUB_PG_RESTORE_RC:-0}" == 0 ]] || return "$STUB_PG_RESTORE_RC"
          ;;
        'exec -T postgres psql '*' -f -')
          sql="$(cat)"
          case "$sql" in
            *'IN SCHEMA public GRANT %s'*) printf 'grant defaults\n' ;;
            *'IN SCHEMA public REVOKE %s'*) printf 'revoke defaults\n' ;;
            *) printf 'sql %s\n' "$sql" >>"$WORK/calls"; return "${STUB_DEFAULTS_RC:-0}" ;;
          esac ;;
        'exec -T postgres psql '*) return "${STUB_REFRESH_REVOKE_RC:-0}" ;;
        'up -d redis') dependency_containers=1; return "${STUB_REDIS_START_RC:-0}" ;;
        'down')
          [[ "${STUB_DOWN_RC:-0}" == 0 ]] || return "$STUB_DOWN_RC"
          dependency_containers=0
          ;;
        *'redis-cli'*' PING'*)
          [[ "${STUB_REDIS_PING_RC:-0}" == 0 ]] && printf 'PONG\n'
          return "${STUB_REDIS_PING_RC:-0}"
          ;;
        *'redis-cli'*' EVAL'*)
          if [[ "${STUB_REDIS_EVAL_RC:-0}" == 0 ]]; then
            if [[ "$*" == *'return r[1]..":"..found'* ]]; then
              printf '%s\n' "${STUB_REDIS_VERIFY_OUTPUT:-0:0}"
            else
              printf '%s\n' "${STUB_REDIS_PURGE_OUTPUT:-0}"
            fi
          fi
          return "${STUB_REDIS_EVAL_RC:-0}"
          ;;
      esac
      return "${STUB_COMPOSE_RC:-0}"
    }
    sleep() { :; }
    docker() {
      printf 'docker %s\n' "$*" >>"$WORK/calls"
      case "$*" in
        *'--entrypoint du '*) printf '%s /data\n' "${STUB_MINIO_BYTES:-1}" ;;
        *':/data:ro '*) printf 'MINIO-DATA' ;;
        *) cat >"$WORK/restored.minio"; return "${STUB_DOCKER_RC:-0}" ;;
      esac
    }
    df() { printf 'Filesystem 1B-blocks Used Available Use%% Mounted on\nstub 1 0 %s 0%% /stub\n' "${STUB_AVAILABLE_BYTES:-1073741828}"; }
    main() {
      printf 'main %s\n' "$*" >>"$WORK/calls"
      if [[ "$1" == up && "${STUB_AFTER_DOWN:-0}" == 1 && "$dependency_containers" == 1 ]]; then
        echo 'selfhost-proxy: project containers exist without the services network' >&2
        return 1
      fi
    }
    if [[ "$1" == verb_restore && -f "${2:-}" ]]; then
      "$@" < <(if [[ -n "${STUB_ARCHIVE_KEY+x}" ]]; then printf '%s\n' "$STUB_ARCHIVE_KEY"; else archive_key "$2"; fi)
    else
      "$@"
    fi
  )
}

# ── argument refusals ─────────────────────────────────────────────────
fixture bundled
run_fn verb_backup --bogus 2>/dev/null; rc=$?
[[ $rc -eq 1 && ! -s "$WORK/calls" ]] && pass "backup refuses an unknown option before any call" \
  || fail "backup --bogus rc=$rc calls=$(cat "$WORK/calls")"
run_fn verb_restore "$WORK/x.tar.gz" 2>/dev/null; rc=$?
[[ $rc -eq 1 && ! -s "$WORK/calls" ]] && pass "restore without --confirm refuses before any call" \
  || fail "restore without --confirm rc=$rc calls=$(cat "$WORK/calls")"

# ── restore runs as root (#220) ───────────────────────────────────────
# Restore reads the root-only owner-password secret itself. A non-root caller
# is refused before any call,
# with the exact sudo line, as `selfhost-db-roles.sh init-secrets` does.
restore_cmd="$ROOT/infrastructure/deploy/concord-selfhost"
for json_flag in '' --json; do
  : >"$WORK/calls"
  out="$(RUN_ERREXIT=1 STUB_ROOT=0 run_fn verb_restore "$WORK/x.tar.gz" --confirm $json_flag 2>"$WORK/err")"; rc=$?
  want="    sudo $(printf '%q' "$restore_cmd") restore $(printf '%q' "$WORK/x.tar.gz") --confirm${json_flag:+ $json_flag}"
  if [[ $rc -eq 1 && ! -s "$WORK/calls" && -z "$out" ]] \
    && grep -Fxq 'selfhost-backup: restore must be run as root (use sudo):' "$WORK/err" \
    && grep -Fxq -- "$want" "$WORK/err" && [[ "$(grep -c '' "$WORK/err")" == 2 ]]; then
    pass "a non-root restore${json_flag:+ $json_flag} is refused before any call and prints the exact sudo line"
  else
    fail "non-root restore${json_flag:+ $json_flag} rc=$rc out=$out err=$(cat "$WORK/err") calls=$(cat "$WORK/calls")"
  fi
done
: >"$WORK/calls"
STUB_ROOT=0 run_fn verb_restore "$WORK/x.tar.gz" 2>"$WORK/err"; rc=$?
if [[ $rc -eq 1 && ! -s "$WORK/calls" ]] && grep -q 're-run with --confirm' "$WORK/err"; then
  pass "argument refusals still come before the root check"
else
  fail "non-root restore without --confirm rc=$rc err=$(cat "$WORK/err")"
fi

# The final up and health run as the deploy directory's owner, never as root.
# A root-owned directory must name its deployment user through the root-only
# provisioning helper. Invalid owner metadata is refused before any call.
owner_refusal_case() { # LABEL STUB_OWNER_UID
  : >"$WORK/calls"
  STUB_OWNER_UID="$2" run_fn verb_restore "$WORK/x.tar.gz" --confirm >/dev/null 2>"$WORK/err"; rc=$?
  if [[ $rc -eq 1 && ! -s "$WORK/calls" ]] \
    && grep -Fxq 'selfhost-backup: restore needs a named deployment user. Run concord-selfhost configure-restore-user USER for a root-owned installation' "$WORK/err"; then
    pass "restore refuses $1 before any call and gives the root-owned installation remedy"
  else
    fail "restore with $1 rc=$rc err=$(cat "$WORK/err") calls=$(cat "$WORK/calls")"
  fi
}
owner_refusal_case 'a root-owned deploy directory' 0
owner_refusal_case 'an unreadable deploy directory owner' fail
owner_refusal_case 'a deploy directory owner without a passwd entry' 4242424

# ── erasure recovery gate ------------------------------------------------
# The permanent quarantine is one-way. A database with scoped mutations
# must fail capture and leave it behind; no local receipt can make that state
# safe to reopen.
fixture bundled
: >"$WORK/calls"
err="$(STUB_ERASURE_SCOPE=reclaim run_fn verb_backup --out "$WORK/scoped-backup" 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && -f "$ROOT/.concord-erasure-recovery-quarantine" ]] \
  && ! grep -q 'pg_dump' "$WORK/calls" \
  && [[ "$err" == *'scoped erasure history is unsupported'* ]]; then
  pass "reclaim-only history blocks capture before the database dump and persists quarantine"
else
  fail "scoped capture gate rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi

fixture bundled
: >"$ROOT/.concord-erasure-recovery-quarantine"
: >"$WORK/calls"
err="$(run_fn verb_backup --out "$WORK/quarantined-backup" 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && "$err" == *'quarantine is present'* ]] \
  && ! grep -q 'pg_dump' "$WORK/calls"; then
  pass "a retained recovery quarantine blocks capture before staging without treating absence as proof"
else
  fail "quarantined capture rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi

fixture bundled
: >"$WORK/calls"
err="$(STUB_ERASURE_SCOPE=reclaim run_fn _erasure_recovery_require_legacy 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && -f "$ROOT/.concord-erasure-recovery-quarantine" ]] \
  && ! grep -q '^compose up ' "$WORK/calls" \
  && [[ "$err" == *'deployment remains closed'* ]]; then
  pass "reclaim-only state blocks opening without starting new containers"
else
  fail "startup recovery gate rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi

for prefix in 1000 1100 1110 1111; do
  fixture bundled
  STUB_ERASURE_RELATION="$prefix" STUB_ERASURE_SCOPE=scoped run_fn _erasure_recovery_require_legacy >/dev/null 2>&1; rc=$?
  if [[ $rc -ne 0 && -f "$ROOT/.concord-erasure-recovery-quarantine" ]] &&
      grep -q 'admitted_at IS NOT NULL' "$WORK/calls"; then
    pass "schema prefix $prefix checks admission even before journal support"
  else
    fail "admission skipped for schema prefix $prefix"
  fi
done
fixture bundled
for prefix in '' 0010 1101; do
  STUB_ERASURE_RELATION="$prefix" run_fn _erasure_recovery_require_legacy >/dev/null 2>&1; rc=$?
  if [[ $rc -ne 0 ]]; then pass "unknown schema [$prefix] fails closed"; else fail "accepted [$prefix]"; fi
done
STUB_ERASURE_RELATION=0000 run_fn _erasure_recovery_require_legacy >/dev/null 2>&1; rc=$?
if [[ $rc -eq 0 ]]; then pass "pre-273 has no scoped tables"; else fail "pre-273 refused"; fi

# Exercise the public `up` consumer as well as the helper: a closed gate must
# run after existing prerequisites and before guarded_ctl can start services.
: >"$WORK/calls"
(
  source "$DEPLOY/concord-selfhost"
  require_security_log_boundary() { printf 'security\n' >>"$WORK/calls"; }
  require_db_roles_secrets() { printf 'roles\n' >>"$WORK/calls"; }
  require_erasure_recovery_gate() { printf 'erasure\n' >>"$WORK/calls"; return 1; }
  guarded_ctl() { printf 'guarded %s\n' "$*" >>"$WORK/calls"; }
  main up
) >/dev/null 2>&1; rc=$?
if [[ $rc -ne 0 && "$(cat "$WORK/calls")" == $'security\nroles\nerasure' ]]; then
  pass "up consumes the recovery gate after existing prerequisites and before service startup"
else
  fail "up recovery gate ordering rc=$rc calls=$(cat "$WORK/calls")"
fi

# Without /etc/concord-voice the helper names the missing setup, not an errno.
unset_out="$(python3 -I -B - "$DEPLOY/selfhost-restore-user.py" "$WORK/no-such-dir/restore-user" 2>&1 <<'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("restore_user", sys.argv[1])
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
helper.CONFIG = pathlib.Path(sys.argv[2])
helper.os.geteuid = lambda: 0
helper.check_tree = lambda root: root
try:
    helper.main(pathlib.Path("/unused"))
except (OSError, ValueError) as exc:
    print(exc)
PY
)"
if [[ "$unset_out" == 'configure the restore user before restoring' ]]; then
  pass "an unset restore user is reported without a raw missing-folder error"
else
  fail "unset restore user printed: $unset_out"
fi

# A root-owned package install takes its account only from the provisioned helper.
# The helper's own fixed-path and ownership checks have a separate root-container proof.
fixture bundled
configured_owner="$(getent passwd | awk -F: '$3 != 0 {print $1 ":" $6; exit}')"
configured_out="$(STUB_OWNER_UID=0 STUB_CONFIGURED_OWNER="$configured_owner" run_fn _restore_owner 2>"$WORK/configured.err")"; rc=$?
if [[ $rc -eq 0 && -z "$configured_out" && ! -s "$WORK/configured.err" ]]; then
  pass "a root-owned installation accepts the provisioned deployment user"
else
  fail "configured root owner rc=$rc out=$configured_out err=$(cat "$WORK/configured.err")"
fi

# `up` refuses to start without each of these, so restore checks them while the
# stack still runs.
for missing in security_log_boundary db_roles_secrets nats_credentials; do
  if (
    PROJECT_ROOT="$ROOT" SCRIPT_DIR="$DEPLOY"
    require_security_log_boundary() { :; }
    require_db_roles_secrets() { :; }
    require_nats_credentials() { :; }
    # shellcheck source=../selfhost-backup.sh
    source "$DEPLOY/selfhost-backup.sh"
    _restore_preflight || exit 1
    eval "require_$missing() { return 1; }"
    ! _restore_preflight
  ) >/dev/null 2>&1; then
    pass "root-owned restore preflight requires $missing"
  else
    fail "root-owned restore preflight ignored $missing"
  fi
done

# ── backup admission refuses before staging or copies ─────────────────
yesterday="$(date -u -d yesterday +%Y%m%d)"
fixture bundled
admit_out="$WORK/admit"
mkdir -m 700 "$admit_out"
for i in $(seq 1 24); do touch "$admit_out/concord-backup-${yesterday}T01$(printf '%04d' "$i")Z.tar.gz"; done
STUB_AVAILABLE_BYTES=999999999999 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 && ! -s "$WORK/calls" && -z "$(find "$admit_out" -name '.staging*')" ]] \
  && pass "24 regular archives refuse before probes or staging" || fail "24 archives rc=$rc calls=$(cat "$WORK/calls")"
touch "$admit_out/concord-backup-${yesterday}T011111Z.tar.gz"
STUB_AVAILABLE_BYTES=999999999999 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 && ! -s "$WORK/calls" ]] && pass "25 regular archives also refuse" || fail "25 archives rc=$rc"

fixture bundled
admit_out="$WORK/admit-links"
mkdir -m 700 "$admit_out"
for i in $(seq 1 23); do touch "$admit_out/concord-backup-${yesterday}T02$(printf '%04d' "$i")Z.tar.gz"; done
ln -s /etc/passwd "$admit_out/concord-backup-${yesterday}T021111Z.tar.gz"
mkdir "$admit_out/concord-backup-${yesterday}T021112Z.tar.gz"
touch "$admit_out/concord-backup-20200101T000000Z.tar.gz"
run_fn _backup_begin "$admit_out" >/dev/null 2>&1 \
  && pass "only regular archives within their limit count toward 24" || fail "23 archives and a link were refused"

fixture bundled
admit_out="$WORK/admit-space"
mkdir -m 700 "$admit_out"
STUB_PG_BYTES=5 STUB_MINIO_BYTES=7 STUB_AVAILABLE_BYTES=1073741848 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
[[ $rc -eq 0 && "$(grep -c -- '--entrypoint du' "$WORK/calls")" == 1 ]] && pass "bundled backup includes MinIO bytes in exact space admission" || fail "bundled exact rc=$rc calls=$(cat "$WORK/calls")"

fixture byo-s3
admit_out="$WORK/admit-byo"
mkdir -m 700 "$admit_out"
STUB_PG_BYTES=5 STUB_MINIO_BYTES=bad STUB_AVAILABLE_BYTES=1073741834 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
[[ $rc -eq 0 ]] && ! grep -q -- '--entrypoint du' "$WORK/calls" && pass "BYO S3 excludes bundled storage from admission" || fail "BYO admission rc=$rc calls=$(cat "$WORK/calls")"

fixture bundled
admit_out="$WORK/admit-refuse"
mkdir -m 700 "$admit_out"
for bad in bad 999999999999999999999999999999999999; do
  : >"$WORK/calls"
  STUB_PG_BYTES="$bad" STUB_AVAILABLE_BYTES=999999999999 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
  err="$(STUB_PG_BYTES="$bad" STUB_AVAILABLE_BYTES=999999999999 run_fn verb_backup --out "$admit_out" 2>&1 >/dev/null)"
  if [[ "$bad" == bad ]]; then want='not numeric'; label='non-numeric source size refuses with a parse error before copy'
  else want='insufficient free space'; label='oversized source size refuses for lack of free space before copy'; fi
  [[ $rc -ne 0 && -z "$(find "$admit_out" -name '.staging*')" && "$err" == *"$want"* ]] && ! grep -Eq 'pg_dump|entrypoint tar' "$WORK/calls" \
    && pass "$label" || fail "bad source=$bad rc=$rc err=$err calls=$(cat "$WORK/calls")"
done
: >"$WORK/calls"
STUB_PG_BYTES=5 STUB_MINIO_BYTES=7 STUB_AVAILABLE_BYTES=1073741847 run_fn verb_backup --out "$admit_out" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 && -z "$(find "$admit_out" -name '.staging*')" ]] && ! grep -Eq 'pg_dump|entrypoint tar' "$WORK/calls" \
  && pass "insufficient free space refuses before staging" || fail "low space rc=$rc calls=$(cat "$WORK/calls")"

# ── bundled backup ────────────────────────────────────────────────────
fixture bundled
out="$(run_fn verb_backup --out "$WORK/bk" --json 2>/dev/null)"; rc=$?
name="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["schema"]==1 and d["ok"] is True; print(d["archive"])' "$out" 2>/dev/null)"
archive="$WORK/bk/$name"
if [[ $rc -eq 0 && "$name" =~ ^concord-backup-[0-9]{8}T[0-9]{6}Z\.tar\.gz\.sealed$ && -f "$archive" ]]; then
  pass "backup --json names the archive it wrote"
else
  fail "backup --json rc=$rc out=$out"
fi
[[ "$(stat -c %a "$archive" 2>/dev/null)" == 600 && "$(stat -c %a "$WORK/bk")" == 700 ]] \
  && pass "archive is 0600 inside a 0700 directory" \
  || fail "modes: archive $(stat -c %a "$archive" 2>/dev/null) dir $(stat -c %a "$WORK/bk")"
opened "$archive" "$WORK/x1"
python3 - "$WORK/x1" <<'PY' && pass "manifest records release, mode and correct checksums for all three parts" || fail "manifest wrong"
import hashlib, json, os, sys
d = sys.argv[1]
m = json.load(open(os.path.join(d, "manifest.json")))
assert m["release"] == "v9.9.9" and m["storage_mode"] == "bundled"
assert set(m["parts"]) == {"postgres.dump", "minio.tar", "env"}
for n, h in m["parts"].items():
    assert hashlib.sha256(open(os.path.join(d, n), "rb").read()).hexdigest() == h
assert open(os.path.join(d, "postgres.dump")).read() == "PGDUMP-DATA"
PY
[[ -z "$(find "$WORK/bk" -name '.staging*' -o -name '*.partial')" ]] \
  && pass "backup leaves no staging or partial files" || fail "backup left staging files"

# ── restore round trip ────────────────────────────────────────────────
: >"$WORK/calls"
restore_output="$(run_fn verb_restore "$archive" --confirm 2>&1)"; rc=$?
call_line() { grep -n -m1 -- "$1" "$WORK/calls" | cut -d: -f1; }
order_ok=true
prev=0
for pattern in '^compose stop$' '^compose up -d redis$' '^compose up -d postgres$' \
  '^compose exec -T postgres pg_restore ' '^docker run ' '^compose down$' '^main up$' '^main health$'; do
  line="$(call_line "$pattern")"
  [[ -n "$line" && "$line" -gt "$prev" ]] || order_ok=false
  prev="${line:-0}"
done
if [[ $rc -eq 0 && "$order_ok" == true ]]; then
  pass "restore stops, restores Postgres and MinIO, removes containers without volume flags, then runs up and health"
else
  fail "restore rc=$rc calls=$(cat "$WORK/calls")"
fi
IFS=: read -r owner_name _ _ _ _ owner_home _ < <(getent passwd "$STUB_OWNER_UID")
owner_cmd="-u $owner_name -- env HOME=$owner_home $ROOT/infrastructure/deploy/concord-selfhost"
if [[ $rc -eq 0 && "$(grep -c '^runuser ' "$WORK/calls")" == 2 ]] \
  && [[ "$(grep -A1 -xF "runuser $owner_cmd up" "$WORK/calls" | tail -1)" == 'main up' ]] \
  && [[ "$(grep -A1 -xF "runuser $owner_cmd health" "$WORK/calls" | tail -1)" == 'main health' ]]; then
  pass "restore runs up and health as the deploy directory owner"
else
  fail "restore did not switch to the deploy owner calls=$(cat "$WORK/calls")"
fi
[[ "$(cat "$WORK/restored.dump")" == PGDUMP-DATA && "$(cat "$WORK/restored.minio")" == MINIO-DATA ]] \
  && pass "restore feeds the archived dump and MinIO data back" || fail "restored data differs"
restored_jwt="$(awk -F= '$1 == "JWT_SECRET" { print $2 }' "$ROOT/.env")"
if [[ $rc -eq 0 && "$restored_jwt" =~ ^[[:xdigit:]]{64}$ && "$restored_jwt" != archive-jwt-secret \
  && "$(awk -F= '$1 != "JWT_SECRET" { print }' "$ROOT/.env")" == 'POSTGRES_PASSWORD=x' \
  && "$(stat -c %a "$ROOT/.env")" == 600 && "$restore_output" != *archive-jwt-secret* ]]; then
  pass "restore rotates only JWT_SECRET without exposing it and preserves .env mode"
else
  fail "restore did not safely rotate JWT_SECRET rc=$rc env=$(sed 's/JWT_SECRET=.*/JWT_SECRET=<redacted>/' "$ROOT/.env")"
fi

: >"$WORK/calls"
after_down_output="$(STUB_AFTER_DOWN=1 run_fn verb_restore "$archive" --confirm --json 2>"$WORK/after-down.err")"; rc=$?
if [[ $rc -eq 0 && "$after_down_output" == *'"ok":true'* ]] && grep -qx 'main health' "$WORK/calls"; then
  pass "restore after down reaches healthy guarded startup"
else
  fail "restore after down rc=$rc out=$after_down_output err=$(cat "$WORK/after-down.err")"
fi

: >"$WORK/calls"
cleanup_output="$(STUB_DOWN_RC=1 run_fn verb_restore "$archive" --confirm --json 2>"$WORK/down-failure.err")"; rc=$?
if [[ $rc -ne 0 && "$cleanup_output" == *'"ok":false'* ]] \
  && grep -q 'cannot remove restore containers before guarded startup' "$WORK/down-failure.err" \
  && ! grep -q '^main ' "$WORK/calls"; then
  pass "teardown failure returns an incomplete restore and leaves applications down"
else
  fail "teardown failure rc=$rc out=$cleanup_output err=$(cat "$WORK/down-failure.err") calls=$(cat "$WORK/calls")"
fi

# A pending marker blocks ordinary startup, but another verified archive can
# take over, so one bad archive never locks the server.
marker="$ROOT/.concord-erasure-recovery-quarantine"
err="$(run_fn _erasure_recovery_refuse_quarantine 2>&1)"; rc=$?
if [[ $rc -ne 0 && "$err" == *'interrupted restore is pending'* ]]; then
  pass "interrupted legacy restore blocks normal startup"
else
  fail "interrupted legacy restore allowed startup rc=$rc err=$err"
fi
[[ "$(stat -c %a "$marker")" == 644 ]] \
  && pass "the deploy user can read the marker that a root restore leaves" \
  || fail "restore marker mode is $(stat -c %a "$marker")"
printf 'pending-restore %064d\n' 0 >"$marker"
: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
if [[ $rc -eq 0 && ! -e "$marker" ]] && grep -qx 'main up' "$WORK/calls"; then
  pass "another verified archive takes over an interrupted restore"
else
  fail "another archive could not take over rc=$rc calls=$(cat "$WORK/calls")"
fi
for bad in 'pending-restore 00' "pending-restore $(printf '%064d' 0) extra" 'Erasure recovery requires independently sealed verification before startup.'; do
  printf '%s\n' "$bad" >"$marker"
  if run_fn _erasure_recovery_quarantine "$(printf '%064d' 1)" >/dev/null 2>&1 \
      || [[ "$(cat "$marker")" != "$bad" ]]; then
    fail "an archive replaced a marker that is not a pending restore: $bad"
  else
    pass "an archive cannot replace a marker that is not a pending restore"
  fi
done
rm -f -- "$marker"
# The same archive also retries its own interrupted restore.
STUB_DOWN_RC=1 run_fn verb_restore "$archive" --confirm >/dev/null 2>&1 || true
restored_jwt="$(awk -F= '$1 == "JWT_SECRET" { print $2 }' "$ROOT/.env")"

: >"$WORK/calls"
retry_output="$(run_fn verb_restore "$archive" --confirm 2>&1)"; rc=$?
retry_jwt="$(awk -F= '$1 == "JWT_SECRET" { print $2 }' "$ROOT/.env")"
if [[ $rc -eq 0 && "$retry_jwt" =~ ^[[:xdigit:]]{64}$ && "$retry_jwt" != "$restored_jwt" \
  && "$retry_output" != *archive-jwt-secret* ]]; then
  pass "restore retry accepts the prior rotation and rotates JWT_SECRET again"
else
  fail "restore retry did not rotate JWT_SECRET safely rc=$rc"
fi

# A scoped current database is refused before pg_restore can replace it. The
# quarantine intentionally survives; this test-only removal isolates following
# legacy cases and is not a recovery release mechanism.
: >"$WORK/calls"
err="$(STUB_ERASURE_SCOPE_BEFORE=scoped run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && -f "$ROOT/.concord-erasure-recovery-quarantine" ]] \
  && ! grep -q '^compose exec -T postgres pg_restore ' "$WORK/calls" \
  && ! grep -q '^main up$' "$WORK/calls" \
  && [[ "$err" == *'deployment remains closed'* ]]; then
  pass "current scoped history blocks restore before replacing the database"
else
  fail "current scoped restore gate rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi

: >"$WORK/calls"
if run_fn verb_restore "$archive" --confirm >/dev/null 2>&1 || grep -q '^compose stop$' "$WORK/calls"; then
  fail "a matching archive bypassed scoped quarantine"
else
  pass "even a matching retry cannot clear scoped quarantine"
fi
rm -f -- "$ROOT/.concord-erasure-recovery-quarantine"

# The restore creates quarantine before stopping the old state, verifies both
# sides of the swap, and never reaches owner startup when the incoming dump has
# scoped history. Remove the test fixture's quarantine afterwards; production
# requires independently sealed recovery evidence, which this wrapper cannot
# supply.
: >"$WORK/calls"
err="$(STUB_ERASURE_SCOPE_AFTER=scoped run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && -f "$ROOT/.concord-erasure-recovery-quarantine" ]] \
  && grep -q '^compose exec -T postgres pg_restore ' "$WORK/calls" \
  && ! grep -q '^main up$' "$WORK/calls" \
  && [[ "$err" == *'deployment remains closed'* ]]; then
  pass "incoming scoped history leaves restore quarantined before guarded startup"
else
  fail "scoped restore gate rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi
rm -f -- "$ROOT/.concord-erasure-recovery-quarantine"

# Order of the default-grant steps around pg_restore.
: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
limit_line="$(call_line '^sql revoke defaults$')"
restore_line="$(call_line '^compose exec -T postgres pg_restore ')"
if [[ $rc -eq 0 && -n "$limit_line" && "$limit_line" -lt "$restore_line" ]] \
  && ! grep -q '^sql grant defaults$' "$WORK/calls"; then
  pass "the default-grant step runs before pg_restore"
else
  fail "default grants rc=$rc calls=$(cat "$WORK/calls")"
fi
: >"$WORK/calls"
STUB_DEFAULTS_RC=1 run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
if [[ $rc -ne 0 ]] && ! grep -q 'pg_restore\|^main up$' "$WORK/calls"; then
  pass "restore stops when the default-grant step fails"
else
  fail "default grants failure rc=$rc calls=$(cat "$WORK/calls")"
fi
: >"$WORK/calls"
STUB_PG_RESTORE_RC=1 run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
grant_line="$(call_line '^sql grant defaults$')"
if [[ $rc -ne 0 && -n "$grant_line" && "$grant_line" -gt "$(call_line '^compose exec -T postgres pg_restore ')" ]] \
  && ! grep -q '^main up$' "$WORK/calls"; then
  pass "a failed pg_restore sets the default grants and keeps the stack stopped"
else
  fail "failed pg_restore rc=$rc calls=$(cat "$WORK/calls")"
fi

# A database restore can resurrect a refresh token that was revoked after the
# backup. Revoke every restored active token before either application plane
# restarts, and keep the stack stopped if that write fails.
: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
restore_line="$(grep -n '^compose exec -T postgres pg_restore ' "$WORK/calls" | cut -d: -f1)"
revoke_line="$(grep -n -F "UPDATE refresh_tokens SET revoked_at = now() - interval '1 hour' WHERE revoked_at IS NULL" "$WORK/calls" | cut -d: -f1)"
start_line="$(grep -n '^main up$' "$WORK/calls" | cut -d: -f1)"
if [[ $rc -eq 0 && -n "$revoke_line" && "$restore_line" -lt "$revoke_line" && "$revoke_line" -lt "$start_line" ]] \
  && grep -Fq "UPDATE refresh_tokens SET revoked_at = now() - interval '1 hour' WHERE revoked_at IS NULL" "$WORK/calls"; then
  pass "restore revokes active refresh tokens after PostgreSQL restore and before startup"
else
  fail "refresh-token revocation ordering rc=$rc calls=$(cat "$WORK/calls")"
fi

: >"$WORK/calls"
err="$(STUB_REFRESH_REVOKE_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 ]] && ! grep -q '^main up$' "$WORK/calls"; then
  pass "refresh-token revocation failure leaves the stack stopped"
else
  fail "refresh-token revocation failure rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi


: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
revoke_calls="$(grep -c -F "UPDATE refresh_tokens SET revoked_at = now() - interval '1 hour' WHERE revoked_at IS NULL" "$WORK/calls")"
start_calls="$(grep -c '^main up$' "$WORK/calls")"
if [[ $rc -eq 0 && "$revoke_calls" -eq 1 && "$start_calls" -eq 1 ]]; then
  pass "restore retry revokes refresh tokens and starts the stack"
else
  fail "refresh-token revocation retry rc=$rc calls=$(cat "$WORK/calls")"
fi

# PostgreSQL restore also revives opaque Redis capabilities. The purge clears
# only the ten auth-related key families (nine opaque bearer
# families plus the credential-epoch cache), then repeats the Lua readback so a
# restore never starts applications while any selected key remains.
redis_prefixes=(
  admin_session admin_enroll admin_login_challenge admin_enroll_challenge
  admin_server_stepup ws_ticket recovery_code email_verify sso_token cred_epoch
)
: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
postgres_revoke_line="$(grep -n -F "UPDATE refresh_tokens SET revoked_at = now() - interval '1 hour' WHERE revoked_at IS NULL" "$WORK/calls" | cut -d: -f1)"
redis_start_line="$(grep -n '^compose up -d redis$' "$WORK/calls" | cut -d: -f1)"
redis_ping_line="$(grep -Ein 'redis-cli.* ping' "$WORK/calls" | head -1 | cut -d: -f1)"
redis_eval_lines="$(grep -Ein 'redis-cli.* eval' "$WORK/calls" | cut -d: -f1)"
main_up_line="$(grep -n '^main up$' "$WORK/calls" | cut -d: -f1)"
redis_eval_count="$(printf '%s\n' "$redis_eval_lines" | sed '/^$/d' | wc -l | tr -d ' ')"
prefixes_present=true
for prefix in "${redis_prefixes[@]}"; do
  grep -Fq "${prefix}:" "$WORK/calls" || prefixes_present=false
done
first_eval_line="$(printf '%s\n' "$redis_eval_lines" | head -1)"
if [[ $rc -eq 0 && "$prefixes_present" == true && "$redis_eval_count" -eq 2 \
  && "$redis_start_line" -lt "$redis_ping_line" && "$redis_ping_line" -lt "$postgres_revoke_line" \
  && "$postgres_revoke_line" -lt "$first_eval_line" && "$first_eval_line" -lt "$main_up_line" ]]; then
  pass "restore purges only opaque auth Redis keys with two clean readbacks before startup"
else
  fail "opaque Redis purge ordering rc=$rc calls=$(cat "$WORK/calls")"
fi

redis_failure_case() { # LABEL STUB — any purge failure leaves the stack stopped.
  : >"$WORK/calls"
  case "$2" in
    start) err="$(STUB_REDIS_START_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$? ;;
    ping) err="$(STUB_REDIS_PING_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$? ;;
    eval) err="$(STUB_REDIS_EVAL_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$? ;;
    malformed) err="$(STUB_REDIS_PURGE_OUTPUT=not-a-count run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$? ;;
    nonzero) err="$(STUB_REDIS_VERIFY_OUTPUT=0:1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$? ;;
  esac
  if [[ $rc -ne 0 && "$err" == *'DO NOT run concord-selfhost up'* ]] && ! grep -q '^main up$' "$WORK/calls"; then
    pass "opaque Redis purge refuses $1 without starting applications"
  else
    fail "opaque Redis purge $1 rc=$rc calls=$(cat "$WORK/calls")"
  fi
}
redis_failure_case "a Redis start failure" start
redis_failure_case "a Redis PING failure" ping
redis_failure_case "a Redis EVAL failure" eval
redis_failure_case "a malformed Redis EVAL count" malformed
redis_failure_case "a nonzero Redis EVAL count" nonzero

: >"$WORK/calls"
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
redis_eval_count="$(grep -Eic 'redis-cli.* eval' "$WORK/calls")"
retry_start_calls="$(grep -c '^main up$' "$WORK/calls")"
if [[ $rc -eq 0 && "$redis_eval_count" -eq 2 && "$retry_start_calls" -eq 1 ]]; then
  pass "opaque Redis purge retry clears both passes and starts applications"
else
  fail "opaque Redis purge retry rc=$rc calls=$(cat "$WORK/calls")"
fi

: >"$WORK/calls"
env_before="$(cksum <"$ROOT/.env")"
err="$(STUB_COMPOSE_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && "$err" == *'nothing was restored'* && "$(cksum <"$ROOT/.env")" == "$env_before" ]] \
  && ! compgen -G "$ROOT/.env.restore.*" >/dev/null && ! grep -q 'pg_restore\|^main up$' "$WORK/calls"; then
  pass "a stop failure keeps .env, removes the staged copy and restores nothing"
else
  fail "stop failure rc=$rc err=$err calls=$(cat "$WORK/calls")"
fi

if [[ ! -e "$marker" ]] && run_fn _erasure_recovery_refuse_quarantine >/dev/null 2>&1; then
  pass "a stop failure clears the marker it created, so the old data can start"
else
  fail "a stop failure left the server locked"
fi
printf 'pending-restore %064d\n' 0 >"$marker"
err="$(STUB_COMPOSE_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
if [[ $rc -ne 0 && "$err" == *'still pending'* ]] && ! run_fn _erasure_recovery_refuse_quarantine >/dev/null 2>&1; then
  pass "a stop failure keeps an inherited pending marker"
else
  fail "a stop failure released an earlier interrupted restore rc=$rc err=$err"
fi
run_fn verb_restore "$archive" --confirm >/dev/null 2>&1; rc=$?
if [[ $rc == 0 && ! -e "$marker" ]]; then
  pass "restore succeeds after a stop failure"
else
  fail "stop failure retry rc=$rc"
fi


# ── restore refusals: nothing is stopped ──────────────────────────────
refuse_case() { # LABEL ARCHIVE
  : >"$WORK/calls"
  local env_before
  env_before="$(cksum <"$ROOT/.env")"
  run_fn verb_restore "$2" --confirm >/dev/null 2>&1; rc=$?
  if [[ $rc -ne 0 ]] && ! grep -q '^compose stop' "$WORK/calls" \
    && [[ "$(cksum <"$ROOT/.env")" == "$env_before" ]] && ! compgen -G "$ROOT/.env.restore.*" >/dev/null; then
    pass "restore refuses $1 before stopping anything"
  else fail "restore $1 rc=$rc calls=$(cat "$WORK/calls")"; fi
}
repack() { # DIR OUT
  tar -C "$1" -czf "$WORK/repacked" . && seal_file "$WORK/repacked" "$2"
}
refresh_env_checksum() { # DIR — make an intentionally altered test archive internally consistent.
  python3 - "$1" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
p = os.path.join(d, "manifest.json")
m = json.load(open(p))
m["parts"]["env"] = hashlib.sha256(open(os.path.join(d, "env"), "rb").read()).hexdigest()
with open(p, "w") as out:
    json.dump(m, out, sort_keys=True, separators=(",", ":"))
PY
}
cp -r "$WORK/x1" "$WORK/x2"; printf 'tampered' >"$WORK/x2/postgres.dump"; repack "$WORK/x2" "$WORK/tampered.tar.gz"
refuse_case "a checksum mismatch" "$WORK/tampered.tar.gz"
cp -r "$WORK/x1" "$WORK/x3"; printf 'extra' >"$WORK/x3/surprise"; repack "$WORK/x3" "$WORK/extra.tar.gz"
refuse_case "an unlisted file" "$WORK/extra.tar.gz"
cp -r "$WORK/x1" "$WORK/x4"; rm "$WORK/x4/env"; ln -s /etc/passwd "$WORK/x4/env"; repack "$WORK/x4" "$WORK/link.tar.gz"
refuse_case "a symlink entry" "$WORK/link.tar.gz"
printf 'v1.0.0\n' >"$ROOT/VERSION"
refuse_case "a different release" "$archive"
printf 'v9.9.9\n' >"$ROOT/VERSION"
printf 'POSTGRES_PASSWORD=other\n' >"$ROOT/.env"
refuse_case "a different .env" "$archive"
printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=archive-jwt-secret\n' >"$ROOT/.env" # pragma: allowlist secret
cp -r "$WORK/x1" "$WORK/x-jwt-missing"; printf 'POSTGRES_PASSWORD=x\n' >"$WORK/x-jwt-missing/env"
refresh_env_checksum "$WORK/x-jwt-missing"; repack "$WORK/x-jwt-missing" "$WORK/jwt-missing.tar.gz"
refuse_case "an archive missing JWT_SECRET" "$WORK/jwt-missing.tar.gz"
cp -r "$WORK/x1" "$WORK/x-jwt-duplicate"; printf 'JWT_SECRET=duplicate\n' >>"$WORK/x-jwt-duplicate/env"
refresh_env_checksum "$WORK/x-jwt-duplicate"; repack "$WORK/x-jwt-duplicate" "$WORK/jwt-duplicate.tar.gz"
refuse_case "an archive with duplicate JWT_SECRET values" "$WORK/jwt-duplicate.tar.gz"
printf 'POSTGRES_PASSWORD=x\n' >"$ROOT/.env"
refuse_case "an install missing JWT_SECRET" "$archive"
printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=archive-jwt-secret\nexport JWT_SECRET=archive-jwt-secret\n' >"$ROOT/.env"
refuse_case "an install with a second, exported JWT_SECRET" "$archive"
printf 'POSTGRES_PASSWORD=x\n  JWT_SECRET=archive-jwt-secret\n' >"$ROOT/.env"
refuse_case "an install with only an indented JWT_SECRET" "$archive"
printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=archive-jwt-secret\n' >"$ROOT/.env" # pragma: allowlist secret
STUB_MODE=byo-s3 refuse_case "a storage-mode mismatch" "$archive"
printf 'not a tarball' >"$WORK/junk" && seal_file "$WORK/junk" "$WORK/junk.tar.gz"
refuse_case "a non-archive" "$WORK/junk.tar.gz"
python3 - "$WORK/x1" "$WORK/escape.tar.gz" <<'PY'
import os, sys, tarfile
src, out = sys.argv[1:3]
with tarfile.open(out, "w:gz") as t:
    for n in os.listdir(src):
        t.add(os.path.join(src, n), arcname="./" + n)
    t.add(os.path.join(src, "env"), arcname="../escape a")
PY
seal_file "$WORK/escape.tar.gz" "$WORK/escape.sealed"
refuse_case "a parent-path entry" "$WORK/escape.sealed"
repack "$WORK/x1" "$WORK/control.sealed"
STUB_ARCHIVE_KEY="$(printf 'a%.0s' {1..64})" refuse_case "a wrong archive key" "$WORK/control.sealed"
STUB_ARCHIVE_KEY='' refuse_case "an empty archive key" "$WORK/control.sealed"
head -c -1 "$archive" >"$WORK/cut.sealed"
refuse_case "a cut archive" "$WORK/cut.sealed"
tar -C "$WORK/x1" -czf "$WORK/plain.tar.gz" .
refuse_case "an unencrypted archive" "$WORK/plain.tar.gz"

# ── a failure after the stop says the stack is stopped ────────────────
: >"$WORK/calls"
err="$(STUB_DOCKER_RC=1 run_fn verb_restore "$archive" --confirm 2>&1 >/dev/null)"; rc=$?
[[ $rc -ne 0 && "$err" == *'MinIO restore failed'* && "$err" == *'stack is stopped'* ]] \
  && ! grep -Eq '^compose down$|^main up$' "$WORK/calls" \
  && pass "a MinIO restore failure says the stack is stopped and does not start it" \
  || fail "MinIO failure rc=$rc err=$err"

# ── root writes only below directories that no other account can change ─
err="$(STUB_TRUSTED_PATH=0 run_fn verb_backup --out "$WORK/untrusted" 2>&1 >/dev/null)"; rc=$?
[[ $rc -ne 0 && "$err" == *'every parent belongs to root'* && -z "$(ls -A "$WORK/untrusted" 2>/dev/null)" ]] \
  && pass 'root refuses a backup directory below an untrusted parent' || fail "untrusted parent rc=$rc err=$err"
err="$(STUB_TRUSTED_PATH=0 STUB_OWNER_UID=0 run_fn verb_backup_key confirm 2>&1 >/dev/null)"; rc=$?
[[ $rc -ne 0 && "$err" == *'install path'* ]] \
  && pass 'confirm refuses a root timer on an install path that another account can change' || fail "untrusted timer rc=$rc err=$err"

# ── --out never loosens or tightens a directory it did not create ─────
fixture bundled
mkdir -m 755 "$WORK/shared"
run_fn verb_backup --out "$WORK/shared" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 && "$(stat -c %a "$WORK/shared")" == 755 && -z "$(ls -A "$WORK/shared")" && ! -s "$WORK/calls" ]] \
  && pass "backup refuses an existing directory open to others and leaves its mode alone" \
  || fail "--out shared rc=$rc mode=$(stat -c %a "$WORK/shared")"

# ── BYO S3 backup has no MinIO part ───────────────────────────────────
fixture byo-s3
out="$(run_fn verb_backup --out "$WORK/bk2" --json 2>/dev/null)"
name="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive"])' "$out" 2>/dev/null)"
if [[ -n "$name" ]] && opened "$WORK/bk2/$name" "$WORK/x-byo" && [[ -f "$WORK/x-byo/env" && ! -e "$WORK/x-byo/minio.tar" ]] && ! grep -q '^docker' "$WORK/calls"; then
  pass "BYO S3 backup skips MinIO"
else
  fail "BYO S3 backup out=$out calls=$(cat "$WORK/calls")"
fi

# ── a git checkout is identified by its commit, not VERSION ───────────
fixture bundled
git -C "$ROOT" init -q && git -C "$ROOT" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m one
commit="$(git -C "$ROOT" rev-parse HEAD)"
out="$(run_fn verb_backup --out "$WORK/bk4" --json 2>/dev/null)"
name="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["archive"])' "$out" 2>/dev/null)"
opened "$WORK/bk4/$name" "$WORK/x-git"
got="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["release"])' <"$WORK/x-git/manifest.json" 2>/dev/null)"
[[ -n "$commit" && "$got" == "$commit" ]] && pass "a git checkout records its commit even when VERSION exists" \
  || fail "release in git checkout: got=$got want=$commit"

# ── as root, the commit is read as the deploy owner ───────────────────
fixture bundled
git -C "$ROOT" init -q && git -C "$ROOT" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m one
commit="$(git -C "$ROOT" rev-parse HEAD)"
: >"$WORK/calls"
got="$(RESTORE_OWNER=deployer run_fn _backup_release 2>/dev/null)"
if [[ -n "$commit" && "$got" == "$commit" ]] && grep -qxF "runuser -u deployer -- git -C $ROOT rev-parse HEAD" "$WORK/calls"; then
  pass "as root, a git checkout's commit is read as the deploy owner"
else
  fail "root release: got=$got want=$commit calls=$(cat "$WORK/calls")"
fi
# A root-owned package tree has no owner-derived account. Git runs directly,
# and restore separately requires the configured deployment identity.
: >"$WORK/calls"
got="$(STUB_OWNER_UID=0 run_fn _backup_release 2>/dev/null)"
if [[ -n "$commit" && "$got" == "$commit" && ! -s "$WORK/calls" ]]; then
  pass "a root-owned package checkout does not infer an account for git"
else
  fail "root-owned release got=$got want=$commit calls=$(cat "$WORK/calls")"
fi

# ── an unreadable checkout refuses instead of falling back to VERSION ─
fixture bundled
printf 'gitdir: %s\n' "$WORK/no-such-gitdir" >"$ROOT/.git"
echo 9.9.9 >"$ROOT/VERSION"
got="$(STUB_ROOT=0 run_fn _backup_release 2>/dev/null)"
[[ -z "$got" ]] && pass "a git checkout whose commit cannot be read gives no release, not VERSION" \
  || fail "unreadable checkout release: got=$got"
rm -f -- "$ROOT/.git"

# ── failed dump writes no archive ─────────────────────────────────────
fixture bundled
STUB_COMPOSE_RC=1 run_fn verb_backup --out "$WORK/bk3" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 && -z "$(find "$WORK/bk3" -mindepth 1 2>/dev/null)" ]] \
  && pass "a failed pg_dump leaves no archive or staging" || fail "failed dump rc=$rc left: $(find "$WORK/bk3" -mindepth 1)"

# ── encryption (#868) ─────────────────────────────────────────────────
fixture bundled
MARK=synthetic-secret-marker
printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=%s\n' "$MARK" >"$ROOT/.env"  # pragma: allowlist secret -- a made-up fixture value
nokey="$WORK/no-key"; mkdir -m 700 "$nokey"
mv "$KEYS/current.pub" "$WORK/current.pub"
for state in 'init --export-dir DIR' confirm; do
  : >"$WORK/calls"
  [[ "$state" == confirm ]] && cp "$WORK/current.pub" "$KEYS/pending.pub"
  err="$(RUN_ERREXIT=1 run_fn verb_backup --out "$nokey" 2>&1 >/dev/null)"; rc=$?
  if [[ $rc -ne 0 && ! -s "$WORK/calls" && -z "$(ls -A "$nokey")" \
    && "$err" == *"sudo $(printf '%q' "$ROOT/infrastructure/deploy/concord-selfhost") backup-key $state"* ]]; then
    pass "without a confirmed key, backup refuses before any call and prints backup-key $state"
  else
    fail "backup without a key ($state) rc=$rc err=$err calls=$(cat "$WORK/calls")"
  fi
done
[[ "$(run_fn _backup_health)" == backup_key_missing ]] && pass "health warns about a missing key" || fail "no missing-key warning"
rm "$KEYS/pending.pub"; mv "$WORK/current.pub" "$KEYS/current.pub"

# Kill backup and restore at each step: no file may hold the marker text.
grep -q -- 'docker run --rm --log-driver none --network none -u 0 ' "$DEPLOY/selfhost-backup.sh" \
  && pass "Docker keeps no log of the object store" || fail "the object store stream goes to a container log"
kill_case() { # LABEL SEAM ARGS... — SEAM is the function that kills the run
  local label="$1" seam="$2" left; shift 2
  (
    eval "real_$(declare -f run_fn)"
    export KILL_SEAM="$seam"
    run_killed() { # shellcheck disable=SC2317
      real_run_fn _killed "$@"
    }
    # shellcheck disable=SC2317,SC2329
    _killed() {
      KILL_PID="$BASHPID"
      case "$KILL_SEAM" in
        create) _backup_tool() { [[ "$1" == create ]] && kill -9 "$KILL_PID" "$BASHPID"; python3 -I -B "$DEPLOY/selfhost-backup-archive.py" "$STATE" "$KEYS" "$@"; } ;;
        dump) docker() { case "$*" in *'--entrypoint du '*) echo '1 /data' ;; *) kill -9 "$KILL_PID"; command sleep 1 ;; esac; } ;;
        *) eval "$KILL_SEAM() { kill -9 \$KILL_PID \$BASHPID; }" ;;
      esac
      if [[ "$1" == verb_restore ]]; then "$@" < <(archive_key "$2"); else "$@"; fi
    }
    TMPDIR="$WORK/tmp" run_killed "$@"
  ) >/dev/null 2>&1
  left="$(grep -rlE "$MARK|PGDUMP-DATA|MINIO-DATA" "$WORK/killed" "$WORK/tmp" "$ROOT" 2>/dev/null | grep -v "^$ROOT/.env")"
  if [[ -z "$left" && -n "$(find "$WORK/killed" "$WORK/tmp" -mindepth 1 -name '*staging*' -o -mindepth 1 -name 'tmp.*')" ]]; then
    pass "a run killed $label leaves staging but nothing readable"
  else
    fail "killed $label readable=$left staging=$(ls -A "$WORK/killed" "$WORK/tmp")"
  fi
}
mkdir -m 700 "$WORK/killed" "$WORK/tmp"
kill_case 'after the database dump' dump verb_backup --out "$WORK/killed"
kill_case 'before the archive is sealed' create verb_backup --out "$WORK/killed"
name="$(run_fn verb_backup --out "$WORK/killed" --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["archive"])')"
[[ -n "$name" && -z "$(find "$WORK/killed" -name '.*' -mindepth 1)" ]] \
  && pass "the next backup removes the staging of a killed one" || fail "stale staging: $(ls -A "$WORK/killed")"
kill_case 'during restore' _erasure_recovery_quarantine verb_restore "$WORK/killed/$name" --confirm
compgen -G "$ROOT/.env.restore.*" >/dev/null || fail "the killed restore left no .env copy to clean up"
printf 'POSTGRES_PASSWORD=x\nJWT_SECRET=%s\n' "$MARK" >"$ROOT/.env"  # pragma: allowlist secret -- a made-up fixture value
out="$(run_fn verb_restore "$WORK/killed/$name" --confirm 2>&1)"; rc=$?
[[ $rc -eq 0 ]] && ! compgen -G "$ROOT/.env.restore.*" >/dev/null \
  && pass "the next restore removes the .env copy of a killed one" || fail "restore after a kill rc=$rc out=$out"
[[ "$out" == *'openssl pkeyutl -decrypt'* && "$out" == *'brew --prefix openssl@3'* && "$out" != *"$(archive_key "$WORK/killed/$name")"* ]] \
  && pass "restore prints the command for the key machine, never the archive key" || fail "restore prompt: $out"

# ── the key is created, moved, proven, and then used ──────────────────
fixture bundled
STUB_OWNER_UID=0
export_dir="$WORK/export"; mkdir -m 700 "$export_dir"
mkdir "$WORK/bin"; printf '#!/bin/sh\necho "systemctl $*" >>"%s"\n' "$WORK/calls" >"$WORK/bin/systemctl"; chmod 755 "$WORK/bin/systemctl"
PATH="$WORK/bin:$PATH"
phrase='correct horse battery'   # pragma: allowlist secret -- a made-up fixture value
export CONCORD_BACKUP_KEY_DIR_OVERRIDE="$WORK/keys2" CONCORD_BACKUP_STATE_DIR_OVERRIDE="$WORK/state2"
# The state goes to the account that runs the suite, because only root can give files away.
# shellcheck disable=SC2317,SC2329
_key_verb() {
  _backup_tool() {
    [[ "$1" != key-confirm ]] || set -- key-confirm "$(id -u)"
    python3 -I -B "$DEPLOY/selfhost-backup-archive.py" "$BACKUP_STATE_DIR" "$BACKUP_KEY_DIR" "$@"
  }
  verb_backup_key "$@"
}
key_verb() { run_fn _key_verb "$@"; }
STUB_ROOT=0 key_verb init --export-dir "$export_dir" >/dev/null 2>&1 && fail "backup-key ran without root" || pass "backup-key needs root"
printf 'short\nshort\n' | key_verb init --export-dir "$export_dir" >/dev/null 2>&1
printf '%s\nother phrase here\n' "$phrase" | key_verb init --export-dir "$export_dir" >/dev/null 2>&1
[[ -z "$(ls -A "$export_dir")" && ! -e "$WORK/keys2" ]] && pass "a short or mistyped passphrase creates no key" || fail "a bad passphrase left a key"
printf '%s\n%s\n' "$phrase" "$phrase" | key_verb init --export-dir "$export_dir" >"$WORK/init.out" 2>&1; rc=$?
if [[ $rc -eq 0 && "$(head -n1 "$export_dir"/concord-backup-????????.pem)" =~ ^-----BEGIN\ ENCRYPTED\ [A-Z]+\ KEY-----$ ]] \
  && ! grep -rlq 'PRIVATE KEY' "$WORK/keys2" && [[ ! -e "$WORK/keys2/current.pub" ]]; then
  pass "init exports an encrypted private key and does not use it yet"
else
  fail "init rc=$rc out=$(cat "$WORK/init.out")"
fi
err="$(key_verb confirm 2>&1 </dev/null)"; rc=$?
[[ $rc -ne 0 && "$err" == *'to another machine first'* && ! -e "$WORK/keys2/current.pub" ]] \
  && pass "confirm refuses while the private key is still on the server" || fail "confirm with the key in place rc=$rc err=$err"
mv "$export_dir"/concord-backup-????????.pem "$WORK/moved.pem"
err="$(echo 0000 | key_verb confirm 2>&1)"; rc=$?
[[ $rc -ne 0 && "$err" == *'wrong code'* && ! -e "$WORK/keys2/current.pub" ]] \
  && pass "confirm refuses a wrong code" || fail "wrong code rc=$rc err=$err"
# answer — read the printed command from confirm and run it, as the operator does.
confirm_run() { # BACKUP_RC — stands in for the operator and the installed CLI
  : >"$WORK/calls"; : >"$WORK/confirm.err"
  printf '#!/bin/sh\necho "cli $*" >>"%s"\nexit %s\n' "$WORK/calls" "$1" >"$ROOT/infrastructure/deploy/concord-selfhost"
  chmod 755 "$ROOT/infrastructure/deploy/concord-selfhost"
  rm -f "$WORK/answer"; mkfifo "$WORK/answer"
  (
    for ((i = 0; i < 100; i++)); do grep -q mgf1 "$WORK/confirm.err" && break; command sleep 0.1; done
    printf '%s' "$phrase" >"$WORK/phrase"
    sed -n "s/.*echo '\\([^']*\\)'.*/\\1/p" "$WORK/confirm.err" | openssl base64 -d -A \
      | openssl pkeyutl -decrypt -inkey "$WORK/moved.pem" -passin "file:$WORK/phrase" "${OAEP[@]}"
    echo
  ) >"$WORK/answer" &
  key_verb confirm <"$WORK/answer" >"$WORK/confirm.out" 2>"$WORK/confirm.err"
}
confirm_run 1; rc=$?
[[ $rc -ne 0 && -e "$WORK/keys2/current.pub" ]] && grep -qx 'cli backup' "$WORK/calls" && ! grep -q 'systemctl \(enable\|start\)' "$WORK/calls" \
  && pass "a failed first backup leaves the removal of old backups off" || fail "failed first backup rc=$rc calls=$(cat "$WORK/calls") err=$(cat "$WORK/confirm.err")"
: >"$WORK/calls"
printf '#!/bin/sh\necho "cli $*" >>"%s"\n' "$WORK/calls" >"$ROOT/infrastructure/deploy/concord-selfhost"
key_verb confirm </dev/null >/dev/null 2>"$WORK/confirm.err"; rc=$?
if [[ $rc -eq 0 && "$(cat "$WORK/calls")" == $'cli backup\nsystemctl daemon-reload\nsystemctl enable --now concord-backup-expiry.timer\nsystemctl start concord-backup-expiry.service' ]] \
  && grep -qx 'User=root' "$WORK/units/concord-backup-expiry.service" && grep -qx 'Persistent=true' "$WORK/units/concord-backup-expiry.timer"; then
  pass "a second confirm needs no code, takes the backup, then turns on the hourly removal"
else
  fail "second confirm rc=$rc calls=$(cat "$WORK/calls") err=$(cat "$WORK/confirm.err")"
fi
printf '#!/bin/sh\n[ "$1" != start ]\n' >"$WORK/bin/systemctl"
key_verb confirm </dev/null >/dev/null 2>"$WORK/confirm.err"; rc=$?
[[ $rc -eq 0 ]] && grep -q 'removal is on, but its first pass has warnings' "$WORK/confirm.err" \
  && pass "a first pass with warnings does not say that the timer is off" || fail "first pass with warnings rc=$rc err=$(cat "$WORK/confirm.err")"
printf '#!/bin/sh\n[ "$1" != enable ]\n' >"$WORK/bin/systemctl"
key_verb confirm </dev/null >/dev/null 2>&1 && fail "confirm accepted a timer that did not start" || pass "confirm fails when the timer does not start"
export CONCORD_BACKUP_KEY_DIR_OVERRIDE="$KEYS" CONCORD_BACKUP_STATE_DIR_OVERRIDE="$STATE"

# ── back to an older release ──────────────────────────────────────────
back="$WORK/killed/$name"
run_fn verb_backup_open "$back" < <(archive_key "$back") >/dev/null 2>&1; rc=$?
plain="${back%.sealed}"
[[ $rc -eq 0 && "$(stat -c %a "$plain")" == 600 ]] && grep -q '"release": "v9.9.9"' < <(tar -xzOf "$plain" manifest.json) \
  && pass "backup-open writes the original archive for an older release" || fail "backup-open rc=$rc"

# Exercise the production Lua through its shell wrapper against an isolated
# Redis: a local redis-server on a short Unix socket, else the pinned compose
# image with no network. CI must run it; elsewhere a missing Redis is a SKIP.
redis_cli=()
redis_cleanup=()
if command -v redis-server >/dev/null && command -v redis-cli >/dev/null; then
  redis_dir="$(mktemp -d /tmp/cvrp.XXXXXX)"
  redis_socket="$redis_dir/r.sock"
  redis-server --port 0 --unixsocket "$redis_socket" --unixsocketperm 700 --save '' \
    --appendonly no --daemonize yes --pidfile "$redis_dir/r.pid" >/dev/null 2>&1
  redis_cli=(redis-cli -s "$redis_socket")
  redis_cleanup=(rm -rf -- "$redis_dir")
elif command -v docker >/dev/null && command docker info >/dev/null 2>&1; then
  redis_image="$(awk '$1 == "image:" && $2 ~ /^redis:/ { print $2; exit }' "$DEPLOY/../../docker-compose.yml")"
  if redis_cid="$(command docker run -d --rm --network none "$redis_image" 2>/dev/null)"; then
    redis_cli=(command docker exec -i "$redis_cid" redis-cli)
    redis_cleanup=(command docker rm -f "$redis_cid")
  fi
fi
redis_ready=false
if (( ${#redis_cli[@]} )); then
  for ((i = 0; i < 50; i++)); do
    [[ "$("${redis_cli[@]}" PING 2>/dev/null)" == PONG ]] && { redis_ready=true; break; }
    sleep 0.2
  done
fi
if [[ "$redis_ready" == true ]]; then
  redis_targets=(
    admin_session admin_enroll admin_login_challenge admin_enroll_challenge
    admin_server_stepup ws_ticket recovery_code email_verify sso_token cred_epoch
  )
  for prefix in "${redis_targets[@]}"; do
    "${redis_cli[@]}" SET "${prefix}:sentinel" target >/dev/null
  done
  "${redis_cli[@]}" SET defensive:keep keep >/dev/null
  # 9000 keys in one SCAN page: a single unpack() over them exceeds Lua's limit.
  "${redis_cli[@]}" EVAL 'for i=1,9000 do redis.call("SET","ws_ticket:bulk"..i,"x") end' 0 >/dev/null
  "${redis_cli[@]}" SET admin_sessionX:keep keep >/dev/null
  (
    source "$DEPLOY/selfhost-backup.sh"
    compose() {
      [[ "$1" == exec && "$2" == -T && "$3" == redis && "$4" == redis-cli && "$5" == --raw ]] || return 1
      shift 5
      "${redis_cli[@]}" --raw "$@"
    }
    _restore_purge_redis_authority
  ); rc=$?
  purged=true
  for prefix in "${redis_targets[@]}"; do
    [[ "$("${redis_cli[@]}" EXISTS "${prefix}:sentinel")" == 0 ]] || purged=false
  done
  [[ "$("${redis_cli[@]}" EVAL 'return #redis.call("KEYS","ws_ticket:bulk*")' 0)" == 0 ]] || purged=false
  if [[ $rc -eq 0 && "$purged" == true && "$("${redis_cli[@]}" GET defensive:keep)" == keep \
    && "$("${redis_cli[@]}" GET admin_sessionX:keep)" == keep ]]; then
    pass "isolated Redis Lua purge removes only the ten restored authorization key families, 9000 in one page"
  else
    fail "isolated Redis Lua purge rc=$rc purged=$purged"
  fi
  "${redis_cli[@]}" SHUTDOWN NOSAVE >/dev/null 2>&1 || true
elif [[ "${CI:-}" == true ]]; then
  fail "isolated Redis Lua probe could not start Redis in CI"
else
  echo "SKIP: isolated Redis Lua probe (no redis-server or Docker)"
fi
(( ${#redis_cleanup[@]} )) && "${redis_cleanup[@]}" >/dev/null 2>&1

# --- #220: no cross-release environment exception ---------------------------
# A pre-upgrade archive (real owner password, no POSTGRES_APP_PASSWORD) does
# not match an upgraded .env: it is restored with the earlier release after
# `cp -p .env.pre-db-roles .env`, where the plain byte rule applies.
fixture bundled
OWNER=archived-owner-value   # fixture, not a credential
APPV="$(printf 'b%.0s' {1..64})"
stage_case() { # ARCHIVED-ENV CURRENT-ENV — rc of the staging step; staged file in $WORK/staged
  printf '%b' "$1" >"$WORK/archived.env"
  printf '%b' "$2" >"$ROOT/.env"; chmod 0600 "$ROOT/.env"
  : >"$WORK/staged"
  run_fn _restore_stage_jwt_secret "$WORK/archived.env" "$ROOT/.env" "$WORK/staged" 2>/dev/null
}
PG=POSTGRES_PASSWORD; AP=POSTGRES_APP_PASSWORD; MK='owner-password-in-secret-file'
pre="DOMAIN=t.test\n$PG=$OWNER\nJWT_SECRET=old\n"
stage_case "$pre" "DOMAIN=t.test\n$PG=$MK\nJWT_SECRET=new\n$AP=$APPV\n"; rc=$?
[[ $rc -ne 0 ]] && pass "a pre-upgrade archive is refused on an upgraded .env" \
  || fail "a pre-upgrade archive was accepted on an upgraded .env"
stage_case "$pre" "DOMAIN=t.test\n$PG=$OWNER\nJWT_SECRET=new\n"; rc=$?
[[ $rc -eq 0 ]] && grep -qx "$PG=$OWNER" "$WORK/staged" \
  && pass "after the rollback copy the archive matches under the byte rule" \
  || fail "the rolled-back .env did not match under the byte rule rc=$rc"
if grep -qE 'selfhost_cp_migrate_and_ensure|ALTER ROLE|owner-pgpass' "$DEPLOY/selfhost-backup.sh" \
  || ! grep -qE '^  _restore_as_owner up \|\| return 1$' "$DEPLOY/selfhost-backup.sh"; then
  fail "restore must leave migrate and ensure to the owner's up and archive no owner secret"
else
  pass "restore ends with the owner's up and makes no ensure call itself"
fi

# --- #220: as real root, the owner's up leaves nothing root-owned ----------
# A stand-in concord-selfhost creates the deploy lock and a file per verb.
# The proof runs the real user switch as root: directly, through passwordless
# sudo, or in a root container of this suite's own image.
cat >"$WORK/root-proof.sh" <<'PROOF'
#!/usr/bin/env bash
set -u
# shellcheck source=../selfhost-backup.sh
source "$1/selfhost-backup.sh" || exit 1
fix="$(mktemp -d /tmp/restore-owner.XXXXXX)" || exit 1
trap 'rm -rf -- "$fix"' EXIT
chmod 755 "$fix"
PROJECT_ROOT="$fix" SCRIPT_DIR="$fix/infrastructure/deploy"
mkdir -p "$SCRIPT_DIR"
cat >"$SCRIPT_DIR/concord-selfhost" <<'FAKE'
#!/usr/bin/env bash
d="$(cd "$(dirname "$0")" && pwd)"
: >"$d/.deploy-transaction.lock" && : >"$d/../../$1.created"
FAKE
chmod 755 "$SCRIPT_DIR/concord-selfhost"
chown -R nobody: "$fix" || exit 1
cd / || exit 1
{ _restore_owner && _restore_as_owner up && _restore_as_owner health; } || { echo SWITCH-FAILED; exit 1; }
[[ -e "$SCRIPT_DIR/.deploy-transaction.lock" && -e "$fix/up.created" && -e "$fix/health.created" ]] \
  || { echo NOT-CREATED; exit 1; }
[[ -z "$(find "$fix" -user root)" ]] || { echo ROOT-OWNED; exit 1; }
chown root "$SCRIPT_DIR"
if _restore_owner 2>/dev/null; then echo ROOT-OWNER-ACCEPTED; exit 1; fi
echo ROOT-PROOF-OK
PROOF
root_proof_run() {
  local self_image
  if [[ "$(id -u)" == 0 ]]; then
    bash "$WORK/root-proof.sh" "$DEPLOY"
  elif command -v sudo >/dev/null && sudo -n true 2>/dev/null; then
    sudo -n bash "$WORK/root-proof.sh" "$DEPLOY"
  elif self_image="$(command docker inspect --format '{{.Config.Image}}' "$HOSTNAME" 2>/dev/null)" \
    && [[ -n "$self_image" ]]; then
    command docker run --rm --network none --user 0 \
      --mount "type=bind,source=$DEPLOY,target=$DEPLOY,readonly" \
      --mount "type=bind,source=$WORK,target=$WORK,readonly" \
      --entrypoint bash "$self_image" "$WORK/root-proof.sh" "$DEPLOY"
  else
    return 2
  fi
}
proof_out="$(root_proof_run 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$proof_out" == *ROOT-PROOF-OK* ]]; then
  pass "as root, the owner's up and health leave no root-owned file (deploy lock included)"
elif [[ $rc -eq 2 && "${CI:-}" != true ]]; then
  echo "SKIP: root ownership proof (no root, passwordless sudo or Docker self image)"
else
  fail "root ownership proof rc=$rc out=$proof_out"
fi

# The startup-user helper intentionally uses fixed /etc and /var/lib paths. Run
# this proof only in a fresh, network-isolated Linux container. It never runs
# on the host or in the normal hook suite without the explicit opt-in below.
restore_user_root_proof() {
  local image=concord-selfhost-hook:ubuntu24-v2
  local proof="$WORK/restore-user-root-proof.sh"
  cat >"$proof" <<'PROOF'
#!/usr/bin/env bash
set -euo pipefail
source_deploy="$1"
fixture=/fixture
user=restore-test
uid=2001
gid=2001
mkdir -p "$fixture/infrastructure"
cp -a "$source_deploy" "$fixture/infrastructure/deploy"
chmod 0755 "$fixture" "$fixture/infrastructure" "$fixture/infrastructure/deploy"
chown -R root:root "$fixture"
useradd -m -u "$uid" -U "$user"
# The helper sanitizes PATH with /usr/bin before /usr/local/bin. Replace the
# container-only Docker client so its access probe has no host socket.
mv /usr/bin/docker /usr/bin/docker.real
cat >/usr/bin/docker <<'DOCKER'
#!/bin/sh
case "$1${2:+ $2}" in
  info|'compose version') exit 0 ;;
esac
exit 1
DOCKER
chmod 0755 /usr/bin/docker
helper="$fixture/infrastructure/deploy/selfhost-restore-user.py"
# Refuse an untrusted executable tree before it creates configuration or state.
chmod 0775 "$fixture/infrastructure/deploy"
if python3 -I -B "$helper" "$fixture" "$user" >/tmp/untrusted.out 2>/tmp/untrusted.err; then
  echo UNTRUSTED-TREE-ACCEPTED; exit 1
fi
[[ ! -e /etc/concord-voice/restore-user && ! -e /var/lib/concord/deploy-transaction.lock ]]
chmod 0755 "$fixture/infrastructure/deploy"
# A legacy fallback lock is root-owned and survives adoption on the same inode.
: >"$fixture/infrastructure/deploy/.deploy-transaction.lock"
chmod 0600 "$fixture/infrastructure/deploy/.deploy-transaction.lock"
fallback_inode="$(stat -c %i "$fixture/infrastructure/deploy/.deploy-transaction.lock")"
out="$(python3 -I -B "$helper" "$fixture" "$user")"
[[ "$out" == "$user:/home/$user" ]]
[[ "$(stat -c '%u:%g:%a' /var/lib/concord/deploy-transaction.lock)" == "$uid:$gid:600" ]]
[[ "$(stat -c '%u:%g:%a' /var/lib/concord/voice-restart-associations)" == "$uid:$gid:700" ]]
[[ "$(stat -c '%u:%a' /etc/concord-voice/restore-user)" == '0:600' ]]
[[ "$(stat -c %i "$fixture/infrastructure/deploy/.deploy-transaction.lock")" == "$fallback_inode" ]]
# Validation reads the rooted record and never needs a caller-selected user.
[[ "$(python3 -I -B "$helper" "$fixture")" == "$user:/home/$user" ]]
# A busy canonical lock refuses before the application can start.
flock /var/lib/concord/deploy-transaction.lock sleep 3 &
lock_pid=$!
sleep 0.1
if python3 -I -B "$helper" "$fixture" >/tmp/busy.out 2>/tmp/busy.err; then
  echo BUSY-LOCK-ACCEPTED; kill "$lock_pid"; exit 1
fi
wait "$lock_pid"
# Run the actual root staging and user switch with inert installation data.
PROJECT_ROOT="$fixture"
SCRIPT_DIR="$fixture/infrastructure/deploy"
source "$SCRIPT_DIR/selfhost-backup.sh"
source "$SCRIPT_DIR/selfhost-proxy.sh"
"$SCRIPT_DIR/concord-selfhost" configure-restore-user "$user"
_restore_owner
[[ "$RESTORE_AGENT" == 1 && "$RESTORE_OWNER" == "$user" ]]
umask 077
printf '%s\n' JWT_SECRET=fixture TRUSTED_PROXY_CIDRS=127.0.0.1/32 ACTIVITY_HISTORY_CLUSTER_ENABLED=false >"$fixture/current"
cp "$fixture/current" "$fixture/archive"
touch "$fixture/staged"
_restore_stage_jwt_secret "$fixture/archive" "$fixture/current" "$fixture/staged"
[[ "$(stat -c '%u:%g:%a' "$fixture/staged")" == "$uid:$gid:600" ]]
[[ "$(stat -c '%u:%a' "$fixture/current")" == '0:600' ]]
sed -i 's/ENABLED=false/ENABLED=true/' "$fixture/current"
if _restore_stage_jwt_secret "$fixture/current" "$fixture/current" "$fixture/staged"; then
  echo ACTIVE-HISTORY-ACCEPTED; exit 1
fi
cat >"$SCRIPT_DIR/concord-selfhost" <<'CLI'
#!/usr/bin/env bash
set -eu
test "$(id -u)" = 2001
test -r /fixture/staged
test ! -w /fixture/infrastructure/deploy
flock -n /var/lib/concord/deploy-transaction.lock true
echo "$1"
CLI
[[ "$(_restore_as_owner up)" == up && "$(_restore_as_owner health)" == health ]]
_restore_owner
echo RESTORE-USER-ROOT-PROOF-OK
PROOF
  chmod 0700 "$proof"
  docker run --rm --network none --security-opt no-new-privileges --pids-limit 128 --user 0:0 \
    --mount "type=bind,source=$DEPLOY,target=$DEPLOY,readonly" \
    --mount "type=bind,source=$WORK,target=$WORK,readonly" \
    --entrypoint bash "$image" "$proof" "$DEPLOY"
}
if [[ "${SELFHOST_RESTORE_USER_ROOT_PROOF:-}" == 1 ]]; then
  proof_out="$(restore_user_root_proof 2>&1)"; rc=$?
  if [[ $rc -eq 0 && "$proof_out" == *RESTORE-USER-ROOT-PROOF-OK* ]]; then
    pass "root-container provisioning validates a trusted deployment user, lock adoption and busy-lock refusal"
  else
    fail "restore-user root-container proof rc=$rc out=$proof_out"
  fi
else
  echo "SKIP: restore-user root-container proof (set SELFHOST_RESTORE_USER_ROOT_PROOF=1)"
fi

# The archive format and its expiry have their own suite, with an injected clock.
if out="$(python3 -B "$HERE/test_selfhost_backup_archive.py" 2>&1)"; then
  pass "sealed archive format and expiry suite"
else
  fail "sealed archive format and expiry suite: $out"
fi

echo
[[ $fails -eq 0 ]] && { echo "ALL PASS"; exit 0; } || { echo "$fails FAILED"; exit 1; }
