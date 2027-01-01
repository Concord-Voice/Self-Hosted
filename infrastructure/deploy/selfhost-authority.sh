#!/usr/bin/env bash
# Self-host account-key authority setup (DoR D-109, D-173, D-218, D-234).
# Sourced by concord-selfhost; relies on PROJECT_ROOT and selfhost-storage.sh's
# selfhost_storage_project_identity.
#
# `authority init` runs once, as root, on an installed stack, and nothing calls
# it yet: the control plane uses the authority only once its client
# integration ships, which then mounts the CAK and CP TLS key this writes.
# `authority upgrade` is the same for an install that already has accounts
# (D-234). Once either has run, up, stop and down manage the authority too.
# It creates ${AUTHORITY_DIR} (default /etc/concord-authority):
#   secrets/     the overlay's compose secrets, 0400, owned by their reader:
#                uid 70 for the three postgres passwords, uid 65532 for the
#                passfiles, the RSK and the TLS key
#   public/      anchors, trust, delegation-not-after-ms (read by
#                `concord-selfhost health`), contract-rev (the contract
#                revision of the files: 2, required by up and renew) and
#                realm-id (read by up, and written last: it marks a finished
#                setup), 0644, mounted read-only by the authority
#   root-keys/   product-root primaries A and B (PKCS#8 PEM, root 0600), kept
#                for `authority renew`
#   cp/          the CAK and the CP TLS key, owned by the CP image's uid 10006
#   ceremony/    the specs and the signed first delegation, for the record
#   tools/       the ceremony tool, built here and never put in an image (D-43)
# The recovery keys A' and B' go only to --export-dir, encrypted with a
# passphrase typed twice. They are never written to the host unencrypted
# (D-234). init seals the empty population, so it refuses a control plane
# that already has accounts. upgrade never seals: sealing existing accounts is
# step 3 of the activation sequence (DoR §2.17), and the control plane's side
# of it ships with a later release of the client.

readonly AUTHORITY_IMAGE=concordvoice-account-authority:local
readonly AUTHORITY_PG_IMAGE=concordvoice-postgres:16-alpine
readonly AUTHORITY_APP_UID=65532 AUTHORITY_PG_UID=70 AUTHORITY_CP_UID=10006
# SHA-384 of the empty population: a fresh install has no legacy accounts to
# seal (§2.17). cmd/authority-ceremony's tests check it against the contract.
readonly AUTHORITY_EMPTY_POPULATION_DIGEST=38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b
# The delegation scope that init, upgrade and renew grant, sorted; checked by
# the same test. enroll_existing is withheld until legacy-key retention and the
# own-pin check ship (DoR D-102, D-168, D-183); the contract still defines it.
readonly AUTHORITY_SCOPE='add_device bind_recovery cancel_pending cancel_recovery_bind enroll_new erase recover replace_root revoke_root rotate_ek rotate_root status suspend unsuspend'
# DoR Tier 2 defaults: tau 10 min, delta 72 h, G 15 min, lifetime 180 d
# (under the 400-d ceiling). health warns 21 d before not_after_ms.
readonly AUTHORITY_TAU_MS=600000 AUTHORITY_DELTA_MS=259200000 AUTHORITY_G_MS=900000
readonly AUTHORITY_LIFETIME_MS=15552000000
readonly AUTHORITY_MIN_PASSPHRASE=12
# The contract revision this release's files are in: contract v1 rev 2. The
# ceremony tool's `version` prints it as contract=v1r2; init writes it to
# public/contract-rev, and upgrade-contract writes it there last.
readonly AUTHORITY_CONTRACT_REV=2
# _authority_realm's statement; internal/database's tests run it as it is here.
readonly AUTHORITY_REALM_SQL='INSERT INTO authority_realms (realm_id) SELECT CASE WHEN EXISTS (SELECT 1 FROM authority_realms a WHERE a.realm_id = s.credential_realm) THEN gen_random_uuid() ELSE s.credential_realm END FROM server_identity s RETURNING realm_id'

# _authority_warn prints and succeeds, for a message with more steps after it:
# concord-selfhost runs under set -e, so a failing step would stop them.
_authority_warn() { printf 'selfhost-authority: %s\n' "$1" >&2; }
_authority_fail() { _authority_warn "$1"; return 1; }

verb_authority() {
  case "${1:-}" in
    init|upgrade) _authority_init "$@" ;;
    renew) shift; _authority_renew "$@" ;;
    upgrade-contract) shift; _authority_upgrade_contract "$@" ;;
    *) _authority_fail 'usage: concord-selfhost authority init|upgrade --export-dir DIR | upgrade-contract | renew [--rotate-tls]' ;;
  esac
}

# Seams the tests replace: the root check, ownership changes, and the check
# that a recreated authority stays up.
_authority_require_root() { [[ "$(id -u)" == 0 ]] || _authority_fail 'authority init, upgrade, upgrade-contract and renew must run as root'; }
_authority_chown() { chown "$@"; }
# _authority_regular FILE... — each FILE, just moved out of the stage that the
# keygen container's uid owns, is a plain file: chown and chmod would follow
# a symlink planted there.
_authority_regular() {
  local f
  for f in "$@"; do
    [[ -f "$f" && ! -L "$f" ]] || { _authority_fail "$f is not a regular file"; return 1; }
  done
}
# serve exits 1 on a trust or key it cannot use, and restart: unless-stopped
# then loops it, so "up" alone proves nothing: it must still be running, never
# restarted, 10 s later.
_authority_running() {
  local id state
  sleep 10
  id="$(_authority_compose ps -q authority)" && [[ -n "$id" ]] || return 1
  state="$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$id")" && [[ "$state" == 'true 0' ]]
}

# _authority_env KEY DEFAULT — KEY's value in the root .env, which the overlay
# reads too, so both agree. Only plain path or CIDR characters are accepted.
_authority_env() {
  local v
  # As compose reads it: an optional `export`, spaces around `=`, and quotes.
  v="$(sed -En "s/^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=[[:space:]]*//p" "$PROJECT_ROOT/.env" 2>/dev/null | tail -n 1)"
  v="${v%"${v##*[![:space:]]}"}"
  [[ "$v" =~ ^\"(.*)\"$ || "$v" =~ ^\'(.*)\'$ ]] && v="${BASH_REMATCH[1]}"
  [[ -n "$v" ]] || v="$2"
  [[ "$v" =~ ^[A-Za-z0-9._/-]+$ ]] || { _authority_fail "$1 in .env has unsupported characters"; return 1; }
  printf '%s\n' "$v"
}

# _authority_compose ARGS... — the overlay alone, under the stack's project
# name so its volumes and network belong to the install. A clean environment:
# only .env sets the overlay's variables.
_authority_compose() {
  # DOCKER_HOST and DOCKER_CONTEXT pass through, so compose talks to the same
  # daemon as init's other docker calls.
  env -i PATH="$PATH" HOME="${HOME:-/root}" COMPOSE_IGNORE_ORPHANS=1 \
    ${DOCKER_HOST:+DOCKER_HOST="$DOCKER_HOST"} ${DOCKER_CONTEXT:+DOCKER_CONTEXT="$DOCKER_CONTEXT"} \
    docker compose --project-directory "$PROJECT_ROOT" --project-name "$SELFHOST_STORAGE_PROJECT_NAME" \
    --env-file "$PROJECT_ROOT/.env" -f "$PROJECT_ROOT/docker-compose.authority.yml" "$@"
}

# _authority_subnet_free CIDR IP — no Docker network already uses an
# overlapping subnet, and IP is a host address in CIDR other than its gateway.
_authority_subnet_free() {
  local -a ids used
  local out
  # Docker always has its default networks, so an empty list means docker failed.
  mapfile -t ids < <(docker network ls -q)
  (( ${#ids[@]} )) || { _authority_fail 'cannot list Docker networks'; return 1; }
  out="$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "${ids[@]}")" \
    || { _authority_fail 'cannot inspect Docker networks'; return 1; }
  # One line per network, its subnets separated by spaces.
  read -ra used <<<"${out//$'\n'/ }"
  python3 -c '
import ipaddress, sys
try:
    want = ipaddress.ip_network(sys.argv[1], strict=True)
except ValueError:
    sys.exit("selfhost-authority: AUTHORITY_SUBNET %s is not a network address" % sys.argv[1])
try:
    ip = ipaddress.ip_address(sys.argv[2])
except ValueError:
    sys.exit("selfhost-authority: AUTHORITY_IP %s is not an address" % sys.argv[2])
hosts = list(want.hosts())
if ip not in hosts[1:]:
    sys.exit("selfhost-authority: AUTHORITY_IP %s must be a host in %s other than its gateway %s" % (ip, want, hosts[0] if hosts else "-"))
for s in sys.argv[3:]:
    n = ipaddress.ip_network(s, strict=False)
    if n.version == want.version and n.overlaps(want):
        sys.exit("selfhost-authority: AUTHORITY_SUBNET %s overlaps a Docker network; set another /29 in .env" % sys.argv[1])
' "$1" "$2" "${used[@]}"
}

# _authority_passphrase — read twice from stdin; the passphrase goes to stdout.
_authority_passphrase() {
  local a b
  printf 'Passphrase for the exported recovery keys: ' >&2
  IFS= read -rs a || { printf '\n' >&2; _authority_fail 'no passphrase'; return 1; }
  printf '\nAgain: ' >&2
  IFS= read -rs b || { printf '\n' >&2; _authority_fail 'no passphrase'; return 1; }
  printf '\n' >&2
  [[ "$a" == "$b" ]] || { _authority_fail 'the passphrases differ'; return 1; }
  (( ${#a} >= AUTHORITY_MIN_PASSPHRASE )) || { _authority_fail "the passphrase needs at least $AUTHORITY_MIN_PASSPHRASE characters"; return 1; }
  printf '%s' "$a"
}

# _authority_keygen STAGE NAME VAR — an authority-image key (DER PKCS#8,
# uid 65532, 0400) at STAGE/NAME; VAR_point and VAR_pin get its outputs.
_authority_keygen() {
  local out point pin
  out="$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$1:/out" "$AUTHORITY_IMAGE" keygen --out "/out/$2")" || { _authority_fail "keygen $2 failed"; return 1; }
  point="$(printf '%s\n' "$out" | sed -n 's/^point=//p')"
  pin="$(printf '%s\n' "$out" | sed -n 's/^pin=//p')"
  [[ "$point" =~ ^04[0-9a-f]{192}$ && "$pin" =~ ^[0-9a-f]{96}$ ]] || { _authority_fail "keygen $2 printed no point and pin"; return 1; }
  printf -v "${3}_point" '%s' "$point"
  printf -v "${3}_pin" '%s' "$pin"
}

# _authority_point VAR OPENSSL-PKEY-ARGS... — the key's P-384 point in VAR:
# the SPKI DER's last 97 bytes, 0x04 then X and Y.
_authority_point() {
  local var="$1" point; shift
  point="$(openssl pkey "$@" -pubout -outform DER | tail -c 97 | od -An -v -tx1 | tr -d ' \n')"
  [[ "$point" =~ ^04[0-9a-f]{192}$ ]] || return 1
  printf -v "$var" '%s' "$point"
}

# _authority_root_key FILE VAR — a product-root key (PKCS#8 PEM, 0600) and its point in VAR.
_authority_root_key() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1" 2>/dev/null \
    || { _authority_fail "cannot generate $1"; return 1; }
  chmod 0600 "$1" || return 1
  _authority_point "$2" -in "$1" || { _authority_fail "no P-384 point for $1"; return 1; }
}

# _authority_recovery_key DEST PASSPHRASE VAR — a recovery key written only
# to DEST, scrypt-encrypted; the plaintext stays in a pipe. VAR gets the
# point read back by decrypting DEST, so the anchors hold only a key that
# the export is proven to open. p=16 makes each guess 16 times dearer:
# OpenSSL refuses a larger N (above 32 MiB).
_authority_recovery_key() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 2>/dev/null \
    | openssl pkcs8 -topk8 -v2 aes-256-cbc -scrypt -scrypt_N 16384 -scrypt_r 8 -scrypt_p 16 \
      -out "$1" -passout fd:3 3< <(printf '%s' "$2") \
    || { _authority_fail "cannot export $1"; return 1; }
  _authority_point "$3" -in "$1" -passin fd:3 3< <(printf '%s' "$2") 2>/dev/null \
    || { _authority_fail "$1 does not decrypt with the passphrase"; return 1; }
}

# _authority_cp_accounts — how many accounts the control plane has. A seam
# for the tests; needs the stack's postgres running.
_authority_cp_accounts() {
  compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -At -c 'SELECT count(*) FROM users'
}

# _authority_realm — records and prints the realm of a new authority: the
# server id that split credentials carry (server_identity), or a random one if
# an authority here has used that already, because its root keys were others.
# One statement, before the authority starts, so a setup that fails later never
# gives its realm to another one. Prints nothing before the control plane has
# stored its server id, and fails while the database lacks either table.
_authority_realm() {
  compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -qAt -c "$AUTHORITY_REALM_SQL"
}

# _authority_realm_ready — whether _authority_realm can run: both tables are
# there and the control plane has stored its server id. Changes nothing.
_authority_realm_ready() {
  [[ "$(compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -qAt \
    -c 'SELECT count(*) FROM server_identity WHERE (SELECT count(*) FROM authority_realms) >= 0')" == 1 ]]
}

# _authority_note_realm REALM — records the realm of the authority on this
# host, which a database restored from an older backup may have lost.
_authority_note_realm() {
  compose exec -T postgres psql -U concord -d concord -v ON_ERROR_STOP=1 -qAt \
    -c "INSERT INTO authority_realms (realm_id) VALUES ('$1') ON CONFLICT DO NOTHING"
}

# _authority_safe_dir DIR — refuses unless DIR has no symlink in its path and
# only root, or the user running init, can change DIR or any directory above
# it. Otherwise another user could swap a path init later writes or runs.
# A sticky directory such as /tmp is accepted above DIR, not as DIR itself.
_authority_safe_dir() {
  local p="$1" me uid mode sticky=0
  [[ "$(cd -P -- "$p" 2>/dev/null && pwd)" == "$p" ]] \
    || { _authority_fail "$p must be an existing directory with no symlink in its path"; return 1; }
  me="$(id -u)"
  while :; do
    # %A is drwxrwxrwt: group write at 5, other write at 8, sticky (t) at 9.
    read -r uid mode < <(stat -c '%u %A' -- "$p") || { _authority_fail "cannot stat $p"; return 1; }
    [[ "$uid" == 0 || "$uid" == "$me" ]] || { _authority_fail "$p is owned by uid $uid, not root"; return 1; }
    [[ "${mode:5:1}${mode:8:1}" == -- || ( "$sticky" == 1 && "${mode:9:1}" == t ) ]] \
      || { _authority_fail "$p is writable by other users"; return 1; }
    [[ "$p" == / ]] && return 0
    sticky=1; p="${p%/*}"; p="${p:-/}"
  done
}

# _authority_secret FILE UID VALUE — VALUE in FILE, mode 0400, owned by UID.
_authority_secret() {
  printf '%s' "$3" >"$1" && chmod 0400 "$1" && _authority_chown "$2:$2" "$1"
}

# _authority_trust_value TOOL DIR TRUST KEY — KEY from show-trust (digits only).
_authority_trust_value() {
  local v
  v="$("$1" show-trust --anchors "$2/public/anchors" --trust "$3" | sed -n "s/^$4=//p")"
  [[ "$v" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$v"
}

# _authority_public DIR NAME VALUE — VALUE in DIR/public/NAME, mode 0644, by a
# rename. A NAME.next already there, a symlink included, is removed first, so
# the write never goes through it.
_authority_public() {
  rm -f -- "$1/public/$2.next" && printf '%s\n' "$3" >"$1/public/$2.next" && chmod 0644 "$1/public/$2.next" \
    && mv -f -- "$1/public/$2.next" "$1/public/$2"
}

# _authority_build_tool DIR NAME — the ceremony tool from this checkout, built
# in Dockerfile.account-authority's Go image, at DIR/tools/NAME, mode 0700.
_authority_build_tool() {
  local go_image
  go_image="$(sed -n 's/^FROM \(golang:[^ ]*\) AS builder$/\1/p' "$PROJECT_ROOT/services/control-plane/Dockerfile.account-authority")"
  [[ -n "$go_image" ]] || { _authority_fail 'no Go image in Dockerfile.account-authority'; return 1; }
  docker run --rm --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$PROJECT_ROOT/services/control-plane:/src:ro" -v "$1/tools:/out" -w /src \
    -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOCACHE=/tmp/go-cache -e GOMODCACHE=/tmp/go-mod \
    "$go_image" go build -trimpath -o "/out/$2" ./cmd/authority-ceremony \
    || { _authority_fail 'cannot build the ceremony tool'; return 1; }
  chmod 0700 "$1/tools/$2"
}

# _authority_record_not_after TOOL DIR — the trust's current not_after_ms in
# public/delegation-not-after-ms, which health reads without the root-only tool.
_authority_record_not_after() {
  local v
  v="$(_authority_trust_value "$1" "$2" "$2/public/trust" not_after_ms)" || { _authority_fail 'show-trust gave no not_after_ms'; return 1; }
  printf '%s\n' "$v" >"$2/public/delegation-not-after-ms.next" \
    && chmod 0644 "$2/public/delegation-not-after-ms.next" \
    && mv -f -- "$2/public/delegation-not-after-ms.next" "$2/public/delegation-not-after-ms"
}

# _authority_init init|upgrade ARGS...
_authority_init() {
  local verb="$1" export_dir=''
  shift
  while (( $# )); do
    case "$1" in
      --export-dir) [[ -n "${2:-}" ]] || { _authority_fail '--export-dir needs a directory'; return 1; }; export_dir="$2"; shift 2 ;;
      *) _authority_fail "usage: concord-selfhost authority $verb --export-dir DIR"; return 1 ;;
    esac
  done
  [[ -n "$export_dir" ]] || { _authority_fail "usage: concord-selfhost authority $verb --export-dir DIR"; return 1; }
  _authority_require_root || return 1
  local c
  for c in docker openssl python3 od cmp; do
    command -v "$c" >/dev/null || { _authority_fail "$c is required"; return 1; }
  done
  [[ -f "$PROJECT_ROOT/.env" ]] || { _authority_fail 'no .env: install the stack first'; return 1; }

  local dir subnet ip accounts
  dir="$(_authority_env AUTHORITY_DIR /etc/concord-authority)" || return 1
  subnet="$(_authority_env AUTHORITY_SUBNET 172.30.53.0/29)" || return 1
  ip="$(_authority_env AUTHORITY_IP 172.30.53.2)" || return 1
  [[ "$dir" == /* ]] || { _authority_fail 'AUTHORITY_DIR must be an absolute path'; return 1; }
  [[ ! -e "$dir" && ! -L "$dir" ]] || { _authority_fail "$dir exists: init runs once, on a host with no authority"; return 1; }
  local parent="${dir%/*}"
  _authority_safe_dir "${parent:-/}" || return 1
  [[ -d "$export_dir" && ! -L "$export_dir" ]] || { _authority_fail "--export-dir $export_dir is not a directory"; return 1; }
  export_dir="$(cd -- "$export_dir" && pwd -P)" || return 1
  _authority_safe_dir "$export_dir" || return 1
  [[ ! -e "$export_dir/recovery-a.p8" && ! -e "$export_dir/recovery-b.p8" ]] \
    || { _authority_fail "$export_dir already holds recovery-a.p8 or recovery-b.p8"; return 1; }
  docker image inspect "$AUTHORITY_PG_IMAGE" >/dev/null 2>&1 \
    || { _authority_fail "$AUTHORITY_PG_IMAGE is missing: run concord-selfhost up first"; return 1; }
  _authority_subnet_free "$subnet" "$ip" || return 1
  selfhost_storage_project_identity "$PROJECT_ROOT" || return 1
  # The empty seal is permanent, so init refuses an install with accounts;
  # upgrade sets one up and leaves it unsealed.
  accounts="$(_authority_cp_accounts)" && [[ "$accounts" =~ ^[0-9]+$ ]] \
    || { _authority_fail "cannot count the control plane's accounts: start the stack with concord-selfhost up"; return 1; }
  [[ "$verb" == upgrade ]] || (( accounts == 0 )) \
    || { _authority_fail "the control plane has $accounts accounts; init only sets up an authority on an install with none: use concord-selfhost authority upgrade"; return 1; }
  _authority_realm_ready \
    || { _authority_fail "the control plane's database has no server id yet: start this release's control plane once with concord-selfhost up"; return 1; }

  local pass
  pass="$(_authority_passphrase)" || return 1

  echo "Creating $dir..."
  # Nothing below is retried in place: on a failure, remove $dir and the
  # authority volumes, then run init again.
  mkdir -m 0755 "$dir" "$dir/secrets" "$dir/public" "$dir/cp" || { _authority_fail "cannot create $dir"; return 1; }
  mkdir -m 0700 "$dir/root-keys" "$dir/ceremony" "$dir/tools" "$dir/stage" || { _authority_fail "cannot create $dir"; return 1; }
  _authority_chown "$AUTHORITY_APP_UID:$AUTHORITY_APP_UID" "$dir/stage" || { _authority_fail "cannot create $dir"; return 1; }
  # umask 077 for every file init writes: each is narrowed or widened to its
  # final mode afterwards, never readable by others in between.
  ( umask 077 && _authority_init_keys "$dir" "$export_dir" "$pass" "$verb" ) \
    || {
      _authority_warn "$verb stopped. Before running it again, remove $dir, any recovery-*.p8 in $export_dir (they belong to this failed realm), and what init started. The realm of a failed setup is not used again, so the next one may take a new realm:"
      printf '  docker compose --project-directory %q --project-name %q --env-file %q -f %q --profile authority-owner down -v\n' \
        "$PROJECT_ROOT" "$SELFHOST_STORAGE_PROJECT_NAME" "$PROJECT_ROOT/.env" "$PROJECT_ROOT/docker-compose.authority.yml" >&2
      return 1
    }
}

_authority_init_keys() {
  local dir="$1" export_dir="$2" pass="$3" verb="$4" stage="$1/stage" tool="$1/tools/authority-ceremony"
  local now realm su_pw app_pw owner_pw anchors_sha
  # shellcheck disable=SC2034 # keygen sets a point and a pin; not every one is used
  local rsk_point rsk_pin tls_point tls_pin cak_point cak_pin cptls_point cptls_pin pa pb ra rb

  echo "Building the authority image..."
  _authority_compose build authority || { _authority_fail 'cannot build the authority image'; return 1; }
  echo "Building the ceremony tool..."
  _authority_build_tool "$dir" authority-ceremony || return 1

  echo "Generating keys..."
  _authority_keygen "$stage" rsk rsk || return 1
  _authority_keygen "$stage" tls-key tls || return 1
  _authority_keygen "$stage" cak cak || return 1
  _authority_keygen "$stage" cp-tls-key cptls || return 1
  mv -- "$stage/rsk" "$stage/tls-key" "$dir/secrets/" || return 1
  mv -- "$stage/cak" "$stage/cp-tls-key" "$dir/cp/" || return 1
  _authority_regular "$dir/secrets/rsk" "$dir/secrets/tls-key" "$dir/cp/cak" "$dir/cp/cp-tls-key" || return 1
  _authority_chown "$AUTHORITY_CP_UID:$AUTHORITY_CP_UID" "$dir/cp/cak" "$dir/cp/cp-tls-key" || return 1
  chmod 0400 "$dir/secrets/rsk" "$dir/secrets/tls-key" "$dir/cp/cak" "$dir/cp/cp-tls-key" || return 1
  rmdir -- "$stage" || return 1
  _authority_root_key "$dir/root-keys/primary-a.pem" pa || return 1
  _authority_root_key "$dir/root-keys/primary-b.pem" pb || return 1
  echo "Exporting the recovery keys..."
  _authority_recovery_key "$export_dir/recovery-a.p8" "$pass" ra || return 1
  _authority_recovery_key "$export_dir/recovery-b.p8" "$pass" rb || return 1

  # Hex passwords: nothing in a passfile needs escaping (`:` and `\` never occur).
  su_pw="$(openssl rand -hex 32)" && app_pw="$(openssl rand -hex 32)" && owner_pw="$(openssl rand -hex 32)" || return 1
  _authority_secret "$dir/secrets/superuser-password" "$AUTHORITY_PG_UID" "$su_pw" || return 1
  _authority_secret "$dir/secrets/app-password" "$AUTHORITY_PG_UID" "$app_pw" || return 1
  _authority_secret "$dir/secrets/owner-password" "$AUTHORITY_PG_UID" "$owner_pw" || return 1
  _authority_secret "$dir/secrets/app-pgpass" "$AUTHORITY_APP_UID" "localhost:*:authority:authority_app:$app_pw"$'\n' || return 1
  _authority_secret "$dir/secrets/owner-pgpass" "$AUTHORITY_APP_UID" "localhost:*:authority:authority_owner:$owner_pw"$'\n' || return 1

  echo "Signing the first delegation..."
  realm="$(_authority_realm)" && [[ "$realm" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] \
    || { _authority_fail "cannot take a realm from the control plane's database"; return 1; }
  printf '{"realm_id":"%s","primary_a":"%s","primary_b":"%s","recovery_a":"%s","recovery_b":"%s"}\n' \
    "$realm" "$pa" "$pb" "$ra" "$rb" >"$dir/ceremony/anchors.json" || return 1
  anchors_sha="$("$tool" make-anchors --spec "$dir/ceremony/anchors.json" --out "$dir/public/anchors" | sed -n 's/^sha384=//p')"
  [[ "$anchors_sha" =~ ^[0-9a-f]{96}$ ]] || { _authority_fail 'make-anchors failed'; return 1; }
  now="$(date +%s%3N)" && [[ "$now" =~ ^[0-9]{13}$ ]] || { _authority_fail 'cannot read the time in milliseconds'; return 1; }
  local scope
  local -a scopes
  read -ra scopes <<<"$AUTHORITY_SCOPE"
  scope="$(printf '"%s",' "${scopes[@]}")"
  printf '{"realm_id":"%s","serial":1,"min_valid_serial":1,"product_root_gen":0,"rsk_public_keys":["%s"],"cak_public_keys":["%s"],"operator_public_keys":[],"authority_tls_keys":["%s"],"cp_tls_pins":["%s"],"not_before_ms":%s,"not_after_ms":%s,"scope":[%s],"accepted_versions":["1"],"tau_ms":%s,"delta_ms":%s,"g_ms":%s,"cutover_at_ms":0}\n' \
    "$realm" "$rsk_point" "$cak_point" "$tls_point" "$cptls_pin" "$((now - 60000))" "$((now - 60000 + AUTHORITY_LIFETIME_MS))" \
    "${scope%,}" "$AUTHORITY_TAU_MS" "$AUTHORITY_DELTA_MS" "$AUTHORITY_G_MS" >"$dir/ceremony/delegation-1.json" || return 1
  "$tool" sign-delegation --anchors "$dir/public/anchors" --first --spec "$dir/ceremony/delegation-1.json" \
    --out "$dir/ceremony/delegation-1.signed" --key-file "$dir/root-keys/primary-a.pem" \
    --key-file "$dir/root-keys/primary-b.pem" --yes </dev/null >/dev/null || { _authority_fail 'sign-delegation failed'; return 1; }
  "$tool" add-trust --anchors "$dir/public/anchors" --first --signed "$dir/ceremony/delegation-1.signed" \
    --out "$dir/public/trust" >/dev/null || { _authority_fail 'add-trust failed'; return 1; }
  # Written 0600 under the umask; the authority reads these as uid 65532.
  chmod 0644 "$dir/public/anchors" "$dir/public/trust" || return 1
  _authority_record_not_after "$tool" "$dir" || return 1

  echo "Starting the authority database and running its owner steps..."
  _authority_compose up -d --wait authority-postgres || { _authority_fail 'the authority database did not start'; return 1; }
  _authority_compose --profile authority-owner run --rm authority-owner migrate --realm "$realm" \
    || { _authority_fail 'migrate failed'; return 1; }
  _authority_compose --profile authority-owner run --rm authority-owner replication-gate off \
    || { _authority_fail 'replication-gate off failed'; return 1; }
  # init counts again just before the seal, so an account made since the
  # first count is not sealed out. ponytail: this narrows the window but
  # cannot close it while the control plane accepts sign-ups.
  local accounts sealed=0
  if [[ "$verb" == init ]]; then
    accounts="$(_authority_cp_accounts)" && [[ "$accounts" =~ ^[0-9]+$ ]] \
      || { _authority_fail "cannot count the control plane's accounts"; return 1; }
    if (( accounts == 0 )); then
      _authority_compose --profile authority-owner run --rm authority-owner seal-legacy --cp-digest "$AUTHORITY_EMPTY_POPULATION_DIGEST" \
        || { _authority_fail 'seal-legacy failed'; return 1; }
      sealed=1
    fi
  fi
  _authority_compose up -d authority || { _authority_fail 'the authority did not start'; return 1; }
  # The files are this release's contract: up and renew require the record.
  _authority_public "$dir" contract-rev "$AUTHORITY_CONTRACT_REV" || return 1
  # Last, as the mark of a finished setup: up manages only an authority that has it.
  printf '%s\n' "$realm" >"$dir/public/realm-id.next" && chmod 0644 "$dir/public/realm-id.next" \
    && mv -f -- "$dir/public/realm-id.next" "$dir/public/realm-id" || return 1

  cat <<EOF
The account-key authority is set up (realm $realm).
  Record the anchors digest somewhere other than this host:
    sha384=$anchors_sha
  Move $export_dir/recovery-a.p8 and recovery-b.p8 to separate offline media
  now, and keep the passphrase apart from both. Only they can replace the
  primary keys, which stay in $dir/root-keys for renewal.
  The first delegation expires in 180 days. Renew it before then with
  concord-selfhost authority renew; health warns from 21 days before.
EOF
  (( sealed )) || cat <<EOF
  It is not sealed. Sealing the control plane's accounts is step 3 of the
  activation sequence, which needs the control plane's authority
  integration. Until then nothing calls the authority.
EOF
}

# ── health ─────────────────────────────────────────────────────────────
readonly AUTHORITY_WARN_MS=$((21 * 86400000))

# _authority_health — for `concord-selfhost health`. 3 when init has not run
# (nothing to check); 0 with more than 21 days left; 2 within 21 days (a
# warning: the authority still signs); 1 when the delegation has expired or
# its record cannot be read.
_authority_health() {
  local dir na now left
  dir="$(_authority_env AUTHORITY_DIR /etc/concord-authority)" || return 1
  [[ -f "$dir/public/trust" ]] || return 3
  # An authority set up before the record existed gets it here, from the
  # root-only tool, when health runs as root and the tool is safe to run.
  ! _authority_backfill_ok "$dir" \
    || _authority_record_not_after "$dir/tools/authority-ceremony" "$dir" >/dev/null 2>&1 || :
  na="$(cat -- "$dir/public/delegation-not-after-ms" 2>/dev/null)"
  now="$(date +%s%3N)"
  if [[ ! "$na" =~ ^[0-9]+$ || ! "$now" =~ ^[0-9]{13}$ ]]; then
    echo '✗ cannot read when the authority delegation expires' >&2
    return 1
  fi
  left=$(( na - now ))
  if [[ "$left" -le 0 ]]; then
    echo '✗ the authority delegation has expired: run concord-selfhost authority renew' >&2
    return 1
  fi
  local days=$(( left / 86400000 ))
  if [[ "$left" -le "$AUTHORITY_WARN_MS" ]]; then
    printf '! the authority delegation expires in %d days: run concord-selfhost authority renew\n' "$days" >&2
    return 2
  fi
  printf 'authority delegation valid for %d more days\n' "$days"
}

# _authority_backfill_ok DIR — health may run DIR's ceremony tool: the
# record is missing, and only root or the user running health can change the
# tool or any directory above it, as init and renew require. Otherwise a
# planted tool would run as root from up, update and restore.
_authority_backfill_ok() {
  local tool="$1/tools/authority-ceremony" uid mode
  [[ ! -s "$1/public/delegation-not-after-ms" && -f "$tool" && -x "$tool" && ! -L "$tool" ]] || return 1
  _authority_safe_dir "$1/tools" 2>/dev/null || return 1
  read -r uid mode < <(stat -c '%u %A' -- "$tool") || return 1
  [[ ( "$uid" == 0 || "$uid" == "$(id -u)" ) && "${mode:5:1}${mode:8:1}" == -- ]]
}

# ── up, stop and down ──────────────────────────────────────────────────
# _authority_lifecycle up|stop|down — the stack's verbs also manage the
# authority once init or upgrade has started, and do nothing before. up
# rebuilds the image, then stops serve, migrates and starts it again (DoR
# deploys: migrate refuses while serve runs), so `update` brings the
# authority along. It runs only on a finished setup, which has realm-id.
# stop and down also clear what a failed setup started. down keeps the
# authority's volumes, as the stack's down keeps its own.
_authority_lifecycle() {
  local dir realm
  dir="$(_authority_env AUTHORITY_DIR /etc/concord-authority)" || return 1
  [[ "$dir" == /* ]] || { _authority_fail 'AUTHORITY_DIR must be an absolute path'; return 1; }
  [[ -f "$dir/public/trust" ]] || return 0
  _authority_safe_dir "$dir" || return 1
  selfhost_storage_project_identity "$PROJECT_ROOT" || return 1
  case "$1" in
    up)
      realm="$(cat -- "$dir/public/realm-id" 2>/dev/null)" || realm=""
      [[ "$realm" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || {
        _authority_fail "$dir/public/realm-id is missing, so the authority is left alone. Either authority init or upgrade did not finish: remove $dir and the authority's volumes, then run it again. Or it ran before this release: as root, write the realm_id from $dir/ceremony/anchors.json to $dir/public/realm-id, mode 0644"
        return 1
      }
      # Files set up on 0.4.x are contract v1 revision 1, which this release
      # does not start on: rebuilding and migrating would only stop it.
      [[ "$(cat -- "$dir/public/contract-rev" 2>/dev/null)" == "$AUTHORITY_CONTRACT_REV" ]] || {
        _authority_fail "$dir/public/contract-rev is missing, so the authority is left alone: it was set up on 0.4.x, and this release cannot start it on those files. As root, run concord-selfhost authority upgrade-contract, then concord-selfhost authority renew (docs/self-hosting/authority-contract-upgrade.md)"
        return 1
      }
      _authority_note_realm "$realm" \
        || _authority_warn "cannot record realm $realm in the control plane's database; run concord-selfhost up again before you set up another authority"
      echo "Updating the account-key authority..."
      _authority_compose build authority || { _authority_fail 'cannot build the authority image'; return 1; }
      _authority_compose stop authority || { _authority_fail 'cannot stop the authority'; return 1; }
      _authority_compose --profile authority-owner run --rm authority-owner migrate --realm "$realm" \
        || { _authority_fail 'authority migrate failed; the authority is stopped'; return 1; }
      _authority_compose up -d --no-deps --force-recreate authority || { _authority_fail 'the authority did not start'; return 1; }
      _authority_running || { _authority_fail 'the authority did not stay up'; return 1; }
      ;;
    stop) _authority_compose stop ;;
    down) _authority_compose --profile authority-owner down ;;
    *) _authority_fail 'usage: _authority_lifecycle up|stop|down'; return 1 ;;
  esac
}

# ── renew ──────────────────────────────────────────────────────────────
# `authority renew` signs delegation serial + 1 with A and B (§2.16): a new
# RSK and a new CAK, min_valid_serial = the new serial, a new 180-d window,
# and everything else as the current delegation has it, except that the scope
# keeps only the values AUTHORITY_SCOPE grants: a renewal drops an op this
# release withholds and never adds one. The authority TLS
# key rotates only when the operator asks (--rotate-tls), since it is not a
# validity control (D-204), and by overlap (DoR T11, P-OVERLAP): the
# delegation lists the live key and its successor, the authority switches to
# the successor, and the next renew drops the outgoing key. The CP TLS pins
# stay: the CP holds that key, and the client does not rotate it yet. Then it
# installs the new trust
# and keys and recreates the authority, which installs the new delegation.
# A failure before the swap leaves the old files as they were. After it,
# renew only goes forward: the authority installs the delegation in its
# database once it starts, and from then on the old RSK is not in the
# high-water delegation, so the old files cannot run it. A control plane that
# runs the authority client on this directory's public/trust and cp/ switches
# to the new CAK once the authority reports the new delegation, within about
# two minutes, and after --rotate-tls pins the new TLS key from the trust file.
_authority_renew() {
  local rotate_tls=0
  case "$#:${1-}" in
    0:) ;;
    1:--rotate-tls) rotate_tls=1 ;;
    *) _authority_fail 'usage: concord-selfhost authority renew [--rotate-tls]'; return 1 ;;
  esac
  _authority_require_root || return 1
  local c dir
  for c in docker python3; do
    command -v "$c" >/dev/null || { _authority_fail "$c is required"; return 1; }
  done
  [[ -f "$PROJECT_ROOT/.env" ]] || { _authority_fail 'no .env: install the stack first'; return 1; }
  dir="$(_authority_env AUTHORITY_DIR /etc/concord-authority)" || return 1
  [[ "$dir" == /* ]] || { _authority_fail 'AUTHORITY_DIR must be an absolute path'; return 1; }
  [[ -f "$dir/public/trust" ]] || { _authority_fail "no authority in $dir: run concord-selfhost authority init first"; return 1; }
  _authority_safe_dir "$dir" || return 1
  [[ "$(cat -- "$dir/public/contract-rev" 2>/dev/null)" == "$AUTHORITY_CONTRACT_REV" ]] \
    || { _authority_fail "$dir/public/contract-rev is missing: the authority was set up on 0.4.x and its files are contract v1 revision 1. Run concord-selfhost authority upgrade-contract first (docs/self-hosting/authority-contract-upgrade.md)"; return 1; }
  [[ ! -e "$dir/stage" ]] || { _authority_fail "$dir/stage exists: a renew is running, or one stopped; remove it and try again"; return 1; }
  # A rollback that failed leaves FILE.prev and FILE.next; the operator puts them
  # back by hand, and until then another renew would overwrite them.
  local f s
  for f in public/trust secrets/rsk cp/cak secrets/tls-key; do
    for s in prev next; do
      [[ ! -e "$dir/$f.$s" && ! -L "$dir/$f.$s" ]] \
        || { _authority_fail "$dir/$f.$s exists: a renew stopped part way; put the old files back (move FILE.prev to FILE), remove the .next files, and try again"; return 1; }
    done
  done
  selfhost_storage_project_identity "$PROJECT_ROOT" || return 1
  ( umask 077 && _authority_renew_keys "$dir" "$rotate_tls" )
}

_authority_renew_keys() {
  local dir="$1" rotate_tls="$2" stage="$1/stage" tool="$1/tools/authority-ceremony"
  local serial next now spec signed dropped op
  # shellcheck disable=SC2034 # keygen sets a point and a pin; not every one is used
  local rsk_point rsk_pin cak_point cak_pin tls_point='' tls_pin
  [[ -x "$tool" ]] || { _authority_fail "no ceremony tool in $dir/tools"; return 1; }
  [[ "$("$tool" version 2>/dev/null)" == "contract=v1r$AUTHORITY_CONTRACT_REV" ]] \
    || { _authority_fail "the ceremony tool at $tool predates this release: run concord-selfhost authority upgrade-contract to rebuild it"; return 1; }
  serial="$(_authority_trust_value "$tool" "$dir" "$dir/public/trust" serial)" || { _authority_fail 'show-trust failed on the current trust'; return 1; }
  next=$((serial + 1)) spec="$dir/ceremony/delegation-$next.json" signed="$dir/ceremony/delegation-$next.signed"
  [[ -f "$dir/ceremony/delegation-$serial.json" ]] || { _authority_fail "no record of delegation $serial in $dir/ceremony"; return 1; }
  # After a succession (docs/self-hosting/authority-key-succession.md) the
  # record and root-keys must be the new generation's: sign-delegation needs
  # the current primaries, and serials restart in each generation.
  local gen rec_gen k want got
  gen="$(_authority_trust_value "$tool" "$dir" "$dir/public/trust" generation)" || { _authority_fail 'show-trust gave no generation'; return 1; }
  rec_gen="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1]))["product_root_gen"]))' "$dir/ceremony/delegation-$serial.json")" \
    || { _authority_fail "cannot read the generation of delegation $serial"; return 1; }
  [[ "$rec_gen" == "$gen" ]] \
    || { _authority_fail "$dir/ceremony/delegation-$serial.json is generation $rec_gen, but the trust's current delegation is generation $gen: after a succession, record the new generation's delegation there (docs/self-hosting/authority-key-succession.md)"; return 1; }
  for k in a b; do
    want="$("$tool" show-trust --anchors "$dir/public/anchors" --trust "$dir/public/trust" | sed -n "s/^primary_$k=//p")"
    [[ -n "$want" ]] || { _authority_fail "show-trust printed no primary_$k"; return 1; }
    _authority_point got -in "$dir/root-keys/primary-$k.pem" 2>/dev/null && [[ "$got" == "$want" ]] \
      || { _authority_fail "$dir/root-keys/primary-$k.pem is not primary ${k^^} of generation $gen: after a succession, install the new generation's primary keys there (docs/self-hosting/authority-key-succession.md)"; return 1; }
  done
  [[ ! -e "$spec" && ! -e "$signed" ]] || { _authority_fail "$spec or its signed copy already exists"; return 1; }
  # The next delegation keeps the last TLS key listed, so that must be the key
  # in use. If it is not (files restored by hand), renew would drop the live key
  # and the authority would refuse to start after the point of no return.
  local live_tls listed_tls
  _authority_point live_tls -inform DER -in "$dir/secrets/tls-key" 2>/dev/null \
    || { _authority_fail "cannot read the TLS key point from $dir/secrets/tls-key"; return 1; }
  listed_tls="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["authority_tls_keys"][-1])' "$dir/ceremony/delegation-$serial.json")" \
    || { _authority_fail "cannot read the TLS keys of delegation $serial"; return 1; }
  [[ "$live_tls" == "$listed_tls" ]] \
    || { _authority_fail "$dir/secrets/tls-key is not the last TLS key delegation $serial lists: restore the key the authority uses, then try again"; return 1; }

  echo "Generating the new RSK and CAK..."
  mkdir -m 0700 "$stage" || { _authority_fail "cannot create $stage"; return 1; }
  _authority_chown "$AUTHORITY_APP_UID:$AUTHORITY_APP_UID" "$stage" || { _authority_renew_unstage "$dir" "$next"; return 1; }
  _authority_keygen "$stage" rsk rsk || { _authority_renew_unstage "$dir" "$next"; return 1; }
  _authority_keygen "$stage" cak cak || { _authority_renew_unstage "$dir" "$next"; return 1; }
  if (( rotate_tls )); then
    echo "Generating the new authority TLS key..."
    _authority_keygen "$stage" tls-key tls || { _authority_renew_unstage "$dir" "$next"; return 1; }
  fi
  now="$(date +%s%3N)" && [[ "$now" =~ ^[0-9]{13}$ ]] \
    || { _authority_warn 'cannot read the time in milliseconds'; _authority_renew_unstage "$dir" "$next"; return 1; }
  # The current delegation's spec, with the fields a renewal changes. The
  # live TLS key is the last one listed: init lists one, and a rotation lists
  # the outgoing key, then its successor. The next delegation keeps the live
  # key and adds a new one when asked; an outgoing key drops out. The scope
  # keeps only the values this release grants: a withheld op drops out and
  # nothing is added. The values dropped are printed, for the report below.
  dropped=$(python3 -c '
import json, sys
src, dst, serial, rsk, cak, tls, nb, life, gen, granted = sys.argv[1:]
d = json.load(open(src))
allowed = set(granted.split())
dropped = [s for s in d["scope"] if s not in allowed]
d.update(serial=int(serial), min_valid_serial=int(serial), product_root_gen=int(gen), rsk_public_keys=[rsk], cak_public_keys=[cak],
         authority_tls_keys=d["authority_tls_keys"][-1:] + ([tls] if tls else []),
         not_before_ms=int(nb), not_after_ms=int(nb) + int(life),
         scope=[s for s in d["scope"] if s in allowed])
if not d["scope"]:
    sys.exit("no scope value is left")
with open(dst, "x") as f:
    json.dump(d, f, separators=(",", ":"))
    f.write("\n")
print(" ".join(dropped))
' "$dir/ceremony/delegation-$serial.json" "$spec" "$next" "$rsk_point" "$cak_point" "$tls_point" "$((now - 60000))" "$AUTHORITY_LIFETIME_MS" "$gen" "$AUTHORITY_SCOPE") \
    || { _authority_warn 'cannot write the next delegation spec'; _authority_renew_unstage "$dir" "$next"; return 1; }

  echo "Signing delegation $next..."
  "$tool" sign-delegation --anchors "$dir/public/anchors" --trust "$dir/public/trust" --spec "$spec" \
    --out "$signed" --key-file "$dir/root-keys/primary-a.pem" --key-file "$dir/root-keys/primary-b.pem" --yes </dev/null >/dev/null \
    || { _authority_warn 'sign-delegation failed'; _authority_renew_unstage "$dir" "$next"; return 1; }
  "$tool" add-trust --anchors "$dir/public/anchors" --trust "$dir/public/trust" --signed "$signed" \
    --out "$dir/public/trust.next" >/dev/null \
    || { _authority_warn 'add-trust failed'; _authority_renew_unstage "$dir" "$next"; return 1; }
  [[ "$(_authority_trust_value "$tool" "$dir" "$dir/public/trust.next" serial)" == "$next" ]] \
    || { _authority_warn "the new trust does not hold delegation $next"; _authority_renew_unstage "$dir" "$next"; return 1; }

  echo "Installing delegation $next and restarting the authority..."
  _authority_renew_place "$dir" "$rotate_tls" || { _authority_warn 'cannot stage the new keys'; _authority_renew_unstage "$dir" "$next"; return 1; }
  if ! _authority_renew_swap "$dir" next prev; then
    if _authority_renew_swap "$dir" prev next; then
      _authority_renew_unstage "$dir" "$next"
    else
      _authority_warn "cannot put the old files back. Each of $dir/public/trust, $dir/secrets/rsk, $dir/secrets/tls-key and $dir/cp/cak with a .prev beside it: move FILE.prev to FILE. Then remove $dir/stage and the .next files."
    fi
    return 1
  fi
  # From here on delegation $next is the authority's: no way back (see above).
  rm -f -- "$dir/public/trust.prev" "$dir/secrets/rsk.prev" "$dir/cp/cak.prev" "$dir/secrets/tls-key.prev"
  for op in $dropped; do
    printf 'Delegation %s no longer grants %s.\n' "$next" "$op"
  done
  _authority_record_not_after "$tool" "$dir" \
    || _authority_warn "health's expiry record was not updated; run: $tool show-trust --anchors $dir/public/anchors --trust $dir/public/trust | sed -n 's/^not_after_ms=//p' >$dir/public/delegation-not-after-ms"
  if _authority_compose up -d --no-deps --force-recreate authority && _authority_running; then
    printf 'Delegation %s is installed; it expires in 180 days.\n' "$next"
    (( rotate_tls )) && echo 'The authority now uses a new TLS key. The old one stays listed until the next renew drops it: renew again only after every client holds this delegation. A control plane that runs the authority client pins the new key by itself.'
    return 0
  fi
  # A retry would sign another delegation for nothing: fix the cause instead.
  _authority_fail "delegation $next and its keys are in place, but the authority did not stay up on them. Fix the cause from its logs, then recreate it. Do not put the old files back: the authority may already hold delegation $next."
}

# _authority_renew_place DIR ROTATE_TLS — the new RSK, CAK and, after --rotate-tls,
# TLS key from the stage to FILE.next beside the live ones, with their final
# owners and modes.
_authority_renew_place() {
  chmod 0644 "$1/public/trust.next" || return 1
  mv -- "$1/stage/rsk" "$1/secrets/rsk.next" || return 1
  _authority_regular "$1/secrets/rsk.next" || return 1
  chmod 0400 "$1/secrets/rsk.next" || return 1
  mv -- "$1/stage/cak" "$1/cp/cak.next" || return 1
  _authority_regular "$1/cp/cak.next" || return 1
  _authority_chown "$AUTHORITY_CP_UID:$AUTHORITY_CP_UID" "$1/cp/cak.next" || return 1
  chmod 0400 "$1/cp/cak.next" || return 1
  [[ $2 == 1 || ( ! -e "$1/stage/tls-key" && ! -L "$1/stage/tls-key" ) ]] || return 1
  if (( $2 )); then
    mv -- "$1/stage/tls-key" "$1/secrets/tls-key.next" || return 1
    _authority_regular "$1/secrets/tls-key.next" || return 1
    chmod 0400 "$1/secrets/tls-key.next" || return 1
  fi
  rmdir -- "$1/stage"
}

# _authority_renew_unstage DIR SERIAL — before the install, a failure removes
# what this run made, and the live files stay as they were.
_authority_renew_unstage() {
  rm -rf -- "$1/stage" "$1/ceremony/delegation-$2.json" "$1/ceremony/delegation-$2.signed" \
    "$1/public/trust.next" "$1/secrets/rsk.next" "$1/cp/cak.next" "$1/secrets/tls-key.next"
}

# _authority_renew_swap DIR FROM TO — each of trust, rsk, cak and tls-key: the live
# file, if there is one, becomes FILE.TO and FILE.FROM becomes the live file.
# A swap back after a failure part way through therefore finds every file.
_authority_renew_swap() {
  local f
  for f in "$1/public/trust" "$1/secrets/rsk" "$1/cp/cak" "$1/secrets/tls-key"; do
    [[ -e "$f.$2" ]] || continue
    [[ ! -e "$f" ]] || mv -f -- "$f" "$f.$3" || { _authority_fail "cannot swap $f"; return 1; }
    mv -f -- "$f.$2" "$f" || { _authority_fail "cannot swap $f"; return 1; }
  done
}

# ── upgrade-contract ───────────────────────────────────────────────────
# `authority upgrade-contract` moves an authority set up on 0.4.x from
# contract v1 revision 1 to revision 2 (docs/self-hosting/authority-contract-upgrade.md).
# Every step can run again, and public/contract-rev is written only once the
# authority has started on the converted files, so a run that stops part way
# is finished by running it again:
#   1. the new ceremony tool, as tools/authority-ceremony.next, and the
#      authority image: converting needs the new tool, and the owner steps
#      below run in the new image;
#   2. the original anchors, trust and delegation records, archived once to
#      ceremony/rev1/; every run converts from there, and none changes it;
#   3. convert-rev1 from the archive into a fresh staging directory, with
#      primaries A and B as renew signs. On the run that made the archive, a
#      refusal (a realm with a succession) removes what this run made and
#      changes nothing else; on a later run it keeps the archive. Exit 3
#      means the archive is already revision 2, which is refused when this
#      run made it: the originals were swapped out by an earlier run;
#   4. the authority stopped, and the converted files swapped in;
#   5. its database started, then migrate and legacy-trust-reset, which
#      deletes the revision-1 delegation rows the archive's trust lists;
#   6. the new tool swapped in, the authority started and checked;
#   7. the new anchors digest printed, then public/contract-rev, last.
_authority_upgrade_contract() {
  (( $# == 0 )) || { _authority_fail 'usage: concord-selfhost authority upgrade-contract'; return 1; }
  _authority_require_root || return 1
  local c dir realm
  for c in docker python3 openssl; do
    command -v "$c" >/dev/null || { _authority_fail "$c is required"; return 1; }
  done
  [[ -f "$PROJECT_ROOT/.env" ]] || { _authority_fail 'no .env: install the stack first'; return 1; }
  dir="$(_authority_env AUTHORITY_DIR /etc/concord-authority)" || return 1
  [[ "$dir" == /* ]] || { _authority_fail 'AUTHORITY_DIR must be an absolute path'; return 1; }
  [[ -f "$dir/public/trust" ]] || { _authority_fail "no authority in $dir: there is nothing to upgrade"; return 1; }
  _authority_safe_dir "$dir" || return 1
  realm="$(cat -- "$dir/public/realm-id" 2>/dev/null)" || realm=''
  [[ "$realm" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
    || { _authority_fail "$dir/public/realm-id is missing: authority init or upgrade did not finish, or ran before this record existed. As root, write the realm_id from $dir/ceremony/anchors.json to $dir/public/realm-id, mode 0644, then run upgrade-contract again"; return 1; }
  if [[ "$(cat -- "$dir/public/contract-rev" 2>/dev/null)" == "$AUTHORITY_CONTRACT_REV" ]]; then
    echo "The account-key authority is already on contract v1 rev $AUTHORITY_CONTRACT_REV: nothing to do."
    _authority_upgrade_digest "$dir" || _authority_warn "cannot read the digest of $dir/public/anchors"
    return 0
  fi
  selfhost_storage_project_identity "$PROJECT_ROOT" || return 1
  ( umask 077 && _authority_upgrade_steps "$dir" "$realm" )
}

_authority_upgrade_steps() {
  local dir="$1" realm="$2" tool="$1/tools/authority-ceremony" next="$1/tools/authority-ceremony.next"
  local archive="$1/ceremony/rev1" stage="$1/contract-stage" out rc=0 made=0 d
  local -a drop=()
  echo "Building the ceremony tool and the authority image..."
  _authority_build_tool "$dir" authority-ceremony.next || return 1
  [[ "$("$next" version 2>/dev/null)" == "contract=v1r$AUTHORITY_CONTRACT_REV" ]] \
    || { _authority_fail "the ceremony tool built from $PROJECT_ROOT does not write contract v1r$AUTHORITY_CONTRACT_REV"; return 1; }
  _authority_compose build authority || { _authority_fail 'cannot build the authority image'; return 1; }
  if [[ ! -e "$archive" ]]; then
    echo "Archiving the revision-1 files to $archive..."
    _authority_upgrade_archive "$dir" "$archive" || { _authority_fail "cannot archive the revision-1 files to $archive"; return 1; }
    made=1
  fi

  echo "Converting the archive to contract v1 rev 2..."
  rm -rf -- "$stage" || return 1
  out="$("$next" convert-rev1 --in "$archive" --out "$stage" --key-file "$dir/root-keys/primary-a.pem" \
    --key-file "$dir/root-keys/primary-b.pem" --yes </dev/null)" || rc=$?
  case "$rc" in
    0)
      [[ "$(sed -n 's/^realm_id=//p' <<<"$out")" == "$realm" ]] \
        || { _authority_fail "the converted anchors are not those of realm $realm"; return 1; }
      # Each revision-1 delegation's msg digest: the rows legacy-trust-reset deletes.
      if ! d="$(_authority_trust_digests "$archive/trust")" || [[ -z "$d" ]]; then
        _authority_fail "cannot read the delegation digests of $archive/trust"
        return 1
      fi
      mapfile -t drop <<<"$d"
      ;;
    3)
      # An archive this run made from files already in rev 2: an earlier run
      # swapped them in and the revision-1 originals are gone, so the reset
      # would have nothing to drop.
      if (( made )); then
        rm -rf -- "$archive"
        rm -f -- "$next"
        _authority_fail "$archive is missing and the files in $dir are already contract v1 rev $AUTHORITY_CONTRACT_REV: an earlier run swapped them in, and the revision-1 originals it needs are gone. Restore $archive from a backup, then run concord-selfhost authority upgrade-contract again"
        return 1
      fi
      echo "The archive is already contract v1 rev $AUTHORITY_CONTRACT_REV: nothing to convert."
      ;;
    *)
      rm -f -- "$next"
      if (( made )); then
        # The first run: no archive before it, so nothing has been swapped in.
        # The archive is a copy of files still in place, so removing it loses nothing.
        # Exit 1 is both a refusal and an error such as an unreadable key file.
        rm -rf -- "$archive"
        _authority_fail "convert-rev1 failed (above); this run did not change the authority or its files. If it says the realm cannot be converted, re-initialise it (docs/self-hosting/authority-contract-upgrade.md); otherwise fix the cause it shows and run concord-selfhost authority upgrade-contract again. If an earlier upgrade-contract run got as far as swapping files in and $archive was removed since, do not re-initialise: restore $archive from a backup and run concord-selfhost authority upgrade-contract again"
      else
        _authority_fail "convert-rev1 failed (above): fix the cause shown above and run concord-selfhost authority upgrade-contract again"
      fi
      return 1
      ;;
  esac

  echo "Stopping the authority and installing the converted files..."
  _authority_compose stop authority || { _authority_fail 'cannot stop the authority'; return 1; }
  if [[ -d "$stage" ]]; then
    _authority_upgrade_swap "$dir" "$stage" || return 1
  fi

  echo "Starting the authority database and running its owner steps..."
  _authority_compose up -d --wait authority-postgres || { _authority_fail 'the authority database did not start; the authority is stopped'; return 1; }
  _authority_compose --profile authority-owner run --rm authority-owner migrate --realm "$realm" \
    || { _authority_fail 'migrate failed; the authority is stopped'; return 1; }
  local -a args=(--realm "$realm")
  for d in ${drop[@]+"${drop[@]}"}; do args+=(--drop "$d"); done
  _authority_compose --profile authority-owner run --rm authority-owner legacy-trust-reset "${args[@]}" \
    || { _authority_fail 'legacy-trust-reset failed; the authority is stopped'; return 1; }

  echo "Starting the authority..."
  mv -f -- "$next" "$tool" || { _authority_fail "cannot install the ceremony tool at $tool"; return 1; }
  _authority_compose up -d --no-deps --force-recreate authority || { _authority_fail 'the authority did not start'; return 1; }
  _authority_running \
    || { _authority_fail 'the authority did not stay up on the converted files: fix the cause from its logs, then run concord-selfhost authority upgrade-contract again'; return 1; }
  _authority_record_not_after "$tool" "$dir" || _authority_warn "health's expiry record was not updated"
  echo "The account-key authority is running on the converted files (realm $realm)."
  # Before the record, so a run that stops here has printed it; every later
  # run prints it again.
  _authority_upgrade_digest "$dir" || { _authority_fail "cannot read the digest of $dir/public/anchors"; return 1; }
  # Last, as the mark of a finished upgrade: renew and up require it.
  _authority_public "$dir" contract-rev "$AUTHORITY_CONTRACT_REV" || { _authority_fail "cannot write $dir/public/contract-rev"; return 1; }
  rm -rf -- "$stage"
  cat <<EOF
The account-key authority is on contract v1 rev $AUTHORITY_CONTRACT_REV (realm $realm).
  The original files stay in $archive.
  Now run concord-selfhost authority renew.
EOF
}

# _authority_upgrade_digest DIR — the SHA-384 of DIR/public/anchors, for the
# operator to record where they recorded the digest authority init printed.
_authority_upgrade_digest() {
  local sha
  sha="$(openssl dgst -sha384 -r "$1/public/anchors" | cut -c1-96)" && [[ "$sha" =~ ^[0-9a-f]{96}$ ]] || return 1
  cat <<EOF
  The anchors gained a field in contract v1 rev $AUTHORITY_CONTRACT_REV, so their digest changed. Record
  the new one where you recorded the digest that authority init printed:
    sha384=$sha
EOF
}

# _authority_upgrade_archive DIR ARCHIVE — the anchors, trust and every
# delegation-N.signed record, copied with their modes to ARCHIVE (0700) by way
# of ARCHIVE.tmp, so ARCHIVE exists only complete.
_authority_upgrade_archive() {
  local f
  rm -rf -- "$2.tmp" && mkdir -m 0700 "$2.tmp" || return 1
  cp -p -- "$1/public/anchors" "$1/public/trust" "$2.tmp/" || return 1
  for f in "$1"/ceremony/delegation-*.signed; do
    [[ -e "$f" ]] || continue
    cp -p -- "$f" "$2.tmp/" || return 1
  done
  mv -- "$2.tmp" "$2"
}

# _authority_upgrade_swap DIR STAGE — the converted anchors and trust into
# public/ (0644) and each delegation record into ceremony/ (0600), each by
# FILE.next and a rename. A re-run converts again and swaps the same anchors
# and messages in.
_authority_upgrade_swap() {
  local f name dst mode
  for f in "$2"/*; do
    name="${f##*/}"
    case "$name" in
      anchors|trust) dst="$1/public/$name" mode=0644 ;;
      delegation-*.signed) dst="$1/ceremony/$name" mode=0600 ;;
      *) _authority_fail "the conversion wrote an unexpected file $f"; return 1 ;;
    esac
    _authority_regular "$f" || return 1
    if ! { rm -f -- "$dst.next" && cp -- "$f" "$dst.next" && chmod "$mode" "$dst.next" && mv -f -- "$dst.next" "$dst"; }; then
      _authority_fail "cannot install $dst"
      return 1
    fi
  done
}

# _authority_trust_digests TRUST — the SHA-384 of each delegation msg in a
# trust file, one per line in hex: the digest the database keys a row by.
_authority_trust_digests() {
  python3 -c '
import base64, hashlib, json, sys
t = json.load(open(sys.argv[1]))
if t[:3] != ["concord-account-authority", 1, "trust"]:
    sys.exit("not a trust file")
for item in t[3]:
    s = json.loads(base64.b64decode(item, validate=True))
    if s[:4] != ["concord-account-authority", 1, "signed", "delegation"]:
        sys.exit("a trust item is not a signed delegation")
    print(hashlib.sha384(base64.b64decode(s[4], validate=True)).hexdigest())
' "$1"
}
