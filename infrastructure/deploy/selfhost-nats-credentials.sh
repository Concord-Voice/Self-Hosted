#!/usr/bin/env bash
# Provision internal NATS credentials. Values never reach command output.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly KEY_TOOL="$SCRIPT_DIR/selfhost-nats-keys.py"
readonly RENEWAL_SECONDS=$((365 * 24 * 60 * 60))
readonly WARNING_SECONDS=$((60 * 24 * 60 * 60))

fail() {
  printf 'selfhost-nats-credentials: %s\n' "$1" >&2
  return 1
}

require_env() {
  local file=$1
  [[ -f "$file" && ! -L "$file" ]] || { fail 'environment file is missing or unsafe'; return 1; }
  [[ "$(stat -c '%a' "$file")" == 600 ]] || { fail 'environment file must have mode 0600'; return 1; }
}

get() {
  local key=$1 file=$2 line value='' count=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" == "$key="* ]] || continue
    count=$((count + 1))
    value="${line#*=}"
  done < "$file"
  (( count <= 1 )) || { fail "environment has duplicate $key"; return 1; }
  printf '%s' "$value"
}

put() {
  local key=$1 value=$2 file=$3 directory temporary line count=0 owner
  if [[ "$(get "$key" "$file")" == "$value" && -n "$value" ]]; then
    return 0
  fi
  directory="${file%/*}"
  [[ "$directory" != "$file" ]] || directory=.
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* && -d "$directory" && ! -L "$directory" ]] || {
    fail 'environment file is unsafe'
    return 1
  }
  owner="$(stat -c '%u:%g' "$file")" || return 1
  temporary="$(umask 077; mktemp "$directory/.nats-environment.XXXXXX")" || return 1
  trap 'rm -f -- "${temporary:-}"' RETURN
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == "$key="* ]]; then
      count=$((count + 1))
      (( count == 1 )) || { fail "environment has duplicate $key"; return 1; }
      printf '%s=%s\n' "$key" "$value" >> "$temporary"
    else
      printf '%s\n' "$line" >> "$temporary"
    fi
  done < "$file"
  (( count > 0 )) || printf '%s=%s\n' "$key" "$value" >> "$temporary"
  chmod 600 "$temporary"
  chown "$owner" "$temporary"
  mv -f -- "$temporary" "$file"
  temporary=''
  trap - RETURN
}

keyring_valid() {
  python3 -I -c '
import base64
import sys
text = sys.stdin.read().removesuffix(chr(10))
seen = set()
valid = bool(text)
for item in text.split(","):
    fields = item.split(":")
    if len(fields) != 2:
        valid = False
        continue
    kid, encoded = fields
    valid &= (
        1 <= len(kid) <= 16
        and kid.isascii()
        and kid.isalnum()
        and kid == kid.lower()
        and kid not in seen
    )
    seen.add(kid)
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
        valid &= len(raw) >= 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == encoded
    except Exception:
        valid = False
sys.exit(0 if valid else 1)
' <<< "$1"
}

generate_keyring() {
  python3 -I -c 'import base64, os; print("a:" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="))'
}

ensure_identity() {
  local seed_key=$1 public_key=$2 file=$3 seed public
  seed="$(get "$seed_key" "$file")" || return 1
  if [[ -z "$seed" ]]; then
    seed="$(python3 -I "$KEY_TOOL" generate)" || return 1
    put "$seed_key" "$seed" "$file" || return 1
  fi
  public="$(printf '%s' "$seed" | python3 -I "$KEY_TOOL" public 2>/dev/null)" || {
    fail "malformed $seed_key"
    return 1
  }
  put "$public_key" "$public" "$file"
}

uid_for() {
  case "$1" in
    server|ops-agent) printf 0 ;;
    control-plane) printf 10006 ;;
    media-plane) printf 10007 ;;
    *) return 1 ;;
  esac
}

revision_key_for() {
  case "$1" in
    server) printf NATS_SERVER_TLS_REVISION ;;
    control-plane) printf NATS_CONTROL_PLANE_TLS_REVISION ;;
    media-plane) printf NATS_MEDIA_PLANE_TLS_REVISION ;;
    ops-agent) printf NATS_OPS_AGENT_TLS_REVISION ;;
    *) return 1 ;;
  esac
}

revision_of() {
  openssl x509 -in "$1" -outform DER 2>/dev/null | openssl dgst -sha256 -r | awk '{print $1}'
}

keys_match() {
  local certificate=$1 key=$2 cert_public key_public result
  cert_public="$(mktemp)" || return 1
  key_public="$(mktemp)" || { rm -f -- "$cert_public"; return 1; }
  trap 'rm -f -- "$cert_public" "$key_public"' RETURN
  openssl x509 -in "$certificate" -pubkey -noout 2>/dev/null |
    openssl pkey -pubin -outform DER > "$cert_public" 2>/dev/null
  openssl pkey -in "$key" -pubout -outform DER > "$key_public" 2>/dev/null
  cmp -s "$cert_public" "$key_public"
  result=$?
  rm -f -- "$cert_public" "$key_public"
  trap - RETURN
  return "$result"
}

leaf_valid() {
  local root=$1 role=$2
  local certificate="$root/$role/cert.pem" key="$root/$role/key.pem"
  [[ -f "$key" && ! -L "$key" && "$(stat -c '%a:%u' "$key")" == "400:$(uid_for "$role")" ]] || return 1
  certificate_expected "$root" "$role" 2>/dev/null || return 1
  openssl x509 -checkend "$RENEWAL_SECONDS" -noout -in "$certificate" >/dev/null 2>&1 || return 1
  keys_match "$certificate" "$key"
}

write_ca() {
  local root=$1 stage
  stage="$(mktemp -d "$root/.ca.new.XXXXXX")" || return 1
  trap 'rm -rf -- "$stage"' RETURN
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$stage/ca.key" -out "$stage/ca.crt" -days 3650 \
    -subj '/CN=Concord Voice internal NATS CA' >/dev/null 2>&1 || return 1
  chmod 400 "$stage/ca.key"
  chmod 444 "$stage/ca.crt"
  chown 0:0 "$stage/ca.key" "$stage/ca.crt"
  chmod 711 "$stage"
  mv -T "$stage" "$root/ca"
  stage=''
  trap - RETURN
}

write_leaf() {
  local root=$1 role=$2 stage old config uid
  stage="$(mktemp -d "$root/.${role}.new.XXXXXX")" || return 1
  old="$root/.${role}.old.$$"
  config="$stage/openssl.cnf"
  uid="$(uid_for "$role")" || return 1
  trap 'rm -rf -- "$stage"' RETURN
  if [[ "$role" == server ]]; then
    printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' \
      'CN=concord-nats-server' '[v3]' \
      'subjectAltName=DNS:nats,DNS:concordvoice-nats,DNS:localhost,IP:127.0.0.1' \
      'extendedKeyUsage=serverAuth' > "$config"
  else
    printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' \
      "CN=concord-nats-$role" '[v3]' 'extendedKeyUsage=clientAuth' > "$config"
  fi
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$stage/key.pem" -out "$stage/request.csr" -config "$config" >/dev/null 2>&1 || return 1
  openssl x509 -req -in "$stage/request.csr" -CA "$root/ca/ca.crt" -CAkey "$root/ca/ca.key" \
    -CAcreateserial -out "$stage/cert.pem" -days 730 -sha256 -extfile "$config" -extensions v3 >/dev/null 2>&1 || return 1
  rm -f -- "$stage/request.csr" "$config"
  chmod 400 "$stage/key.pem"
  chmod 444 "$stage/cert.pem"
  chown "$uid:$uid" "$stage/key.pem"
  chown 0:0 "$stage/cert.pem"
  chmod 711 "$stage"
  if [[ -e "$root/$role" ]]; then
    mv -T "$root/$role" "$old" || return 1
  fi
  if ! mv -T "$stage" "$root/$role"; then
    [[ ! -e "$root/$role" && -e "$old" ]] && mv -T "$old" "$root/$role"
    return 1
  fi
  rm -rf -- "$old"
  stage=''
  trap - RETURN
}

prepare_root() {
  local root=$1
  [[ "$root" == /* && "$root" != / && "$root" != *'..'* && ! -L "$root" ]] || {
    fail 'NATS_CERTS_DIR is unsafe'
    return 1
  }
  # The operator verifies these files, so a new parent directory must be traversable.
  (umask 022; mkdir -p "$root") || return 1
  chown 0:0 "$root"
  chmod 711 "$root"
}

preflight() {
  command -v flock >/dev/null && command -v python3 >/dev/null && command -v openssl >/dev/null && [[ -x "$KEY_TOOL" ]] || {
    fail 'openssl, python3, flock, and NKey helper are required'
    return 1
  }
  if ! python3 -I "$KEY_TOOL" generate | python3 -I "$KEY_TOOL" public >/dev/null ||
    ! openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /dev/null >/dev/null 2>&1; then
    fail 'openssl lacks Ed25519 or P-256 support'
    return 1
  fi
}

ensure() {
  local file=$1 root ca_key ca_cert role ring revision_key revision
  [[ "$(id -u)" == 0 ]] || { fail 'ensure must run as root'; return 1; }
  require_env "$file" || return 1
  umask 077
  preflight || return 1
  exec 9>>"${file}.nats.lock"
  flock -x 9
  for role in NATS_CONTROL_PLANE NATS_MEDIA_PLANE NATS_OPS_AGENT; do
    ensure_identity "${role}_NKEY_SEED" "${role}_NKEY_PUBLIC" "$file" || return 1
  done
  ring="$(get BUS_MAC_KEYRING "$file")" || return 1
  if [[ -z "$ring" ]]; then
    ring="$(generate_keyring)" || return 1
    put BUS_MAC_KEYRING "$ring" "$file" || return 1
  fi
  keyring_valid "$ring" || { fail 'malformed BUS_MAC_KEYRING'; return 1; }
  root="$(get NATS_CERTS_DIR "$file")"
  root="${root:-/opt/concord/certs/nats}"
  put NATS_CERTS_DIR "$root" "$file"
  prepare_root "$root" || return 1
  ca_key="$root/ca/ca.key"
  ca_cert="$root/ca/ca.crt"
  if [[ ! -e "$ca_key" && ! -e "$ca_cert" ]]; then
    write_ca "$root" || return 1
  fi
  [[ -f "$ca_cert" && ! -L "$ca_cert" ]] || { fail 'internal NATS CA certificate is missing'; return 1; }
  if [[ ! -f "$ca_key" || -L "$ca_key" ]]; then
    for role in server control-plane media-plane ops-agent; do
      leaf_valid "$root" "$role" || { fail 'internal NATS CA key missing; see self-hosted TLS runbook'; return 1; }
    done
    printf 'selfhost-nats-credentials: internal NATS CA key is unavailable; existing leaves remain valid\n' >&2
  else
    keys_match "$ca_cert" "$ca_key" || { fail 'NATS CA key does not match its certificate'; return 1; }
    for role in server control-plane media-plane ops-agent; do
      leaf_valid "$root" "$role" || write_leaf "$root" "$role" || return 1
    done
  fi
  for role in server control-plane media-plane ops-agent; do
    keys_match "$root/$role/cert.pem" "$root/$role/key.pem" || { fail "NATS $role key mismatch"; return 1; }
    revision="$(revision_of "$root/$role/cert.pem")" || return 1
    [[ "$revision" =~ ^[0-9a-f]{64}$ ]] || { fail "could not fingerprint NATS $role certificate"; return 1; }
    revision_key="$(revision_key_for "$role")"
    put "$revision_key" "$revision" "$file" || return 1
  done
  verify "$file"
}

check() {
  local file=$1 root role
  verify "$file" || return 1
  root="$(get NATS_CERTS_DIR "$file")"
  for role in server control-plane media-plane ops-agent; do
    if ! openssl x509 -checkend "$WARNING_SECONDS" -noout -in "$root/$role/cert.pem" >/dev/null 2>&1; then
      printf 'selfhost-nats-credentials: NATS leaf renewal is due\n' >&2
      return 2
    fi
  done
}


certificate_expected() {
  local root=$1 role=$2 text item
  local certificate="$root/$role/cert.pem"
  [[ -f "$certificate" && ! -L "$certificate" && "$(stat -c '%a:%u' "$certificate")" == '444:0' ]] || {
    fail "NATS $role certificate is unsafe"
    return 1
  }
  openssl verify -CAfile "$root/ca/ca.crt" "$certificate" >/dev/null 2>&1 || {
    fail "NATS $role certificate does not chain to the internal CA"
    return 1
  }
  openssl x509 -checkend 0 -noout -in "$certificate" >/dev/null 2>&1 || {
    fail "NATS $role certificate is expired"
    return 1
  }
  text="$(openssl x509 -noout -issuer -subject -text -in "$certificate" 2>/dev/null)" || return 1
  [[ "$text" == *'CN = Concord Voice internal NATS CA'* ]] || {
    fail "NATS $role certificate has an unexpected issuer"
    return 1
  }
  if [[ "$role" == server ]]; then
    [[ "$text" == *'CN = concord-nats-server'* && "$text" == *'TLS Web Server Authentication'* ]] || {
      fail 'NATS server certificate has an unexpected role'
      return 1
    }
    for item in DNS:nats DNS:concordvoice-nats DNS:localhost 'IP Address:127.0.0.1'; do
      [[ "$text" == *"$item"* ]] || {
        fail 'NATS server certificate has an incomplete SAN set'
        return 1
      }
    done
  else
    [[ "$text" == *"CN = concord-nats-$role"* && "$text" == *'TLS Web Client Authentication'* &&
      "$text" != *'TLS Web Server Authentication'* ]] || {
      fail "NATS $role certificate has an unexpected role"
      return 1
    }
  fi
}

verify() {
  local file=$1 root role seed public expected revision_key revision key
  require_env "$file" || return 1
  for role in NATS_CONTROL_PLANE NATS_MEDIA_PLANE NATS_OPS_AGENT; do
    seed="$(get "${role}_NKEY_SEED" "$file")" || return 1
    public="$(get "${role}_NKEY_PUBLIC" "$file")" || return 1
    [[ -n "$seed" && -n "$public" ]] || {
      fail "${role} NKey identity is incomplete"
      return 1
    }
    expected="$(printf '%s' "$seed" | python3 -I "$KEY_TOOL" public 2>/dev/null)" || {
      fail "malformed ${role}_NKEY_SEED"
      return 1
    }
    [[ "$expected" == "$public" ]] || {
      fail "${role} NKey public key does not match its seed"
      return 1
    }
  done
  keyring_valid "$(get BUS_MAC_KEYRING "$file")" || {
    fail 'malformed BUS_MAC_KEYRING'
    return 1
  }
  root="$(get NATS_CERTS_DIR "$file")" || return 1
  [[ -n "$root" && -d "$root" && ! -L "$root" && "$(stat -c '%a:%u' "$root")" == '711:0' ]] || {
    fail 'NATS_CERTS_DIR is missing or unsafe'
    return 1
  }
  [[ -d "$root/ca" && ! -L "$root/ca" && "$(stat -c '%a:%u' "$root/ca")" == '711:0' &&
    -f "$root/ca/ca.crt" && ! -L "$root/ca/ca.crt" && "$(stat -c '%a:%u' "$root/ca/ca.crt")" == '444:0' ]] || {
    fail 'internal NATS CA public files are unsafe'
    return 1
  }
  if [[ -e "$root/ca/ca.key" ]]; then
    [[ ! -L "$root/ca/ca.key" && "$(stat -c '%a:%u' "$root/ca/ca.key")" == '400:0' ]] || {
      fail 'internal NATS CA key has unsafe mode or owner'
      return 1
    }
  fi
  for role in server control-plane media-plane ops-agent; do
    key="$root/$role/key.pem"
    [[ -d "$root/$role" && ! -L "$root/$role" && "$(stat -c '%a:%u' "$root/$role")" == '711:0' ]] || {
      fail "NATS $role path is unsafe"
      return 1
    }
    [[ -f "$key" && ! -L "$key" && "$(stat -c '%a:%u' "$key")" == "400:$(uid_for "$role")" ]] || {
      fail "NATS $role key is unsafe"
      return 1
    }
    certificate_expected "$root" "$role" || return 1
    revision_key="$(revision_key_for "$role")" || return 1
    revision="$(revision_of "$root/$role/cert.pem")" || return 1
    [[ "$revision" == "$(get "$revision_key" "$file")" ]] || {
      fail "NATS $role certificate revision is inconsistent"
      return 1
    }
  done
}
case "${1:-}" in
  preflight)
    [[ $# == 1 ]] || { fail 'usage: preflight'; exit 2; }
    preflight
    ;;
  ensure)
    [[ $# == 2 ]] || { fail 'usage: ensure ENV_FILE'; exit 2; }
    ensure "$2"
    ;;
  verify)
    [[ $# == 2 ]] || { fail 'usage: verify ENV_FILE'; exit 2; }
    verify "$2"
    ;;
  check)
    [[ $# == 2 ]] || { fail 'usage: check ENV_FILE'; exit 2; }
    check "$2"
    ;;
  *)
    printf 'usage: selfhost-nats-credentials.sh preflight|ensure ENV_FILE|verify ENV_FILE|check ENV_FILE\n' >&2
    exit 2
    ;;
esac
