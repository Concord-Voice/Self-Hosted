#!/usr/bin/env bash
# Assert the static source-bucket contract shared by the shipped vhost and the
# blue/green real-nginx fixture. Runtime requests are covered by deploy CI's
# nginx harness, which supplies the same binary map.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VHOST="$ROOT/infrastructure/deploy/nginx/concordvoice.conf"
BLUEGREEN="$ROOT/infrastructure/deploy/tests/test-control-plane-bluegreen-nginx.sh"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

# shellcheck disable=SC2016 # literal nginx variable names and capture group
grep -qF 'map $binary_remote_addr $source_addr_bucket {' "$VHOST" || fail 'source bucket map missing'
# shellcheck disable=SC2016 # literal nginx regex capture
grep -qF '"~^(\C{8})" $1;' "$VHOST" || fail 'source bucket /64 binary capture missing'

# The mapped-IPv4 arm must exist in both copies and precede the /64 arm: nginx
# evaluates regex map arms in order, and a mapped peer's first 8 bytes are zero.
# shellcheck disable=SC2016 # literal nginx regex capture
mapped='"~^\x00{10}\xff\xff(\C{4})$" $1;'
for file in "$VHOST" "$BLUEGREEN"; do
  grep -qF "$mapped" "$file" || fail "mapped-IPv4 unmap arm missing in ${file##*/}"
  mapped_line=$(grep -nF "$mapped" "$file" | head -1 | cut -d: -f1)
  # shellcheck disable=SC2016 # literal nginx regex capture
  prefix_line=$(grep -nF '"~^(\C{8})" $1;' "$file" | head -1 | cut -d: -f1)
  [ "$mapped_line" -lt "$prefix_line" ] || fail "mapped-IPv4 arm must precede the /64 arm in ${file##*/}"
done

# Verify the method-split limit_req keys preserve $source_addr_bucket.
grep -qF 'map $request_method $api_limit_key {' "$VHOST" || fail 'api_limit_key map missing'
grep -qF 'map $request_method $preflight_limit_key {' "$VHOST" || fail 'preflight_limit_key map missing'
# shellcheck disable=SC2016 # literal nginx variable names
awk '/^map \$request_method \$api_limit_key \{/,/^\}/' "$VHOST" | grep -qF 'OPTIONS "";' \
  || fail 'api_limit_key does not exclude OPTIONS'
# shellcheck disable=SC2016 # literal nginx variable names
awk '/^map \$request_method \$api_limit_key \{/,/^\}/' "$VHOST" | grep -qF 'default $source_addr_bucket;' \
  || fail 'api_limit_key does not default to source bucket'
# shellcheck disable=SC2016 # literal nginx variable names
awk '/^map \$request_method \$preflight_limit_key \{/,/^\}/' "$VHOST" | grep -qF 'OPTIONS $source_addr_bucket;' \
  || fail 'preflight_limit_key does not map OPTIONS to source bucket'
# shellcheck disable=SC2016 # literal nginx variable names
awk '/^map \$request_method \$preflight_limit_key \{/,/^\}/' "$VHOST" | grep -qF 'default "";' \
  || fail 'preflight_limit_key does not exclude non-OPTIONS'

for zone in api auth; do
  grep -qE "^limit_req_zone \\\$api_limit_key zone=${zone}:" "$VHOST" \
    || fail "request zone ${zone} does not use api_limit_key"
done
grep -qE "^limit_req_zone \\\$preflight_limit_key zone=api_preflight:" "$VHOST" \
  || fail 'request zone api_preflight does not use preflight_limit_key'
grep -qE "^limit_req_zone \\\$source_addr_bucket zone=ws_handshake:" "$VHOST" \
  || fail 'request zone ws_handshake does not use source bucket'
for zone in addr turn_addr; do
  grep -qE "^limit_conn_zone \\\$source_addr_bucket zone=${zone}:" "$VHOST" \
    || fail "connection zone ${zone} does not use source bucket"
done

# shellcheck disable=SC2016 # literal nginx variable name
if grep -Eq '^limit_(req|conn)_zone \$binary_remote_addr ' "$VHOST"; then
  fail 'a production limit zone still uses raw binary remote address'
fi
# shellcheck disable=SC2016 # literal nginx variable names
grep -qF 'map $binary_remote_addr $source_addr_bucket {' "$BLUEGREEN" \
  || fail 'blue-green fixture does not mirror source bucket map'

printf 'PASS: nginx source address bucket contract\n'
