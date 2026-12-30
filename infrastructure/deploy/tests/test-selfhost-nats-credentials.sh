#!/usr/bin/env bash
# Exercises NATS credential provisioning entirely inside an ephemeral root container.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly REPO_ROOT
readonly SOURCE_DIR="$REPO_ROOT/infrastructure/deploy"

# Static guards invoke every deployment test as the runner user. This one
# asserts service-specific key ownership, so re-enter only this read-only source slice
# in an ephemeral root container rather than requiring host privileges.
if [[ "$(id -u)" != 0 ]]; then
  image=concord-selfhost-hook:ubuntu24-v2
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --tag "$image" --file "$SOURCE_DIR/tests/Dockerfile.selfhost-hook" "$SOURCE_DIR/tests"
  fi
  exec docker run --rm --network none --security-opt no-new-privileges --user 0:0 \
    --mount "type=bind,source=$SOURCE_DIR,target=/repo/infrastructure/deploy,readonly" \
    --workdir /repo/infrastructure/deploy "$image" bash tests/test-selfhost-nats-credentials.sh
fi

case_root="$(mktemp -d)"
trap 'rm -rf -- "$case_root"' EXIT
chmod 711 "$case_root"

failures=0
pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; failures=$((failures + 1)); }

prepare_case() {
  local target=$1
  mkdir -p "$target/deploy"
  cp "$SOURCE_DIR/selfhost-nats-credentials.sh" "$SOURCE_DIR/selfhost-nats-keys.py" "$target/deploy/"
  chmod 711 "$target" "$target/deploy"
  chmod 755 "$target/deploy/selfhost-nats-credentials.sh" "$target/deploy/selfhost-nats-keys.py"
}

run_helper() {
  local target=$1
  shift
  bash "$target/deploy/selfhost-nats-credentials.sh" "$@"
}

fixture="$case_root/fixture"
prepare_case "$fixture"
environment="$fixture/environment"
printf 'NATS_CERTS_DIR=%s/nats\n' "$fixture" > "$environment"
chmod 600 "$environment"
chown 1000:1000 "$environment"

if run_helper "$fixture" preflight >/dev/null 2>&1; then
  pass 'preflight probes required tooling'
else
  fail 'preflight probes required tooling'
fi

if setpriv --reuid=1000 --regid=1000 --clear-groups \
  bash "$fixture/deploy/selfhost-nats-credentials.sh" ensure "$environment" >/dev/null 2>&1; then
  fail 'non-root ensure must fail'
else
  pass 'non-root ensure fails closed'
fi

transcript="$(run_helper "$fixture" ensure "$environment" 2>&1)" || fail 'root ensure provisions synthetic credentials'
if [[ -z "$transcript" ]]; then
  pass 'root ensure emits no credential material'
else
  fail 'root ensure emitted unexpected output'
fi

root="$fixture/nats"
if [[ "$(stat -c '%a:%u' "$environment")" == '600:1000' ]]; then
  pass 'environment mode and owner are preserved'
else
  fail 'environment mode and owner are preserved'
fi

for role in server control-plane media-plane ops-agent; do
  expected_uid=0
  [[ "$role" == control-plane ]] && expected_uid=10006
  [[ "$role" == media-plane ]] && expected_uid=10007
  if [[ "$(stat -c '%a:%u' "$root/$role/key.pem")" == "400:$expected_uid" \
    && "$(stat -c '%a' "$root/$role/cert.pem")" == 444 \
    && "$(stat -c '%a' "$root/$role")" == 711 ]]; then
    pass "$role leaf ownership and modes"
  else
    fail "$role leaf ownership and modes"
  fi
done

if [[ "$(stat -c '%a:%u' "$root/ca/ca.key")" == '400:0' \
  && "$(stat -c '%a' "$root/ca/ca.crt")" == 444 \
  && "$(stat -c '%a' "$root")" == 711 ]]; then
  pass 'CA ownership and public traversal modes'
else
  fail 'CA ownership and public traversal modes'
fi

if openssl x509 -in "$root/ca/ca.crt" -noout -text | grep -q 'id-ecPublicKey' \
  && openssl x509 -in "$root/control-plane/cert.pem" -noout -text | grep -q 'id-ecPublicKey'; then
  pass 'CA and leaves use P-256'
else
  fail 'CA and leaves use P-256'
fi

if grep -q '^NATS_CERTS_DIR='"$root"'$' "$environment" \
  && grep -Eq '^NATS_(SERVER|CONTROL_PLANE|MEDIA_PLANE|OPS_AGENT)_TLS_REVISION=[0-9a-f]{64}$' "$environment"; then
  pass 'certificate path and public revisions are persisted'
else
  fail 'certificate path and public revisions are persisted'
fi

seed="$(awk -F= '$1=="NATS_CONTROL_PLANE_NKEY_SEED" {print $2}' "$environment")"
public="$(awk -F= '$1=="NATS_CONTROL_PLANE_NKEY_PUBLIC" {print $2}' "$environment")"
if [[ "$(printf '%s' "$seed" | python3 -I "$fixture/deploy/selfhost-nats-keys.py" public)" == "$public" ]]; then
  pass 'NKey public derivation agrees with persisted identity'
else
  fail 'NKey public derivation agrees with persisted identity'
fi

if setpriv --reuid=1000 --regid=1000 --clear-groups \
  bash "$fixture/deploy/selfhost-nats-credentials.sh" verify "$environment" >/dev/null 2>&1; then
  pass 'unprivileged verify is read-only and valid'
else
  fail 'unprivileged verify is read-only and valid'
fi

state_before="$(sha256sum "$environment" "$root"/{server,control-plane,media-plane,ops-agent}/{cert.pem,key.pem} | sha256sum)"
run_helper "$fixture" ensure >/dev/null 2>&1 && fail 'ensure requires ENV_FILE'
run_helper "$fixture" ensure "$environment" >/dev/null 2>&1 || fail 'idempotent ensure succeeds'
state_after="$(sha256sum "$environment" "$root"/{server,control-plane,media-plane,ops-agent}/{cert.pem,key.pem} | sha256sum)"
if [[ "$state_before" == "$state_after" ]]; then
  pass 'second ensure is byte-stable'
else
  fail 'second ensure is byte-stable'
fi


if run_helper "$fixture" verify "$environment" >/dev/null 2>&1; then
  pass 'root verify succeeds after ensure'
else
  fail 'root verify succeeds after ensure'
fi

mv "$root/media-plane/key.pem" "$root/media-plane/key.pem.saved"
if run_helper "$fixture" verify "$environment" >/dev/null 2>&1; then
  fail 'missing service key fails verification'
else
  pass 'missing service key fails verification'
fi
mv "$root/media-plane/key.pem.saved" "$root/media-plane/key.pem"

chmod 600 "$root/control-plane/key.pem"
if run_helper "$fixture" verify "$environment" >/dev/null 2>&1; then
  fail 'wrong service key mode fails verification'
else
  pass 'wrong service key mode fails verification'
fi
chmod 400 "$root/control-plane/key.pem"

chown 0:0 "$root/media-plane/key.pem"
if run_helper "$fixture" verify "$environment" >/dev/null 2>&1; then
  fail 'wrong service key owner fails verification'
else
  pass 'wrong service key owner fails verification'
fi
chown 10007:10007 "$root/media-plane/key.pem"

before_interrupted="$(awk -F= '$1=="NATS_MEDIA_PLANE_TLS_REVISION" {print $2}' "$environment")"
mkdir "$root/.media-plane.new.interrupted"
run_helper "$fixture" ensure "$environment" >/dev/null 2>&1 || fail 'interrupted staged renewal keeps active leaf valid'
after_interrupted="$(awk -F= '$1=="NATS_MEDIA_PLANE_TLS_REVISION" {print $2}' "$environment")"
if [[ "$before_interrupted" == "$after_interrupted" ]]; then
  pass 'interrupted staged renewal leaves active certificate unchanged'
else
  fail 'interrupted staged renewal leaves active certificate unchanged'
fi
rmdir "$root/.media-plane.new.interrupted"
old_revision="$(awk -F= '$1=="NATS_MEDIA_PLANE_TLS_REVISION" {print $2}' "$environment")"
rm -rf -- "$root/media-plane"
run_helper "$fixture" ensure "$environment" >/dev/null 2>&1 || fail 'missing leaf is reissued'
new_revision="$(awk -F= '$1=="NATS_MEDIA_PLANE_TLS_REVISION" {print $2}' "$environment")"
if [[ "$old_revision" != "$new_revision" ]]; then
  pass 'missing leaf receives a new public revision'
else
  fail 'missing leaf receives a new public revision'
fi

rm -f -- "$root/ca/ca.key"
warning="$(run_helper "$fixture" ensure "$environment" 2>&1)" || fail 'missing CA key preserves valid leaves'
if [[ "$warning" == *'CA key is unavailable'* ]]; then
  pass 'missing CA key reports recoverable state'
else
  fail 'missing CA key reports recoverable state'
fi
if setpriv --reuid=1000 --regid=1000 --clear-groups \
  bash "$fixture/deploy/selfhost-nats-credentials.sh" verify "$environment" >/dev/null 2>&1; then
  pass 'verify accepts valid leaves without CA private key'
else
  fail 'verify accepts valid leaves without CA private key'
fi

mkdir -p "$fixture/bin"
cat > "$fixture/bin/openssl" <<'WRAPPER'
#!/usr/bin/env bash
if [[ "$1" == x509 && "$*" == *'-checkend 5184000'* ]]; then
  exit 1
fi
exec /usr/bin/openssl "$@"
WRAPPER
chmod 755 "$fixture/bin/openssl"
set +e
warning="$(PATH="$fixture/bin:$PATH" run_helper "$fixture" check "$environment" 2>&1)"
status=$?
set -e
if [[ $status == 2 && "$warning" == 'selfhost-nats-credentials: NATS leaf renewal is due' ]]; then
  pass 'check reports the 60-day renewal warning'
else
  fail 'check reports the 60-day renewal warning'
fi

invalid="$fixture/invalid"
printf 'NATS_CERTS_DIR=%s/invalid-nats\nBUS_MAC_KEYRING=a:not-base64\n' "$fixture" > "$invalid"
chmod 600 "$invalid"
if run_helper "$fixture" ensure "$invalid" >/dev/null 2>&1; then
  fail 'invalid BUS_MAC_KEYRING fails closed'
else
  pass 'invalid BUS_MAC_KEYRING fails closed'
fi

defaults="$fixture/defaults"
: > "$defaults"
chmod 600 "$defaults"
run_helper "$fixture" ensure "$defaults" >/dev/null 2>&1 || fail 'default credential root provisions'
if grep -qx 'NATS_CERTS_DIR=/opt/concord/certs/nats' "$defaults"; then
  pass 'default NATS_CERTS_DIR is persisted'
else
  fail 'default NATS_CERTS_DIR is persisted'
fi

# A fresh host has none of the parent directories. The unprivileged operator runs `up`.
fresh="$fixture/fresh-environment"
printf 'NATS_CERTS_DIR=%s/new/certs/nats\n' "$fixture" > "$fresh"
chmod 600 "$fresh"
chown 1000:1000 "$fresh"
run_helper "$fixture" ensure "$fresh" >/dev/null 2>&1 || fail 'ensure creates missing parent directories'
if setpriv --reuid=1000 --regid=1000 --clear-groups \
  bash "$fixture/deploy/selfhost-nats-credentials.sh" verify "$fresh"; then
  pass 'operator verifies credentials below new parent directories'
else
  fail 'operator verifies credentials below new parent directories'
fi

if [[ "$(stat -c '%a:%u' "$fixture/new" "$fixture/new/certs" | sort -u)" == '755:0' ]]; then
  pass 'new parent directories are root-owned and not writable by others'
else
  fail 'new parent directories are root-owned and not writable by others'
fi

if (( failures )); then
  exit 1
fi
