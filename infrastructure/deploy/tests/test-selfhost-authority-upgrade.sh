#!/usr/bin/env bash
# shellcheck disable=SC2015  # pass/fail one-liners: pass never fails
# Tests for `authority upgrade-contract` (selfhost-authority.sh) on the
# revision-1 files the v0.4.1 ceremony tool wrote
# (services/control-plane/cmd/authority-ceremony/testdata/rev1). The ceremony
# tool is the real one, built from this checkout with `go build`, so the
# conversion, show-trust and the renew after it are real. Docker is a stub
# that records every call and hands out real P-384 keys; root, chown and the
# running check are stubs.
#
# Needs go on PATH: without it the test fails, it does not skip. The
# deploy-tests job installs no Go, so it runs the runner's go, and
# GOTOOLCHAIN=auto (the default) fetches the toolchain go.mod names.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$DEPLOY/../.." && pwd)"
FIX="$REPO/services/control-plane/cmd/authority-ceremony/testdata/rev1"
REALM=4c1f7a52-3d9e-4b6a-8f20-7e5d1c9b0a34
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
for c in go openssl python3 od cmp; do
  command -v "$c" >/dev/null || { echo "FAIL: prerequisite missing: $c"; exit 1; }
done

fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }

echo "Building the ceremony tool..."
(cd "$REPO/services/control-plane" && CGO_ENABLED=0 go build -trimpath -o "$WORK/authority-ceremony" ./cmd/authority-ceremony) \
  || { echo "FAIL: go build of the ceremony tool failed"; exit 1; }
[[ "$("$WORK/authority-ceremony" version)" == contract=v1r2 ]] || { echo "FAIL: the built tool is not contract=v1r2"; exit 1; }

point() { openssl pkey "$@" -pubout -outform DER | tail -c 97 | od -An -v -tx1 | tr -d ' \n'; }
jget() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }

# The fixture's primaries: each scalar is SHA-384 of a public label
# (PROVENANCE.md), written as SEC1 DER and then as PKCS#8 PEM, as init keeps them.
for k in a b; do
  python3 - "primary-$k" "$WORK/primary-$k.der" <<'PY'
import hashlib, sys
d = hashlib.sha384(("concord-voice authority-ceremony rev1 fixture " + sys.argv[1]).encode()).digest()
der = bytes([0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]) + d + bytes([0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22])
open(sys.argv[2], "wb").write(der)
PY
  openssl pkey -inform DER -in "$WORK/primary-$k.der" -out "$WORK/primary-$k.pem" 2>/dev/null \
    && [[ "$(point -in "$WORK/primary-$k.pem")" == "$(jget "$FIX/ceremony/anchors.json" "primary_$k")" ]] \
    || { echo "FAIL: cannot derive the fixture's primary $k"; exit 1; }
done

# The revision-1 delegations' msg digests, from the ceremony records: the
# rows 0.4.x installed, which legacy-trust-reset must be told to delete.
mapfile -t OLD < <(python3 - "$FIX/ceremony/delegation-1.signed" "$FIX/ceremony/delegation-2.signed" <<'PY'
import base64, hashlib, json, sys
for p in sys.argv[1:]:
    print(hashlib.sha384(base64.b64decode(json.load(open(p))[4])).hexdigest())
PY
)
(( ${#OLD[@]} == 2 )) || { echo "FAIL: cannot read the fixture's delegation digests"; exit 1; }

# The fake docker, an executable on PATH, since compose runs under env -i. It
# reads $WORK/state: CALLS, TOOL, BUILD_FAIL=1 (go build fails) and
# COMPOSE_FAIL=WORD (each compose call with WORD as an argument fails).
mkdir "$WORK/bin"
cat >"$WORK/bin/docker" <<DOCKER
#!/usr/bin/env bash
source "$WORK/state"
DOCKER
cat >>"$WORK/bin/docker" <<'DOCKER'
printf 'docker %s\n' "$*" >>"$CALLS"
[[ "$1" != compose ]] || { [[ -z "${COMPOSE_FAIL:-}" || " $* " != *" $COMPOSE_FAIL "* ]]; exit; }
vol='' name=''
for a in "$@"; do
  [[ "$a" == *:/out ]] && vol="${a%:/out}"
  [[ "$a" == /out/* ]] && name="${a#/out/}"
done
if [[ " $* " == *" go build "* ]]; then
  [[ "${BUILD_FAIL:-}" != 1 ]] && cp "$TOOL" "$vol/$name"
  exit
fi
# keygen: a real P-384 key, PKCS#8 DER, with its point and pin.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -outform DER -out "$vol/$name" 2>/dev/null || exit 1
printf 'point=%s\npin=%s\n' "$(openssl pkey -inform DER -in "$vol/$name" -pubout -outform DER | tail -c 97 | od -An -v -tx1 | tr -d ' \n')" \
  "$(openssl pkey -inform DER -in "$vol/$name" -pubout -outform DER | openssl dgst -sha384 -r | cut -c1-96)"
DOCKER
chmod +x "$WORK/bin/docker"
PATH="$WORK/bin:$PATH"

# fixture — a project root whose authority holds the 0.4.x files: the
# fixture's anchors, trust and ceremony records, its primaries, the realm
# record, and no contract record.
fixture() {
  ROOT="$WORK/root-$RANDOM$RANDOM"
  AUTH="$ROOT/authority"
  CALLS="$ROOT/calls"
  mkdir -p "$ROOT/services/control-plane"
  mkdir -m 0755 "$AUTH" "$AUTH/public" "$AUTH/secrets" "$AUTH/cp"
  mkdir -m 0700 "$AUTH/root-keys" "$AUTH/ceremony" "$AUTH/tools"
  printf 'FROM golang:1.0-alpine@sha256:00 AS builder\n' >"$ROOT/services/control-plane/Dockerfile.account-authority"
  printf 'AUTHORITY_DIR=%s\n' "$AUTH" >"$ROOT/.env"
  cp "$FIX/public/anchors" "$FIX/public/trust" "$AUTH/public/" && chmod 0644 "$AUTH/public/anchors" "$AUTH/public/trust"
  cp "$FIX"/ceremony/* "$AUTH/ceremony/" && chmod 0600 "$AUTH"/ceremony/*
  cp "$WORK/primary-a.pem" "$WORK/primary-b.pem" "$AUTH/root-keys/" && chmod 0600 "$AUTH"/root-keys/*
  printf '%s\n' "$REALM" >"$AUTH/public/realm-id" && chmod 0644 "$AUTH/public/realm-id"
  : >"$CALLS"
  docker_reset
}
docker_reset() { printf 'CALLS=%q TOOL=%q\n' "$CALLS" "$WORK/authority-ceremony" >"$WORK/state"; }
docker_set() { printf '%s\n' "$1" >>"$WORK/state"; }

# run VERB [ARGS...] — `authority VERB` in a new bash with the stubs, as
# concord-selfhost runs it under set -e. Output in $ROOT/out.
run() {
  ROOT="$ROOT" DEPLOY="$DEPLOY" CALLS="$CALLS" bash -euo pipefail -c '
    # shellcheck disable=SC2034 # read by the helper
    PROJECT_ROOT="$ROOT"
    # shellcheck source=../selfhost-authority.sh
    source "$DEPLOY/selfhost-authority.sh"
    _authority_require_root() { :; }
    _authority_chown() { printf "chown %s\n" "$*" >>"$CALLS"; }
    selfhost_storage_project_identity() { SELFHOST_STORAGE_PROJECT_NAME=fixture; }
    _authority_running() { printf "running?\n" >>"$CALLS"; [[ "${RUNNING:-1}" == 1 ]]; }
    verb_authority "$@"
  ' run "$@" >"$ROOT/out" 2>&1
}

compose_calls() { grep -oE 'compose .*' "$CALLS" | sed 's/.*docker-compose.authority.yml //'; }
expected_compose="build authority
stop authority
up -d --wait authority-postgres
--profile authority-owner run --rm authority-owner migrate --realm $REALM
--profile authority-owner run --rm authority-owner legacy-trust-reset --realm $REALM --drop ${OLD[0]} --drop ${OLD[1]}
up -d --no-deps --force-recreate authority"
show() { "$WORK/authority-ceremony" show-trust --anchors "$AUTH/public/anchors" --trust "$AUTH/public/trust"; }

# upgraded — the authority finished: the record, the converted files at serial
# 2 of generation 0 under the same primaries, the archive equal to the
# fixture, the new tool and nothing staged.
upgraded() {
  local st
  st="$(show 2>&1)" || return 1
  [[ "$(cat "$AUTH/public/contract-rev" 2>/dev/null)" == 2 ]] \
    && grep -qxF 'serial=2' <<<"$st" && grep -qxF 'generation=0' <<<"$st" && grep -qxF "realm_id=$REALM" <<<"$st" \
    && grep -qxF "primary_a=$(jget "$FIX/ceremony/anchors.json" primary_a)" <<<"$st" \
    && grep -qxF "primary_b=$(jget "$FIX/ceremony/anchors.json" primary_b)" <<<"$st" \
    && [[ "$("$AUTH/tools/authority-ceremony" version)" == contract=v1r2 ]] \
    && [[ ! -e "$AUTH/tools/authority-ceremony.next" && ! -e "$AUTH/contract-stage" ]] \
    && [[ "$(cd "$AUTH/ceremony/rev1" && echo *)" == 'anchors delegation-1.signed delegation-2.signed trust' ]] \
    && cmp -s "$AUTH/ceremony/rev1/anchors" "$FIX/public/anchors" && cmp -s "$AUTH/ceremony/rev1/trust" "$FIX/public/trust" \
    && cmp -s "$AUTH/ceremony/rev1/delegation-1.signed" "$FIX/ceremony/delegation-1.signed" \
    && cmp -s "$AUTH/ceremony/rev1/delegation-2.signed" "$FIX/ceremony/delegation-2.signed"
}

# ── The whole run ──────────────────────────────────────────────────────
fixture
# The 0.4.1 tool cannot read its own files under this release's contract:
# the fixture's anchors do not load in the new tool until converted.
show >/dev/null 2>&1 && fail "the fixture's anchors load as contract v1 rev 2" || pass "the fixture is contract v1 revision 1"
if run upgrade-contract; then pass "upgrade-contract completes"; else fail "upgrade-contract failed: $(cat "$ROOT/out")"; fi
upgraded && pass "show-trust on the new files: serial 2, generation 0, the realm and both primaries; the archive is the fixture byte for byte" \
  || fail "after the upgrade: $(show 2>&1); $(ls -A "$AUTH/ceremony/rev1" 2>&1)"
[[ "$(compose_calls)" == "$expected_compose" ]] \
  && pass "compose builds, stops, migrates, resets exactly the revision-1 digests, then starts the authority" \
  || fail "compose calls: $(compose_calls)"
grep -qxF 'running?' "$CALLS" && pass "upgrade-contract checks that the authority stays up" || fail "no running check"
[[ "$(stat -c %a "$AUTH/public/contract-rev" 2>/dev/null || stat -f %Lp "$AUTH/public/contract-rev")" == 644 \
   && "$(stat -c %a "$AUTH/public/anchors" 2>/dev/null || stat -f %Lp "$AUTH/public/anchors")" == 644 \
   && "$(stat -c %a "$AUTH/ceremony/delegation-2.signed" 2>/dev/null || stat -f %Lp "$AUTH/ceremony/delegation-2.signed")" == 600 ]] \
  && pass "the record and anchors are 0644, the delegation records 0600" || fail "modes after the upgrade"
! cmp -s "$AUTH/ceremony/delegation-2.signed" "$FIX/ceremony/delegation-2.signed" && ! cmp -s "$AUTH/public/anchors" "$FIX/public/anchors" \
  && pass "the converted anchors and delegation records replaced the revision-1 ones" || fail "the live files were not converted"
sha="$(openssl dgst -sha384 -r "$AUTH/public/anchors" | cut -c1-96)"
grep -qF "sha384=$sha" "$ROOT/out" && grep -qF 'run concord-selfhost authority renew' "$ROOT/out" \
  && pass "upgrade-contract prints the new anchors digest and asks for renew" || fail "output: $(cat "$ROOT/out")"

# A second run is a no-op: no build, no compose call, no change.
before="$(cat "$AUTH/public/trust")"; : >"$CALLS"
if run upgrade-contract; then
  [[ ! -s "$CALLS" && "$(cat "$AUTH/public/trust")" == "$before" ]] && grep -qF 'already on contract v1 rev 2' "$ROOT/out" \
    && grep -qF "sha384=$sha" "$ROOT/out" \
    && pass "a second upgrade-contract does nothing and prints the anchors digest again" \
    || fail "second run: $(cat "$ROOT/out") calls: $(cat "$CALLS")"
else
  fail "a second upgrade-contract failed: $(cat "$ROOT/out")"
fi

# ── renew on the upgraded authority ────────────────────────────────────
# The fixture's TLS private key was discarded (PROVENANCE.md), so the
# authority gets a new one, recorded in the delegation-2 spec as a key
# restored by hand would be. Renew then signs serial 3 in rev 2, without
# enroll_existing, which 0.4.x granted.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -outform DER -out "$AUTH/secrets/tls-key" 2>/dev/null
python3 - "$AUTH/ceremony/delegation-2.json" "$(point -inform DER -in "$AUTH/secrets/tls-key")" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["authority_tls_keys"] = [sys.argv[2]]
json.dump(d, open(sys.argv[1], "w"), separators=(",", ":"))
PY
: >"$CALLS"
if run renew; then
  st="$(show 2>&1)"
  python3 - "$AUTH/ceremony/delegation-3.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert (d["serial"], d["min_valid_serial"], d["product_root_gen"]) == (3, 3, 0)
assert "enroll_existing" not in d["scope"] and len(d["scope"]) == 14
PY
  spec_rc=$?
  [[ $spec_rc -eq 0 ]] && grep -qxF 'serial=3' <<<"$st" && grep -qxF 'min_valid_serial=3' <<<"$st" \
    && grep -qF 'Delegation 3 no longer grants enroll_existing.' "$ROOT/out" && [[ -s "$AUTH/ceremony/delegation-3.signed" ]] \
    && pass "renew after the upgrade signs serial 3 in rev 2 without enroll_existing" \
    || fail "renew after the upgrade: $st $(cat "$ROOT/out")"
else
  fail "renew after the upgrade failed: $(cat "$ROOT/out")"
fi

# ── A failure at each step ─────────────────────────────────────────────
# Each leaves no contract record, and a second run, with the cause gone,
# finishes, converting from the archive and resetting the same digests.
for step in BUILD_FAIL=1 COMPOSE_FAIL=build COMPOSE_FAIL=stop COMPOSE_FAIL=authority-postgres COMPOSE_FAIL=migrate \
            COMPOSE_FAIL=legacy-trust-reset COMPOSE_FAIL=--force-recreate RUNNING=0; do
  fixture
  if [[ "$step" == RUNNING=0 ]]; then RUNNING=0 run upgrade-contract; else docker_set "$step"; run upgrade-contract; fi
  rc=$?
  if (( rc == 0 )) || [[ -e "$AUTH/public/contract-rev" ]]; then
    fail "$step: the run succeeded or left the record: $(cat "$ROOT/out")"
    continue
  fi
  first="$(cat "$ROOT/out")"
  docker_reset; : >"$CALLS"
  if run upgrade-contract && upgraded && grep -qF -- "legacy-trust-reset --realm $REALM --drop ${OLD[0]} --drop ${OLD[1]}" "$CALLS"; then
    pass "a failure at $step leaves no record, and a re-run finishes"
  else
    fail "$step: first run: $first; re-run: $(cat "$ROOT/out")"
  fi
done

# ── The converter refuses ──────────────────────────────────────────────
# A record that differs from the trust is refused by convert-rev1 (as a realm
# with a succession is): its message is shown, and the run changes nothing:
# no archive, no new tool, the authority not stopped, the files as they were.
fixture
cp "$FIX/ceremony/delegation-2.signed" "$AUTH/ceremony/delegation-1.signed"
if run upgrade-contract; then
  fail "upgrade-contract converted a realm convert-rev1 refuses"
elif grep -qF 'delegation-1.signed differs from the trust' "$ROOT/out" && grep -qF 'this run did not change the authority or its files' "$ROOT/out" \
     && grep -qF 'convert-rev1 failed (above)' "$ROOT/out" \
     && grep -qF 'If it says the realm cannot be converted, re-initialise it' "$ROOT/out" \
     && grep -qF 'otherwise fix the cause it shows' "$ROOT/out" \
     && grep -qF 'do not re-initialise: restore' "$ROOT/out" \
     && [[ ! -e "$AUTH/ceremony/rev1" && ! -e "$AUTH/tools/authority-ceremony.next" && ! -e "$AUTH/public/contract-rev" ]] \
     && ! grep -qE 'compose .* (stop|run|up) ' "$CALLS" && cmp -s "$AUTH/public/trust" "$FIX/public/trust"; then
  pass "a conversion refusal is shown and changes nothing"
else
  fail "converter refusal: $(cat "$ROOT/out") calls: $(cat "$CALLS")"
fi

# stopped_after_swap — a fixture on which a run stopped at migrate: the
# archive made, the converted files swapped in, no record.
stopped_after_swap() {
  fixture; docker_set COMPOSE_FAIL=migrate
  run upgrade-contract && fail "upgrade-contract finished with migrate failing"
  docker_reset; : >"$CALLS"
}

# A conversion failure on a later run keeps the archive and asks for a
# re-run. It never advises re-initialising: the files were swapped in.
stopped_after_swap
mv "$AUTH/root-keys/primary-b.pem" "$WORK/primary-b.moved"
if run upgrade-contract; then
  fail "upgrade-contract converted without primary B"
elif grep -qF 'fix the cause shown above and run concord-selfhost authority upgrade-contract again' "$ROOT/out" \
     && ! grep -qE 're-initialis|not changed' "$ROOT/out" \
     && cmp -s "$AUTH/ceremony/rev1/trust" "$FIX/public/trust" \
     && [[ ! -e "$AUTH/tools/authority-ceremony.next" && ! -e "$AUTH/public/contract-rev" ]]; then
  pass "a conversion failure on a re-run keeps the archive and asks for another run"
else
  fail "converter failure on a re-run: $(cat "$ROOT/out")"
fi
mv "$WORK/primary-b.moved" "$AUTH/root-keys/primary-b.pem"
: >"$CALLS"
run upgrade-contract && upgraded && pass "with the cause gone, the next run finishes" \
  || fail "after a converter failure on a re-run: $(cat "$ROOT/out")"

# The archive lost after the swap: this run would archive revision-2 files,
# and the reset would have nothing to drop. It refuses, removes what it made,
# and names the backup; with the archive restored, a re-run finishes.
stopped_after_swap
rm -rf -- "$AUTH/ceremony/rev1"
if run upgrade-contract; then
  fail "upgrade-contract ran on revision-2 files without the original archive"
elif grep -qF "Restore $AUTH/ceremony/rev1 from a backup" "$ROOT/out" \
     && [[ ! -e "$AUTH/ceremony/rev1" && ! -e "$AUTH/tools/authority-ceremony.next" && ! -e "$AUTH/public/contract-rev" ]] \
     && ! grep -qE 'compose .* (stop|run|up) ' "$CALLS"; then
  pass "a lost archive is refused, naming the backup to restore"
else
  fail "lost archive: $(cat "$ROOT/out") calls: $(cat "$CALLS")"
fi
mkdir -m 0700 "$AUTH/ceremony/rev1"
cp "$FIX/public/anchors" "$FIX/public/trust" "$FIX/ceremony/delegation-1.signed" "$FIX/ceremony/delegation-2.signed" "$AUTH/ceremony/rev1/"
: >"$CALLS"
if run upgrade-contract && upgraded && grep -qF -- "legacy-trust-reset --realm $REALM --drop ${OLD[0]} --drop ${OLD[1]}" "$CALLS"; then
  pass "with the archive restored, a re-run resets the revision-1 digests and finishes"
else
  fail "after restoring the archive: $(cat "$ROOT/out")"
fi

# The digest is printed before the record is written, so a run that cannot
# write the record has still printed it.
fixture; mkdir "$AUTH/public/contract-rev.next"
if run upgrade-contract; then
  fail "upgrade-contract wrote the record through a directory"
elif grep -qF "cannot write $AUTH/public/contract-rev" "$ROOT/out" && [[ ! -e "$AUTH/public/contract-rev" ]] \
     && grep -qF "sha384=$(openssl dgst -sha384 -r "$AUTH/public/anchors" | cut -c1-96)" "$ROOT/out"; then
  pass "the anchors digest is printed before the record is written"
else
  fail "record write failure: $(cat "$ROOT/out")"
fi

# A FILE.next planted as a symlink is replaced, never written through.
fixture
printf 'victim\n' >"$WORK/victim"
for l in public/trust.next ceremony/delegation-2.signed.next public/contract-rev.next; do ln -s "$WORK/victim" "$AUTH/$l"; done
if run upgrade-contract && upgraded && [[ "$(cat "$WORK/victim")" == victim ]] \
   && [[ ! -L "$AUTH/public/trust" && ! -L "$AUTH/ceremony/delegation-2.signed" && ! -L "$AUTH/public/contract-rev" ]]; then
  pass "a symlink at FILE.next is not followed"
else
  fail "symlinked FILE.next: victim=$(cat "$WORK/victim") $(ls -l "$AUTH/public" "$AUTH/ceremony") $(cat "$ROOT/out")"
fi

# An authority without the realm record is refused before anything runs.
fixture; rm "$AUTH/public/realm-id"
run upgrade-contract && fail "upgrade-contract ran without the realm record" \
  || { grep -qF 'realm-id is missing' "$ROOT/out" && [[ ! -s "$CALLS" ]] && pass "upgrade-contract refuses an unfinished setup" \
       || fail "no realm record: $(cat "$ROOT/out")"; }
fixture
run upgrade-contract extra && fail "upgrade-contract took an argument" \
  || { grep -qF 'usage: concord-selfhost authority upgrade-contract' "$ROOT/out" && pass "upgrade-contract takes no argument" \
       || fail "usage: $(cat "$ROOT/out")"; }

echo "failures: $fails"
[[ $fails -eq 0 ]]
