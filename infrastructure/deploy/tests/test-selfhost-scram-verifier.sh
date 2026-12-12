#!/usr/bin/env bash
# Tests infrastructure/deploy/selfhost-scram-verifier.py: the SCRAM-SHA-256
# verifier for the runtime login role, checked against the RFC 7677 exchange.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
SCRIPT="$ROOT/infrastructure/deploy/selfhost-scram-verifier.py"
fails=0
pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; fails=$((fails + 1)); }
check() {
  local name=$1
  shift
  if "$@"; then pass "$name"; else fail "$name"; fi
}

[[ -f $SCRIPT ]] || { fail "verifier script exists"; exit 1; }

# RFC 7677 section 3: user "user", password "pencil".
rfc_salt='W22ZaJ0SNY7soEsUEjb6gQ=='
rfc_password='pencil'

verifier="$(printf '%s' "$rfc_password" | python3 -I "$SCRIPT" --salt "$rfc_salt" --iterations 4096)" ||
  fail "verifier exits 0 for the RFC 7677 input"

# Independent oracle: the RFC's client proof and server signature must verify
# against the printed StoredKey and ServerKey.
if VERIFIER="$verifier" python3 -I - <<'PY'
import base64, hashlib, hmac, os, re, sys
m = re.fullmatch(r'SCRAM-SHA-256\$4096:W22ZaJ0SNY7soEsUEjb6gQ==\$([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)', os.environ['VERIFIER'])
if not m:
    sys.exit('verifier format')
stored, server = (base64.b64decode(x) for x in m.groups())
nonce = 'rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0'
auth = ('n=user,r=rOprNGfwEbeRWgbNEkqO,r=' + nonce + ',s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=' + nonce).encode()
proof = base64.b64decode('dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=')
client_sig = hmac.new(stored, auth, hashlib.sha256).digest()
client_key = bytes(a ^ b for a, b in zip(proof, client_sig))
if hashlib.sha256(client_key).digest() != stored:
    sys.exit('client proof does not verify against StoredKey')
if base64.b64encode(hmac.new(server, auth, hashlib.sha256).digest()).decode() != '6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=':
    sys.exit('server signature does not match ServerKey')
PY
then pass "RFC 7677 exchange verifies against the printed verifier"
else fail "RFC 7677 exchange verifies against the printed verifier"
fi

# The password is never an argument: the script refuses one on argv.
if python3 -I "$SCRIPT" --salt "$rfc_salt" --iterations 4096 "$rfc_password" </dev/null >/dev/null 2>&1; then
  fail "a positional password is refused"
else
  pass "a positional password is refused"
fi
check "password is read from stdin" grep -q 'sys.stdin' "$SCRIPT"

# --check compares a stored verifier with the password on stdin.
if printf '%s' "$rfc_password" | python3 -I "$SCRIPT" --check "$verifier"; then
  pass "--check exits 0 on a match"
else
  fail "--check exits 0 on a match"
fi
set +e
printf '%s' 'pencil2' | python3 -I "$SCRIPT" --check "$verifier"
rc=$?
printf '%s' "$rfc_password" | python3 -I "$SCRIPT" --check 'md5abc' 2>/dev/null
rc_bad=$?
set -e
check "--check exits 1 on a mismatch (got $rc)" test "$rc" = 1
check "--check exits 1 on a non-SCRAM stored value (got $rc_bad)" test "$rc_bad" = 1

# Without --salt a fresh random salt is used, so two runs differ, and each checks.
a="$(printf '%s' "$rfc_password" | python3 -I "$SCRIPT")"
b="$(printf '%s' "$rfc_password" | python3 -I "$SCRIPT")"
random_ok=false
[[ $a != "$b" && $a == SCRAM-SHA-256\$4096:* ]] && random_ok=true
check "a random salt is used by default" "$random_ok"
if printf '%s' "$rfc_password" | python3 -I "$SCRIPT" --check "$a"; then
  pass "a default verifier checks"
else
  fail "a default verifier checks"
fi

# An empty password is refused, and output never contains the password.
if printf '' | python3 -I "$SCRIPT" >/dev/null 2>&1; then fail "an empty password is refused"; else pass "an empty password is refused"; fi
leak=false
[[ $verifier == *"$rfc_password"* ]] && leak=true
check "output never holds the password" test "$leak" = false

[[ $fails == 0 ]] || { printf '%d check(s) failed\n' "$fails" >&2; exit 1; }
printf 'All selfhost-scram-verifier checks passed\n'
