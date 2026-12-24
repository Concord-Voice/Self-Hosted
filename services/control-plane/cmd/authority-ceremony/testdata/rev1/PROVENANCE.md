# Revision-1 fixture provenance

These files are what a 0.4.x self-host authority stores: contract v1
revision 1, before the anchors gained `root_gen` and the delegation gained
`required_caps`. They were written by the real `authority-ceremony` tool of
tag `v0.4.1` (commit `3ec97651ba53ab5b8a4d0d9d77e680c28062cddf`), driven the
way v0.4.1's `concord-selfhost authority init` and one `authority renew`
drive it. Every key is test-only.

| File | Written by |
| --- | --- |
| `public/anchors` | `make-anchors` |
| `public/trust` | `add-trust --first`, then `add-trust` (serials 1 and 2) |
| `ceremony/anchors.json` | the init spec, as v0.4.1 init writes it |
| `ceremony/delegation-1.json`, `delegation-1.signed` | the init spec; `sign-delegation --first` |
| `ceremony/delegation-2.json`, `delegation-2.signed` | the renew spec; `sign-delegation --trust` |

## Keys

No private key is committed. Each product-root key's scalar is SHA-384 of a
public label, `concord-voice authority-ceremony rev1 fixture NAME` with NAME
one of `primary-a`, `primary-b`, `recovery-a` and `recovery-b`, read by Go's
`ecdsa.ParseRawPrivateKey(elliptic.P384(), scalar)` and written as PKCS#8 PEM.
`fixtureKey` in `convert_rev1_test.go` derives the same keys. The RSK, CAK,
authority TLS and control-plane TLS keys were fresh `openssl genpkey` P-384
keys; only their points and the TLS pin are in the files, and the private
keys were discarded. The realm id is the fixed UUID
`4c1f7a52-3d9e-4b6a-8f20-7e5d1c9b0a34`. v0.4.1 init uses a random one.

## Commands

Made on 2026-12-16 with go1.27.4 and OpenSSL, from a checkout of this
repository:

```bash
S=$(mktemp -d ~/scratch/rev1-fixture.XXXXXX)
git worktree add --detach "$S/v041" v0.4.1
(cd "$S/v041/services/control-plane" && go build -o "$S/authority-ceremony-v0.4.1" ./cmd/authority-ceremony)
tool="$S/authority-ceremony-v0.4.1" out="$S/out" keys="$S/keys"
mkdir -p "$out/public" "$out/ceremony" "$keys"
# derive.go writes primary-a.pem ... recovery-b.pem (mode 0600) from the labels above.
go run derive.go "$keys"

point() { openssl pkey -in "$1" -pubout -outform DER | tail -c 97 | od -An -v -tx1 | tr -d ' \n'; }
pin() { openssl pkey -in "$1" -pubout -outform DER | openssl dgst -sha384 -r | cut -c1-96; }
for k in rsk-1 cak-1 tls-1 cp-tls rsk-2 cak-2; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$keys/$k.pem"
done
realm=4c1f7a52-3d9e-4b6a-8f20-7e5d1c9b0a34
life=15552000000   # v0.4.1 AUTHORITY_LIFETIME_MS, 180 days

# init: anchors, then delegation 1
printf '{"realm_id":"%s","primary_a":"%s","primary_b":"%s","recovery_a":"%s","recovery_b":"%s"}\n' \
  "$realm" "$(point "$keys/primary-a.pem")" "$(point "$keys/primary-b.pem")" \
  "$(point "$keys/recovery-a.pem")" "$(point "$keys/recovery-b.pem")" >"$out/ceremony/anchors.json"
"$tool" make-anchors --spec "$out/ceremony/anchors.json" --out "$out/public/anchors"
# delegation-1.json: v0.4.1 init's printf with serial 1, min_valid_serial 1,
# product_root_gen 0, the rsk-1, cak-1 and tls-1 points, the cp-tls pin,
# not_before_ms = now - 60000, not_after_ms = not_before_ms + life, v0.4.1's
# AUTHORITY_SCOPE (15 ops, enroll_existing included), accepted_versions ["1"],
# tau_ms 600000, delta_ms 259200000, g_ms 900000 and cutover_at_ms 0.
"$tool" sign-delegation --anchors "$out/public/anchors" --first --spec "$out/ceremony/delegation-1.json" \
  --out "$out/ceremony/delegation-1.signed" --key-file "$keys/primary-a.pem" --key-file "$keys/primary-b.pem" --yes </dev/null
"$tool" add-trust --anchors "$out/public/anchors" --first --signed "$out/ceremony/delegation-1.signed" \
  --out "$out/public/trust"

# renew: delegation 2. v0.4.1 renew's python edit of delegation-1.json:
# serial and min_valid_serial 2, rsk-2 and cak-2, the same TLS key, a new window.
"$tool" sign-delegation --anchors "$out/public/anchors" --trust "$out/public/trust" \
  --spec "$out/ceremony/delegation-2.json" --out "$out/ceremony/delegation-2.signed" \
  --key-file "$keys/primary-a.pem" --key-file "$keys/primary-b.pem" --yes </dev/null
"$tool" add-trust --anchors "$out/public/anchors" --trust "$out/public/trust" \
  --signed "$out/ceremony/delegation-2.signed" --out "$out/public/trust.next"
mv -f "$out/public/trust.next" "$out/public/trust"
"$tool" show-trust --anchors "$out/public/anchors" --trust "$out/public/trust"
# realm_id=4c1f7a52-3d9e-4b6a-8f20-7e5d1c9b0a34 generation=0 serial=2 min_valid_serial=2
```

The delegation windows start on the day the fixture was made. Conversion does
not read the clock, so the fixture does not expire for the tests.
