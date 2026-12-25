# Authority key succession

A succession replaces the account authority's four root keys (primary A and B, recovery A′ and B′) with a new generation. Recovery keys A′ and B′ of the current generation sign the new generation's four public keys. After the succession is installed, the retired recovery keys must be destroyed.

## When to run a succession

Run `authority-ceremony sign-succession` when the current generation's keys can no longer be trusted or kept, for example:

- A primary key is lost, or you think someone else had access to it.
- The host that holds the primary keys (`root-keys/` under the authority directory) is being retired and the keys cannot be moved safely.
- You are replacing the keys on a schedule that you set.

A succession always goes from the current generation N to generation N+1. The ceremony tool refuses a succession that does not start from the current generation, and it refuses a second succession from the same generation.

## Before you start

If the authority was set up on 0.4.0 or 0.4.1, run `concord-selfhost authority upgrade-contract` first ([Authority contract upgrade](authority-contract-upgrade.md)). The ceremony tool reads only contract `v1r2` anchors and trust.

You need:

- The anchors file and the current trust file (`public/anchors` and `public/trust` under the authority directory).
- The ceremony tool. `selfhost-authority.sh` built it as `$AUTHORITY_DIR/tools/authority-ceremony` (`AUTHORITY_DIR` is `/etc/concord-authority` unless you set it). The commands below use these names:

  ```sh
  AUTHORITY_DIR=/etc/concord-authority
  TOOL="$AUTHORITY_DIR/tools/authority-ceremony"
  ```

- Recovery keys A′ and B′ of the current generation. `selfhost-authority.sh` exported them, encrypted with a passphrase, to `recovery-a.p8` and `recovery-b.p8` in the export directory that you gave it. `--key-file` reads only an unencrypted PKCS#8 PEM file with mode 0600 (no group or other access) that is owned by the user who runs the tool. Decrypt each one on an offline machine for the ceremony, as that user. `openssl` asks for the passphrase:

  ```sh
  umask 077
  openssl pkcs8 -topk8 -nocrypt -in recovery-a.p8 -out recovery-a.pem
  openssl pkcs8 -topk8 -nocrypt -in recovery-b.p8 -out recovery-b.pem
  ```
- Four new P-384 keys for generation N+1: primary A and B, recovery A′ and B′. All four must be different from each other and from every earlier key. The new primaries sign every later delegation, so keep them as PKCS#8 PEM files that `--key-file` reads, for example:

  ```sh
  umask 077
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out primary-a-new.pem
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out primary-b-new.pem
  ```

  Keep the new recovery keys offline, as the first ones were.
- A succession spec, a JSON file with exactly these fields:

  ```json
  {"realm_id":"<realm id>","prev_root_gen":N,"new_root_gen":N+1,
   "new_primary_a":"<hex point>","new_primary_b":"<hex point>",
   "new_recovery_a":"<hex point>","new_recovery_b":"<hex point>"}
  ```

  Each point is the 97-byte uncompressed P-384 public key, hex-encoded. Write the real numbers for `N` and `N+1`.

## Sign the succession

1. Do a dry run. It checks the spec against the trust file and signs nothing:

   ```sh
   "$TOOL" sign-succession --anchors "$AUTHORITY_DIR/public/anchors" --trust "$AUTHORITY_DIR/public/trust" \
     --spec succession.json --dry-run --key-file recovery-a.pem --key-file recovery-b.pem
   ```

2. Sign it. Compare the digest that the tool shows with the spec you wrote. Without `--yes`, the tool asks you to type the digest's first 16 characters once for each key before it signs with that key:

   ```sh
   "$TOOL" sign-succession --anchors "$AUTHORITY_DIR/public/anchors" --trust "$AUTHORITY_DIR/public/trust" \
     --spec succession.json --out succession.signed --key-file recovery-a.pem --key-file recovery-b.pem
   ```

   On success the tool prints two lines:

   ```text
   wrote succession.signed: generation N to N+1, digest <sha384>
   Destroy recovery keys A′ and B′ of generation N once every shipped trust holds generation N+1.
   ```

## Add generation N+1 to the trust

The anchors file does not change. It always holds generation 0 (its `root_gen` stays 0), and the trust file carries the chain of successions from it. Do these steps as root on the authority host.

1. Add the signed succession to a copy of the trust file:

   ```sh
   "$TOOL" add-trust --anchors "$AUTHORITY_DIR/public/anchors" --trust "$AUTHORITY_DIR/public/trust" \
     --signed succession.signed --out trust-succession
   ```

   This trust is not complete yet: until it also holds a delegation of generation N+1, `show-trust` reports it as halted. Do not install it.

2. Write the spec of the first delegation of generation N+1. Start from the record of the current delegation, `ceremony/delegation-S.json`, where S is the `serial` that `"$TOOL" show-trust --anchors "$AUTHORITY_DIR/public/anchors" --trust "$AUTHORITY_DIR/public/trust"` prints. Set `product_root_gen` to N+1, and set `serial` and `min_valid_serial` to S+1. Serials restart in a new generation, but continuing them keeps every record name in `ceremony/` unique, which `authority renew` needs:

   ```sh
   S=<current serial>; NEXT_GEN=<N+1>
   python3 - "$AUTHORITY_DIR/ceremony/delegation-$S.json" "$AUTHORITY_DIR/ceremony/delegation-$((S + 1)).json" \
     "$NEXT_GEN" "$((S + 1))" <<'EOF'
   import json, sys
   src, dst, gen, serial = sys.argv[1:]
   d = json.load(open(src))
   d.update(product_root_gen=int(gen), serial=int(serial), min_valid_serial=int(serial))
   with open(dst, "x") as f:
       json.dump(d, f, separators=(",", ":"))
       f.write("\n")
   EOF
   ```

3. Sign it with the new primaries. Do a dry run first (`--dry-run` in place of `--out`), then sign. Without `--yes`, the tool asks for the digest's first 16 characters for each key:

   ```sh
   "$TOOL" sign-delegation --anchors "$AUTHORITY_DIR/public/anchors" --trust trust-succession \
     --spec "$AUTHORITY_DIR/ceremony/delegation-$((S + 1)).json" \
     --out "$AUTHORITY_DIR/ceremony/delegation-$((S + 1)).signed" \
     --key-file primary-a-new.pem --key-file primary-b-new.pem
   ```

4. Add the signed delegation, and check the result:

   ```sh
   "$TOOL" add-trust --anchors "$AUTHORITY_DIR/public/anchors" --trust trust-succession \
     --signed "$AUTHORITY_DIR/ceremony/delegation-$((S + 1)).signed" --out trust-new
   "$TOOL" show-trust --anchors "$AUTHORITY_DIR/public/anchors" --trust trust-new
   ```

   `show-trust` must print `generation=N+1`, `serial=S+1`, and the new primaries' points as `primary_a` and `primary_b`.

5. Install the new primaries where `authority renew` reads them, mode 0600 and owned by root. Move the generation N primaries out first. After the succession they sign nothing that the realm accepts, so destroy them with the retired recovery keys.

   ```sh
   mv "$AUTHORITY_DIR/root-keys/primary-a.pem" primary-a-gen-N.pem
   mv "$AUTHORITY_DIR/root-keys/primary-b.pem" primary-b-gen-N.pem
   install -m 0600 -o root -g root primary-a-new.pem "$AUTHORITY_DIR/root-keys/primary-a.pem"
   install -m 0600 -o root -g root primary-b-new.pem "$AUTHORITY_DIR/root-keys/primary-b.pem"
   ```

6. Install the new trust, then renew. Renew signs the next delegation with the new primaries, gives the authority a new RSK and CAK, and restarts it with the new trust:

   ```sh
   install -m 0644 -o root -g root trust-new "$AUTHORITY_DIR/public/trust"
   concord-selfhost authority renew
   ```

   A control plane that runs the authority client switches to the new CAK by itself, within about two minutes of the authority's restart, and logs `account authority delegation adopted` with the new delegation's serial. A line for the old serial is also logged at startup, so check the serial. Do not run `end-drain` before that line appears: until then the control plane still signs under the old CAK, and the authority accepts it only while the drain lasts. If the control plane reads a copy of the trust file rather than the realm's `public/trust`, it signs nothing until that copy is updated, so do step 7 for that copy first.

7. Ship the updated trust file (`public/trust`) to every place that holds a copy.

## What a renewal does to a pending key enrollment

A key enrollment that is in progress during a renewal can stay `pending` for a few minutes. This happens when the authority signs its answer under the old delegation and the control plane reads the new delegation before it checks that answer. The control plane then treats the answer as superseded and does not mark the key active yet.

The control plane clears such an enrollment by itself, usually within 5 minutes once it can read the authority. It asks the authority for the account's current status and marks the key active only when that status, signed under the new delegation, names the same enrollment. Until then the account's key replacement stays refused, and an account reset still works.

If the authority's status names no enrollment for the account, or a different one, the control plane leaves the key `pending`, logs `authority_head_rollback` and raises a critical security event with that reason code. Its evidence is the enrollment's request id. The event is raised at most once an hour for each request id, and the log line repeats.

The control plane also checks the accounts whose key change the authority lists as pending or disputed. It raises `authority_head_rollback` when the authority no longer holds a change that the control plane verified before; the evidence is then that change's request id. It raises `authority_head_refused` (high) when the authority's answer for an account does not verify. That event is raised at most once a minute and has no evidence. The log line with `failure_class` `authority_monitor_refused` gives the reason.

`authority_head_rollback` means that the authority signed the enrollment or the change earlier and no longer holds it. Check whether the authority's database was restored from an older backup. `authority_head_refused` with the reason `head_mismatch` can have the same cause, when the restored authority has already signed newer changes for that account.

The control plane also accepts a cancel of a pending key change from a client that may be signed out (`POST /api/v1/authority/relay`). To check one it can read the account's status once, which raises the same signals as above. It does not log a cancel that it refuses. It logs a fault by `failure_class`, at most one line a minute for each class and without the account or the request. Search for the class, because the message of these lines is the outbox's:

- `authority_relay_limit`: Redis did not answer. The cancel was still sent.
- `authority_relay_sign`: the cancel could not be signed, for example during a renewal. The client repeats it.
- `authority_relay_send`: three attempts got no final answer. The stored request is sent again.
- `authority_relay_record`: the cancel was sent or tried, but its copy could not be stored.
- `authority_relay_panic`: a defect in the server. Report it.

If you put a challenge page or a bot check in front of the server, exempt this route: its caller cannot answer one. The route allows 60 requests a minute for each source address, so users who share one address share that limit.

## Renew after a succession

`concord-selfhost authority renew` signs with `root-keys/primary-a.pem` and `root-keys/primary-b.pem`, and it starts from the record of the current delegation, `ceremony/delegation-S.json`. Before it makes any key, it checks that both key files are the current generation's primaries, as `show-trust` prints them, and that the record's `product_root_gen` is the current generation. If you did not install the new primaries (step 5) or did not record the new generation's delegation (step 2), renew stops, says which one is wrong, and changes nothing. Fix it and run renew again.

## Destroy the retired recovery keys

Recovery keys A′ and B′ of generation N can sign a competing succession from generation N for as long as they exist. Destroy both of them once every shipped trust holds generation N+1:

1. Confirm that every copy of the trust file that you ship holds generation N+1. `"$TOOL" show-trust --anchors "$AUTHORITY_DIR/public/anchors" --trust <file>` prints the generation that a trust file holds.
2. Destroy recovery keys A′ and B′ of generation N:
   - **Hardware keys:** reset the PIV slot that holds each key, then physically destroy the token.
   - **Key files:** securely delete every copy of each key file: the decrypted `.pem` files, the encrypted `.p8` files in the export directory, and every backup of them. Also destroy the record of their passphrase.
3. Record the destruction: the date, the generation number, which keys you destroyed, how you destroyed them, and who did it and who saw it. Keep this record with your other authority records, away from the authority host.

Do not destroy the generation N+1 recovery keys. They sign the next succession.
