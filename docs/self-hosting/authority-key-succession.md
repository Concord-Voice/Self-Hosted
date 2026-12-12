# Authority key succession

A succession replaces the account authority's four root keys (primary A and B, recovery A′ and B′) with a new generation. Recovery keys A′ and B′ of the current generation sign the new generation's four public keys. After the succession is installed, the retired recovery keys must be destroyed.

## When to run a succession

Run `authority-ceremony sign-succession` when the current generation's keys can no longer be trusted or kept, for example:

- A primary key is lost, or you think someone else had access to it.
- The host that holds the primary keys (`root-keys/` under the authority directory) is being retired and the keys cannot be moved safely.
- You are replacing the keys on a schedule that you set.

A succession always goes from the current generation N to generation N+1. The ceremony tool refuses a succession that does not start from the current generation, and it refuses a second succession from the same generation.

## Before you start

You need:

- The anchors file and the current trust file (`public/anchors` and `public/trust` under the authority directory).
- Recovery keys A′ and B′ of the current generation. `selfhost-authority.sh` exported them, encrypted with a passphrase, to `recovery-a.p8` and `recovery-b.p8` in the export directory that you gave it. `--key-file` reads only an unencrypted PKCS#8 PEM file that only its owner can read, so decrypt each one on an offline machine for the ceremony:

  ```sh
  umask 077
  openssl pkcs8 -in recovery-a.p8 -out recovery-a.pem
  openssl pkcs8 -in recovery-b.p8 -out recovery-b.pem
  ```
- Four new P-384 keys for generation N+1: primary A and B, recovery A′ and B′. All four must be different from each other and from every earlier key.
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
   authority-ceremony sign-succession --anchors public/anchors --trust public/trust \
     --spec succession.json --dry-run --key-file recovery-a.pem --key-file recovery-b.pem
   ```

2. Sign it. Compare the digest that the tool shows with the spec you wrote, then confirm:

   ```sh
   authority-ceremony sign-succession --anchors public/anchors --trust public/trust \
     --spec succession.json --out succession.signed --key-file recovery-a.pem --key-file recovery-b.pem
   ```

   On success the tool prints two lines:

   ```text
   wrote succession.signed: generation N to N+1, digest <sha384>
   Destroy recovery keys A′ and B′ of generation N once every shipped trust holds generation N+1.
   ```

3. Add the signed succession to the trust file with `authority-ceremony add-trust`, then sign the first delegation of the new generation with `authority-ceremony sign-delegation` and add it too. The new generation's primary keys sign that delegation.

4. Ship the updated trust file to every place that holds a copy.

## Destroy the retired recovery keys

Recovery keys A′ and B′ of generation N can sign a competing succession from generation N for as long as they exist. Destroy both of them once every shipped trust holds generation N+1:

1. Confirm that every copy of the trust file that you ship holds generation N+1. `authority-ceremony show-trust --anchors <file> --trust <file>` prints the generation that a trust file holds.
2. Destroy recovery keys A′ and B′ of generation N:
   - **Hardware keys:** reset the PIV slot that holds each key, then physically destroy the token.
   - **Key files:** securely delete every copy of each key file: the decrypted `.pem` files, the encrypted `.p8` files in the export directory, and every backup of them. Also destroy the record of their passphrase.
3. Record the destruction: the date, the generation number, which keys you destroyed, how you destroyed them, and who did it and who saw it. Keep this record with your other authority records, away from the authority host.

Do not destroy the generation N+1 recovery keys. They sign the next succession.
