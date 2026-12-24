# Authority contract upgrade

An account-key authority set up on Concord Voice Self-Hosted 0.4.0 or 0.4.1 stores its anchors and trust in contract v1 revision 1. Later releases read only revision 2 (`v1r2`): the anchors gained the generation their keys belong to (`root_gen`), and each delegation gained the capabilities it requires (`required_caps`). The authority does not start on revision-1 files, so upgrade the contract before it starts on the new release.

The four root keys, the realm and the delegations' content do not change. Each delegation is signed again by primaries A and B at the same serial.

## Upgrade

Run these as root on the host, in order:

```bash
concord-selfhost update --to <tag> --confirm
concord-selfhost authority upgrade-contract
concord-selfhost authority renew
concord-selfhost health
```

`renew` signs the next delegation, with new signing keys and a new 180-day window, under the upgraded contract. It refuses to run until `upgrade-contract` has finished.

## What upgrade-contract does

1. It builds the new ceremony tool, as `tools/authority-ceremony.next`, and the new authority image. The conversion needs the new tool, and the owner steps below run in the new image.
2. It archives the original `public/anchors`, `public/trust` and `ceremony/delegation-N.signed` files to `ceremony/rev1/`, once. It never changes the archive, and deletes it only when this run made it and the conversion then failed (step 3).
3. It converts the archive into a staging directory with `authority-ceremony convert-rev1` (below). If the conversion fails on the run that made the archive, it removes the archive and the new tool. Re-initialise only when the conversion says the realm cannot be converted; for any other error, such as an unreadable key file, fix the cause and run it again. The authority's files and the running container are unchanged; only the authority image rebuilt in step 1 keeps its new local tag. If the conversion fails on a later run, it keeps the archive: fix the cause it prints and run it again. If the archive this run made is already revision 2, an earlier run swapped the converted files in and the original archive has since been lost. It removes the archive it made and refuses until you restore `ceremony/rev1/` from a backup.
4. It stops the authority and swaps the converted anchors, trust and delegation records into `public/` and `ceremony/`.
5. It starts the authority's database and runs the authority owner's `migrate` and `legacy-trust-reset` steps. `legacy-trust-reset` deletes the delegation rows that 0.4.x installed, which this release cannot read. While such rows remain, it refuses, and deletes nothing, if the authority has recorded anything beyond its trust rows: an account, a device or account event, a key binding, a request, an imported population, a revoked key or a succession. When they are already gone, as on a run after this step succeeded, it does nothing.
6. It moves the new ceremony tool to `tools/authority-ceremony`, then starts the authority and checks that it stays up.
7. It prints the new anchors SHA-384. Record it where you recorded the digest that `authority init` printed. The anchors file gained a field, so its digest changed even though its keys did not.
8. Last, it writes `public/contract-rev`, the mark of a finished upgrade.

It is safe to run again. If it stops part way, fix the cause it prints and run it again: it always converts from the archive in `ceremony/rev1/`, so a second run writes the same anchors and the same delegation bytes. Only the signatures differ, because ECDSA signing is randomized. On an authority that is already upgraded, it does nothing but print the anchors SHA-384 again.

Do not remove `ceremony/rev1/` until the upgrade has finished, that is, until `public/contract-rev` exists. Every run converts from it, and once the converted files are swapped in it holds the only copy of the revision-1 files.

## A realm with a succession must be re-initialised

0.4.x could not renew after a succession, so a realm whose trust holds a succession, or a delegation of generation 1 or later, cannot be converted. `upgrade-contract` refuses on its first run and removes what that run made. The authority's files and the running container are unchanged; only the rebuilt authority image keeps its new local tag. Re-initialise the authority instead: remove the authority directory and the authority's volumes, then run `concord-selfhost authority init --export-dir DIR`. This makes a new realm with new root keys.

## The converter

`upgrade-contract` runs the converter for you. To run it yourself:

```bash
"$AUTHORITY_DIR/tools/authority-ceremony" convert-rev1 --in "$AUTHORITY_DIR/ceremony/rev1" --out STAGING \
  --key-file "$AUTHORITY_DIR/root-keys/primary-a.pem" --key-file "$AUTHORITY_DIR/root-keys/primary-b.pem" --yes
```

`--in` holds the revision-1 `anchors`, `trust` and any `delegation-N.signed` records. `--out` must not exist; the converter creates it. With a YubiKey, leave out `--key-file` and `--yes`, as for `sign-delegation`.

Before it signs anything, the converter:

- checks that every object has exactly its revision-1 positions and the right tag, and adds the one new position with the value 0.4.x meant (`root_gen` 0, `required_caps` empty);
- verifies each delegation's two signatures under the anchors' primaries A and B;
- refuses a succession or a delegation of generation 1 or later;
- refuses a key file that is not one of the anchors' primaries, and a `delegation-N.signed` record that differs from the trust's delegation at serial N.

It keeps its output only if the converted trust loads without a halt and has the same realm, the same four keys and the same high water (generation and serial) as the input. On any failure it writes nothing.

| Exit | Meaning |
| --- | --- |
| 0 | Converted. It prints `realm_id`, `generation`, `serial` and the new anchors' `sha384`. |
| 1 | Refused. Nothing was written. |
| 2 | Usage. |
| 3 | Nothing to do: the input is already contract `v1r2`. |

`authority-ceremony version` prints `contract=v1r2`, the contract revision the tool writes. `renew` requires it.

A future change of signature algorithm, such as a post-quantum suite, will bump the layout version rather than add another positional revision like this one.
