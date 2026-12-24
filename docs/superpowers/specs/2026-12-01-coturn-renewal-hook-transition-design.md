# Keep the Certbot hook paired with the installed coturn image

Self-Hosted #463 changes the accepted coturn image in the release's certificate-delivery helper. A Certbot operator may still have the predecessor executable installed outside the archive. The supported attested-archive update and rollback must pair the running coturn image with its own lineage-bound helper.

Use the existing root-owned atomic installer in `provision-cert.sh` for one narrowly scoped reconciliation of a selected, already provisioned Certbot lineage. Validate the installed hook and current certificate pair before replacement. Preserve a private byte-exact predecessor through the operator's maintenance window. Reuse the existing hook's exact image, project and lineage admission and delivery path. Keep certificate issuance, managed uploader and non-ACME installations outside this path.

Quiesce the host's renewal mechanism and wait for an active renewal to finish before cutover. Start target coturn, install the matching target hook, exercise delivery and check the served TURN leaf. On rollback restore the saved hook and predecessor image under the same renewal quiescence before verifying delivery and restoring normal scheduling. The legacy Git updater currently cannot verify a published tag with the provided signer file. Keep the supported attested-archive path and test it through both directions.

## Acceptance

- Show old hook and old image work, old hook refuses the new image, and target hook works after reconciliation. Show the original hook can be restored with the old image.
- Wrong lineage, unsafe installed hook, unrelated managed upload, failed replacement and failed delivery preserve the preceding installed state.
- Verify local readiness during the rehearsal. Record hostname, CA trust and the served leaf from the reviewed candidate on the authorized disposable host. Actual ACME renewal evidence is separate.
