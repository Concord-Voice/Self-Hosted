# Self-Host Release Build

This runbook covers building and attesting a self-host bundle. Pushing a tag
does not publish anything. A published release is not a supported install
until it passes the fresh-host acceptance in
[selfhost-public-acceptance.md](selfhost-public-acceptance.md): v0.3.0 was
published before that acceptance, so its docs say install is unsupported.

## v0.4.0 publication decision

**2026-11-29 — HOLD.** Keep v0.4.0 in draft until
[#74](https://github.com/Concord-Voice/Self-Hosted/issues/74) passes.

- Tag `v0.4.0` points to `6a7dd8fa15611ca1ba6ae2e6a1ad0c6d3ea963f2`.
- The SHA-256 of `concord-selfhost-0.4.0.tar.gz` is
  `eac78c0cd14f9bc2628214c5fd8bb5af225954c6243a9b7996a141fa240e7163`.
  The archive, manifest, checksums, and SBOM passed attestation verification
  against the tagged source. The archive payload matches the tagged tree.
  [Release build and artifacts](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46313946757)

| Acceptance check | Result |
|---|---|
| Fresh Ubuntu installer, service lifecycle, and local TLS/TURN | Failed against the attested archive in a clean Ubuntu 24.04 arm64 VM. The installer wrote a mode-0600 `.env`. Stock nginx refused the rendered hash table. After a temporary lab-only nginx setting allowed validation, the TLS readiness guard rejected the archive's own coturn entrypoint before creating any containers. Protected-main acceptance is still required. |
| Public ingress and effective host/provider firewall and NAT | Unverified. A temporary Cloudflare tunnel resolved in DNS and served the VM's nginx health endpoint over verified HTTPS. The deployment's DNS, direct ingress, provider firewall, NAT, and external TURN relay still require a disposable public host. |
| Supported update | Blocked. The packaged updater refuses the unpacked archive because it requires a Git checkout. The candidate ships with an empty update trust store, the tag is unsigned, and the packaged quickstart supplies no release-specific install or update procedure. |

The [public acceptance checklist](selfhost-public-acceptance.md) lists the
required observations. Retain sanitized configuration checks separately from
live host and provider observations in the private acceptance record. Bind
each observation to the archive digest.

The repaired development build's local service and Desktop connection checks
apply to that build. The attested v0.4.0 draft still has the failures recorded
above.

## What the tag builds

`.github/workflows/release.yml` runs on a `v*` tag push. It:

1. Runs the IOC supply-chain scan.
2. Runs `scripts/release/check-release-tag.sh`. The tag must be `v` plus the
   root `VERSION` file (one `X.Y.Z` line, surrounding whitespace ignored), and
   the tagged commit must be on `main`.
3. Exports the tracked files at the tagged commit with `git archive`, then runs
   `scripts/release/selfhost-bundle.py build` and `verify`. The outputs are
   `concord-selfhost-<version>.tar.gz`, `selfhost-manifest.json` and
   `SHA256SUMS`. The archive is deterministic: sorted paths, owner 0:0, modes
   0644/0755, and the commit time as every member's mtime. The manifest
   (`selfhost-bundle/v2`) records the version, tag, source SHA and the SHA-256
   of every file.
4. In a separate job with no `id-token`, scans the same exported tree with
   syft (pinned by version and SHA-256) and writes a CycloneDX JSON SBOM,
   `concord-selfhost-v<version>.cdx.json`. Dev dependencies are included,
   because the bundle ships every lockfile whole.
   `scripts/release/check-selfhost-sbom.py` then fails the run unless the
   SBOM lists every npm package locked in a `package-lock.json` and every Go
   module a `go.mod` requires, at the locked version, and that its metadata
   names `concord-selfhost` at this version. The SBOM covers npm and Go only:
   Python tooling under `.github/` and container base images are not checked.
   The job uploads it as the intermediate artifact `selfhost-sbom`. The bundle
   job runs the same check again with its own tree and copy of the script
   before it adds the SBOM, because the SBOM job ran third-party code.
5. Uploads the bundle files and the SBOM as artifact
   `concord-selfhost-v<version>` and attests the build provenance of each
   file. `SHA256SUMS` lists only the archive and manifest. Release-Ops requires
   the SBOM at the top of this artifact and attaches it to the release as an
   asset.

The workflow holds no credential and never creates a release.

## Cutting a release build

1. Merge the `VERSION` change and its `CHANGELOG.md` section to `main`.
2. Tag that `main` commit, for example
   `git tag -s "v$(tr -d '[:space:]' < VERSION)" <sha>`, and push the tag.
3. The Release Trigger App reports the successful run to the release
   pipeline, which checks each file's attestation against this workflow at
   the tag and SHA, then opens an **unsigned draft** release.
4. The pipeline's signing step fails closed until its signing steps exist.
   A release published before fresh-host acceptance must say in its docs and
   notes that installing it is not supported.

## Checking a bundle by hand

```bash
git archive --format=tar <sha> | tar -x -C /tmp/tree
python3 scripts/release/selfhost-bundle.py verify --public-tree /tmp/tree \
  --archive concord-selfhost-<version>.tar.gz \
  --manifest selfhost-manifest.json --sums SHA256SUMS
gh attestation verify concord-selfhost-<version>.tar.gz --repo Concord-Voice/Self-Hosted \
  --signer-workflow Concord-Voice/Self-Hosted/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
# The SBOM: same attestation check, then the completeness check.
gh attestation verify concord-selfhost-v<version>.cdx.json --repo Concord-Voice/Self-Hosted \
  --signer-workflow Concord-Voice/Self-Hosted/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
python3 scripts/release/check-selfhost-sbom.py --sbom concord-selfhost-v<version>.cdx.json --tree /tmp/tree \
  --version <version>
```

## Bumping syft

`SYFT_VERSION` and `SYFT_SHA256` in the `sbom` job of `release.yml` pin syft.
To move them, pick a release at least 14 days old and verify its
`syft_<version>_checksums.txt` against `syft_<version>_checksums.txt.sigstore.json`
with `cosign verify-blob --bundle`, requiring the signer
`https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main`
and the issuer `https://token.actions.githubusercontent.com`. Then take the
`linux_amd64` SHA-256 from that file. A digest that only matches the same
release's asset list proves the bytes did not change, not that the release is
genuine.

## Failures

| Symptom | Cause | Action |
|---|---|---|
| `tag vX does not match VERSION Y` | The tag and `VERSION` differ | Delete the tag and tag the commit whose `VERSION` matches. |
| `<sha> is not on main` | Tagged a branch commit | Tag the merged commit on `main`. |
| `VERSION must be one X.Y.Z line` | Prefix, suffix or extra text in `VERSION` | Fix `VERSION` through a PR. |
| `<file>.cdx.json: missing npm …` or `missing golang …` | syft did not catalog a locked package (a syft upgrade or a config change) | Fix the syft version or options in `release.yml` through a PR, then re-tag. |
| `cannot check: … replace is not modelled` or `lockfile version … is not 2 or 3` | A `go.mod` `replace` or an old lockfile in the tree | Extend `check-selfhost-sbom.py` to model it, through a PR. |
| `sha256sum: WARNING: 1 computed checksum did NOT match` in the SBOM job | The syft download does not match the pinned checksum | Do not change the checksum to the new value. Check the syft release, then pin a version and checksum through a PR. |
| `selfhost bundle refused: unsafe payload type/link` | A tracked symlink or special file | Remove it from the tree through a PR. |
