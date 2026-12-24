# Reviewing a dependency change

The **Go and npm dependency review** section of the required PR build summary
lists dependency changes in the verified merge candidate. Rows show the manifest,
scope, previous and new versions, license information, and any advisories GitHub
reports for the new version. The section appears when a PR changes a Go or npm
manifest or lockfile. An empty or unavailable graph report leaves the license and
OSV verdicts as the evidence for enforcement.

## License and attribution decisions

The license checks apply the production npm allowlist to the admin and media-plane
workspaces. The Go check uses `go-licenses` on the control-plane binaries. The
`NOTICE.md` checks cover required attribution for shipped dependencies. OSV remains
the required source of dependency-vulnerability enforcement.

If a license is unknown or fails policy, confirm the package, version, scope, and
upstream license text. Record the intended use, reason, and expiry or recheck date
in the dependency PR, and obtain approval from the repository's Security
code owners. Use a dependency that passes policy or submit a separately reviewed
policy change for the approved exception. A comment or PR label cannot satisfy
the required license verdict.

Self-Hosted owns updates to the shared manifests. Link the upstream fix from the
Hosted mirror PR when tracking the same dependency finding in both products.

## Rollout and verification

The protected wrapper passes the verified PR selection to the reusable license
workflow and requires its success in the final build result. The workflow checks
the selection and runs the license checks for the selected dependency inputs.
The wrapper's pin verifier requires a reusable workflow revision to already be
on protected `main` before a separate PR can activate or update its pin.

For selected PRs, the protected OSV workflow compares the base and verified merge
candidate and blocks new advisories. Before reporting the result, it checks the
scanner's offline inventory for every tracked npm lockfile in the candidate,
including the repository root and Admin Console. A missing lockfile fails the scan.

On the active protected revision, verify a clean Go bump and an npm lockfile-only
bump produce readable summaries and pass. Use an inert prohibited-license fixture
to verify the license leg fails and the final required verdict blocks merge.
Verify a PR without selected license inputs completes with both license legs
explicitly skipped.
