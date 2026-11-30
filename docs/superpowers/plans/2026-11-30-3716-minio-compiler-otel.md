# MinIO compiler and OpenTelemetry refresh implementation plan

**Goal** Prepare a reproducible, manifest-only MinIO successor that fixes the two affected code paths found in the unpublished candidate.

**Design** [MinIO compiler and OpenTelemetry refresh](../specs/2026-11-30-3716-minio-compiler-otel-design.md)

## 1. Regenerate and replay the MinIO manifests

- [ ] Verify the upstream release, old patch checksum and source file boundary in a disposable checkout. Confirm the new Go builder index and local toolchain version.
- [ ] On the pinned Go builder, use `GOTOOLCHAIN=local` and `GOWORK=off` to align the five OpenTelemetry modules at `v1.47.0` in one `go get`. Run `go mod tidy`. Confirm Go language version `1.26.0`, toolchain `go1.26.11`, existing remediation floors and no replacements. Review the actual module graph.
- [ ] Write the upstream-relative two-manifest patch with the existing blank-context normalization. On a second pristine checkout, require a clean apply with `--whitespace=error`, exactly the two modified manifests and the exact upstream parent.
- [ ] Write the tree and reproducible commit using the existing author identity, `2026-11-30T00:00:00Z` author and committer timestamps and the message `Concord MinIO compiler and OpenTelemetry remediation for Hosted #3716 #4123`. Hash both manifests, patch, raw archive and Linux `gzip -n` archive.

## 2. Bind the candidate in the publisher

- [ ] Update `infrastructure/docker/minio/dependencies.patch`, the pinned builder and compiler check in `infrastructure/docker/minio/Dockerfile`, and all recipe, inspection, tag and checksum identities in `.github/workflows/publish-minio-image.yml`. Verify the active compiler with `GOTOOLCHAIN=local go env GOVERSION`.
- [ ] Update `scripts/tests/test-publish-minio-image.sh` to exercise the actual amd64 and arm64 metadata and source blocks. Include failures for stale compiler and trace versions. Preserve fixtures that establish historical VEX scope.
- [ ] Update `infrastructure/docker/minio/SOURCE-BUILD.md`, `docs/runbooks/refresh-minio-image.md` and `scripts/tests/minio/README.md`. Keep previous candidate evidence bound to its recorded identity.

## 3. Validate and prepare review

- [ ] Re-run the candidate publisher's source preparation in a second disposable checkout. Run the publisher contract and Engine tests, base-image validation, actionlint and diff checks.
- [ ] Build exact amd64 and arm64 outputs to local storage. Inspect each binary's compiler, linked modules and replacements. Exercise normal S3 behavior and clean shutdown where the target can run natively. Compare both scans with the previous candidate.
- [ ] Check the protected branch immediately before opening or refreshing the PR. Independently review the source, security and scope. Rerun exact integrated checks after changes to either publisher PR.
- [ ] Prepare the Hosted mirror integration test update using the new canonical artifacts. Record publication, verification and East consumer rollout as separate stages of the existing release procedure.
