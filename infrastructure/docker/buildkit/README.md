# Concord BuildKit images

Concord infrastructure maintainers own this recipe and its regular and rootless image pins. This derivative starts from BuildKit v0.35.1 and tracks the upstream fix releases for BuildKit, go-archive, RootlessKit, runc and the bundled CNI plugins. Reassess the derivative at each upstream BuildKit release and at least every 30 days while it is in use. Prefer returning to upstream images once both published variants pass the same checks.

## Build and validate

Run on disposable native Linux for the target platform with the Docker Engine admitted by `scripts/ci/require-docker-engine.sh`. Set `arch` to `amd64` or `arm64`.

```sh
python3 infrastructure/docker/buildkit/prepare.py --platform "linux/$arch" --output "$context"
docker buildx build --platform "linux/$arch" --target buildkit --output "type=oci,dest=$regular" "$context"
docker buildx build --platform "linux/$arch" --target rootless --output "type=oci,dest=$rootless" "$context"
```

Use new paths for the build context and output archives. `prepare.py` verifies source commits, patch checksums, patched inputs and the locked Alpine APKs. The final APK installation uses the downloaded signed packages offline and checks the installed inventory. The recipe builds the main programs with Go 1.26.11 and the auxiliary programs with Go 1.27.4. BuildKit uses go-archive 0.3.3. The BuildKit, RootlessKit and runc binaries use x/net 0.62.0.

These images target native Hosted Compose builds and the MinIO publisher. They omit QEMU helpers for executing foreign architecture binaries. The MinIO recipe runs its compiler on the worker's architecture and cross-compiles for both target images without running the foreign output during the build.

The **Validate and publish Concord-built BuildKit** workflow is the release test. It runs the exact OCI images on native amd64 and arm64, rebuilds the published MinIO source with the regular worker, and checks an isolated managed-style rootless fixture with AppArmor. It scans each release image and its locked upstream baseline with the same Trivy database. Keep all eight full reports, the comparison and SBOMs, the database identity, and the test logs with the release decision. Review the remaining findings by component before publishing.

## Publish and adopt

Dispatch the publisher from protected `main` at the exact reviewed SHA. It keeps corresponding source in a separate package and requires its anonymous readback before staging runtime images. For the first release, the package owner makes the verified source package public first and then makes the staged runtime package public. The publishing job logs the staging digests and waits for each visibility change in the same run. If either stable tag already exists, it must match the approved digest before the publisher writes a missing tag. Verify both stable index digests, both native child manifests and configs per index, anonymous readback, provenance attestations and the corresponding-source reference before updating consumer pins.

Use immutable references in the MinIO publisher and in the separate Hosted managed-build admission contract. Keep the previous immutable references and the previous rootless admission and receipt assets available for recovery. Replacing an already commissioned builder requires the managed-egress rollback procedure and a new receipt for the admitted image. A direct-mode deployment uses no dedicated managed BuildKit worker.
