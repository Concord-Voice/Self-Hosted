# Concord MinIO source build

This recipe records the exact upstream build and the bounded dependency
derivative for issues #3441, #3469, #3527, #3528 and #3530–#3534,
with the Go compiler correction for #3716 and publisher BuildKit correction
for #3482. The general
source policy remains unchanged; the derivative changes only the dependency
manifests for the exact upstream release recorded below. The existing upstream-only image is
identified by
`ghcr.io/concord-voice/minio:RELEASE.2025-10-15T17-29-55Z` and the companion
corresponding-source artifact at
`ghcr.io/concord-voice/minio-source:RELEASE.2025-10-15T17-29-55Z`.

## Fixed inputs

| Input               | Immutable value                                                                                                         |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Upstream repository | `https://github.com/minio/minio`                                                                                        |
| Upstream tag        | `RELEASE.2025-10-15T17-29-55Z`                                                                                          |
| Upstream commit     | `9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a`                                                                              |
| Commit timestamp    | `2025-10-15T17:29:55Z` (`SOURCE_DATE_EPOCH=1760549395`)                                                                 |
| Go builder          | `golang:1.24.8-bookworm@sha256:4ed690d6649d63c312b99a6120025ec79ce3b542968a37da53d6236c7c61a848`                        |
| Runtime base        | `registry.access.redhat.com/ubi9/ubi-micro:9.6@sha256:990002083442f6a93cd3249da32ecb7c3f6be778a1bec3a73a9c17fbc40edc15` |
| Buildx              | `v0.35.0` Linux amd64 asset, SHA-256 `d41ece72044243b4f58b343441ae37446d9c29a7d6b5e11c61847bbcf8f7dfda`                 |
| BuildKit            | `moby/buildkit:v0.31.1@sha256:6b59b7df63a8cb9902736f9ddf7fcff8261613d3e7449b8ea8b7537fc399c03a`                         |
| Runtime platforms   | `linux/amd64`, `linux/arm64`                                                                                            |

These inputs describe the already-published release: no Concord patch,
generated-source rewrite, or upstream binary download was part of that build.
Publication must stop if the tag does not resolve to the listed commit or if
the checked-out tree is dirty.

## Previously published upstream-only runtime

The runtime described in the next block is the previously published upstream-only
digest, not the dependency derivative. To reproduce it, use the historical
`Dockerfile` and
recipe from that release's corresponding-source artifact at the source digest
in the refresh runbook. The `Dockerfile` in this recipe builds the dependency
derivative and cannot reproduce the older runtime.

Clone and verify the exact upstream tree:

```bash
git clone https://github.com/minio/minio.git minio-source
git -C minio-source checkout --detach RELEASE.2025-10-15T17-29-55Z
test "$(git -C minio-source rev-parse HEAD)" = \
  "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a" # pragma: allowlist secret -- public upstream Git commit
SOURCE_STATUS="$(git -C minio-source status --porcelain)"
test -z "$SOURCE_STATUS"
```

Build from that directory, using this Dockerfile by absolute path:

```bash
docker buildx build \
  --platform linux/amd64 \
  --build-arg SOURCE_DATE_EPOCH=1760549395 \
  --load \
  --file /absolute/path/to/published-source-artifact/Dockerfile \
  --tag concord-minio:RELEASE.2025-10-15T17-29-55Z \
  minio-source
```

For a registry manifest, use `--platform linux/amd64,linux/arm64`,
`--build-arg SOURCE_DATE_EPOCH=1760549395`, and an image exporter with
`push=true,rewrite-timestamp=true`. The rewrite option normalizes file and
directory timestamps inside generated layers. `SOURCE_DATE_EPOCH` alone only
normalizes image metadata. The repository publisher uses the pinned Buildx
listed above and the derivative BuildKit pin below, writes run-scoped staging
artifacts, tests both native architectures by digest, and only then promotes
the stable runtime/source tag pair. Recovery accepts a matching pair or a
matching source-only partial. A
runtime-only stable tag stops publication even when its digest matches. GHCR
does not document registry-enforced immutable tags, so the captured digests—not
the discovery tags—are
authoritative. Package write access is restricted to the controlled publisher
repository, and corresponding source is promoted and verified before the
runtime tag.

The Dockerfile runs the pinned Go toolchain on Buildx's native build platform
and cross-compiles the root MinIO package with `GOTOOLCHAIN=local`,
`CGO_ENABLED=0`, the Buildx target OS and architecture, `-mod=readonly`,
`-buildvcs=false`, `-tags=kqueue`, `-trimpath`, and fixed upstream release
linker metadata. It copies only the resulting server binary, the builder CA
trust bundle, and unchanged upstream `LICENSE`, `NOTICE`, and `CREDITS` files
into the runtime image.

## Current dependency, compiler and builder recipe (#3716 / #3482)

This section specifies the dependency-only derivative of the exact upstream
release above. It changes only `go.mod` and `go.sum`; no application source is
changed. Publication, consumer updates, and live cutover each remain subject to
their separate gates in the refresh runbook.

The previous compiler recipe `512ec76c0c95` was published by protected-main
internal development reference omitted.
Its runtime index is
`sha256:19933ca8355fb1c2470f30ef75e799e166b95b968bdc5c39853d70e6bf63c5f3`
and corresponding source is
`sha256:2d225f7e8a8216c1c394c7209f3c558d4eba12d384ca3ae0f258800986e68787`.
Anonymous pulls verified that pair and its source/runtime binding. That
publication left the shared Compose consumer on `823f9aa2bd62`.

Protected Self-Hosted main [run 46449528124](https://github.com/Concord-Voice/Self-Hosted/actions/runs/46449528124)
published `083ea5733a2d`. Anonymous digest reads verified both artifacts
and the source artifact's runtime binding. Self-Hosted Compose pins the verified
runtime index. The source artifact retains the recipe from the publisher run.

| Published artifact | OCI digest |
| --- | --- |
| Runtime index | `sha256:c5be4e047d92b57dd6d67d6339c08a91c7dcc7358e632b74019c51294ee9cc0f` |
| Corresponding source | `sha256:3f1cfe403dece9c9821fed307489f87fcf3d36b94e11c0e4b86ca56f0f8099ec` |
| Runtime linux/amd64 | `sha256:3a9e8d1b1cbc74b299711c527187129de1afd306190dd0a1319c18b39a392db2` |
| Runtime linux/arm64 | `sha256:01367ca7a9ae8a91dc6bde7714045e6e7e15e26dd8ab6643a002baf0879c480a` |

The successor retains the AMQP, go-jose/v4 and x/net updates from the
unpublished `c7d942fa5280` recipe. It updates the compiler to Go 1.26.11
for CVE-2026-97054 and aligns the OpenTelemetry modules at v1.47.0 for
CVE-2026-128085. The publisher uses BuildKit 0.34.2 for the Brotli fix in
CVE-2026-111497. The runtime base, Buildx, compiler flags, ports, authentication,
volumes and license files keep their existing settings.
This recipe requires security and deployment review of the final publisher
revision and recorded legal approval for its exact derivative before dispatch.
[Go advisory](https://pkg.go.dev/vuln/GO-2026-6859) ·
[OpenTelemetry advisory](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-q7gw-24fr-5p69)

| Input or output | Exact value |
| --- | --- |
| Upstream tag | `RELEASE.2025-10-15T17-29-55Z` |
| Upstream commit | `9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a` |
| Module targets | `github.com/rabbitmq/amqp091-go v1.14.0`; `github.com/go-jose/go-jose/v4 v4.1.6`; `golang.org/x/net v0.62.0`; `google.golang.org/grpc v1.83.2`; `github.com/apache/thrift v0.25.0`; `github.com/buger/jsonparser v1.1.2`; `github.com/eclipse/paho.mqtt.golang v1.5.1`; `github.com/Azure/go-ntlmssp v0.1.1`; `go.mongodb.org/mongo-driver v1.17.7`; `golang.org/x/crypto v0.58.0`; `filippo.io/edwards25519 v1.1.1`; `github.com/klauspost/compress v1.18.7`; `go.etcd.io/etcd/client/pkg/v3 v3.5.33` |
| Manifest directives | `go 1.26.0`, `toolchain go1.26.11` |
| OpenTelemetry | `go.opentelemetry.io/otel` and its `trace`, `metric`, `sdk`, `sdk/metric` and `log` modules at `v1.47.0` |
| Deliberately unchanged | `github.com/prometheus/prometheus v0.303.0` |
| Go builder | `golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52` |
| BuildKit | `moby/buildkit:v0.34.2@sha256:c5f8862f52499773af85bc07695b2379ef08e8002352b0df2c4864c91d78dabe` |
| Derivative tree | `cf17eb8231aa720a33414f3de662dceaab76a0b2` |
| Derivative commit | `083ea5733a2d4e5bf086b662d069c845f7240e09` |
| Derivative tag | `RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d` |
| Patch SHA-256 | `97ac32748a870a70ea38379514c07064d809be11b0ee7144e81921b9c8b5c24e` |
| `go.mod` SHA-256 | `17476dca23506909f65fdc531006ea2f18882cbd58edfd5ffb56ca32eda82f05` |
| `go.sum` SHA-256 | `52e2c7fcfe25a191e22dd67670817f81a2cd892be720e65c3733b9a28acf831e` |
| Source archive SHA-256 | `2df57c630abb47d008aa43800023138edfacc65e672b33810897ee772ecfad6c` |

The historical BuildKit 0.34.1 artifact evidence
records both regular and rootless images on linux/amd64 and linux/arm64.
All eight extracted `buildctl`/`buildkitd` binaries report Go 1.26.10 and
containerd/v2 2.4.1. Positive binary scans omit CVE-2026-53493 and
CVE-2026-95838, but retain six findings per client and seven per daemon,
including HIGH x/net findings and HIGH go-archive findings in the daemons.
Residual security disposition remains required; these results are neither a
clean full-image scan nor runtime evidence. The completed `512ec76c0c95`
publication established ordinary Buildx 0.35.0 / regular BuildKit 0.34.1
compatibility and source-first promotion. The new recipe requires a protected
publisher run. Managed rootless activation requires its separate native
admission and network checks.

The cumulative patch uses the repository's normalized blank context lines.
An independent offline replay from a pristine upstream checkout matched the
patch, both manifests, tree, single-parent commit, raw tar and gzip archive
using Linux GNU gzip 1.12. A separate offline replay of the publisher's
source verification and archive steps matched the same identities.
Collect fresh binary evidence for this exact derivative on both target
architectures.
The uncompressed `git archive` tar SHA-256 is
`5d8a2e76dbf418e626def0b18774e26c58ac4018d4873e22a7c756de3ceae201`.
The commit uses parent `9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a`, subject
`Concord MinIO compiler and OpenTelemetry remediation`, and
fixed author and committer `Concord Voice <build@concordvoice.com>` at
`2026-11-30T00:00:00Z`. `SOURCE_DATE_EPOCH=1760549395` preserves the upstream
release timestamp in the image build.

To regenerate the cumulative patch, apply the
[previous manifest patch](https://github.com/Concord-Voice/Self-Hosted/blob/a69d038aa4c4ff9ddc75b11184093dc85b2ff970/infrastructure/docker/minio/dependencies.patch)
to the verified upstream checkout. Run the following with the pinned
Linux Go 1.26.11 builder.

```bash
export GOTOOLCHAIN=local GOWORK=off
go get go.opentelemetry.io/otel@v1.47.0 \
  go.opentelemetry.io/otel/trace@v1.47.0 \
  go.opentelemetry.io/otel/metric@v1.47.0 \
  go.opentelemetry.io/otel/sdk@v1.47.0 \
  go.opentelemetry.io/otel/sdk/metric@v1.47.0
go mod tidy
go mod edit -toolchain=go1.26.11
```

The resolved graph also adds `go.opentelemetry.io/otel/log v1.47.0` and
`go.yaml.in/yaml/v3 v3.0.5`, and updates `go.opentelemetry.io/otel/metric/x`
to v0.69.0, `github.com/go-logr/logr` to v1.4.4 and
`github.com/stretchr/testify` to v1.12.1. The manifest keeps `go 1.26.0`.
Stage only `go.mod` and `go.sum` in the derivative. Preserve the existing
blank-context normalization when generating the upstream-relative patch.

From the repository root, prepare the source in a disposable directory. Keep
the checked-in `infrastructure/docker/minio/dependencies.patch` and the
workflow's expected hashes alongside the repository checkout.

```bash
set -euo pipefail
gzip --version | sed -n '1p' # record compressor provenance; the checksum below is authoritative
git clone https://github.com/minio/minio.git minio-source
git -C minio-source checkout --detach RELEASE.2025-10-15T17-29-55Z
test "$(git -C minio-source rev-parse HEAD)" = \
  "9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a" # pragma: allowlist secret -- public upstream Git commit
SOURCE_STATUS="$(git -C minio-source status --porcelain --untracked-files=all --ignored)"
test -z "$SOURCE_STATUS"
printf '%s  %s\n' \
  97ac32748a870a70ea38379514c07064d809be11b0ee7144e81921b9c8b5c24e \
  infrastructure/docker/minio/dependencies.patch | sha256sum -c -
git -C minio-source apply --check --whitespace=error \
  "$PWD/infrastructure/docker/minio/dependencies.patch"
git -C minio-source apply --whitespace=error \
  "$PWD/infrastructure/docker/minio/dependencies.patch"
PATCHED_STATUS="$(git -C minio-source status --porcelain --untracked-files=all --ignored)"
test "$PATCHED_STATUS" = $' M go.mod\n M go.sum'
test "$(git -C minio-source diff --name-only --no-renames)" = $'go.mod\ngo.sum'
printf '%s  %s\n' \
  17476dca23506909f65fdc531006ea2f18882cbd58edfd5ffb56ca32eda82f05 minio-source/go.mod \
  52e2c7fcfe25a191e22dd67670817f81a2cd892be720e65c3733b9a28acf831e minio-source/go.sum \
  | sha256sum -c -
git -C minio-source add -- go.mod go.sum
DERIVATIVE_TREE="$(git -C minio-source write-tree)"
test "$DERIVATIVE_TREE" = cf17eb8231aa720a33414f3de662dceaab76a0b2
DERIVATIVE_COMMIT="$(GIT_AUTHOR_NAME='Concord Voice' GIT_AUTHOR_EMAIL='build@concordvoice.com' \
  GIT_AUTHOR_DATE='2026-11-30T00:00:00Z' GIT_COMMITTER_NAME='Concord Voice' \
  GIT_COMMITTER_EMAIL='build@concordvoice.com' GIT_COMMITTER_DATE='2026-11-30T00:00:00Z' \
  git -C minio-source -c commit.gpgsign=false commit-tree "$DERIVATIVE_TREE" \
    -p 9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a \
    -m 'Concord MinIO compiler and OpenTelemetry remediation')"
test "$DERIVATIVE_COMMIT" = 083ea5733a2d4e5bf086b662d069c845f7240e09
test "$(git -C minio-source show -s --format=%P "$DERIVATIVE_COMMIT")" = \
  9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a
git -C minio-source archive --format=tar "$DERIVATIVE_COMMIT" | gzip -n > minio-source.tar.gz
printf '%s  %s\n' \
  2df57c630abb47d008aa43800023138edfacc65e672b33810897ee772ecfad6c \
  minio-source.tar.gz | sha256sum -c -
mkdir minio-build-context
tar -xzf minio-source.tar.gz -C minio-build-context
sha256sum minio-source.tar.gz > minio-source.tar.gz.sha256
cp infrastructure/docker/minio/dependencies.patch dependencies.patch
sha256sum dependencies.patch > dependencies.patch.sha256
printf '%s  %s\n' \
  97ac32748a870a70ea38379514c07064d809be11b0ee7144e81921b9c8b5c24e \
  dependencies.patch | sha256sum -c -
printf '%s  %s\n' \
  17476dca23506909f65fdc531006ea2f18882cbd58edfd5ffb56ca32eda82f05 minio-build-context/go.mod \
  > go.mod.sha256
printf '%s  %s\n' \
  52e2c7fcfe25a191e22dd67670817f81a2cd892be720e65c3733b9a28acf831e minio-build-context/go.sum \
  > go.sum.sha256
cat > source-provenance.txt <<'EOF'
upstream_tag=RELEASE.2025-10-15T17-29-55Z
upstream_commit=9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a
derivative_tag=RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d
derivative_commit=083ea5733a2d4e5bf086b662d069c845f7240e09
derivative_tree=cf17eb8231aa720a33414f3de662dceaab76a0b2
patch_sha256=97ac32748a870a70ea38379514c07064d809be11b0ee7144e81921b9c8b5c24e
go_mod_sha256=17476dca23506909f65fdc531006ea2f18882cbd58edfd5ffb56ca32eda82f05
go_sum_sha256=52e2c7fcfe25a191e22dd67670817f81a2cd892be720e65c3733b9a28acf831e
source_archive_sha256=2df57c630abb47d008aa43800023138edfacc65e672b33810897ee772ecfad6c
go_builder=golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52
EOF
cp infrastructure/docker/minio/Dockerfile Dockerfile
cp infrastructure/docker/minio/SOURCE-BUILD.md SOURCE-BUILD.md
```

Build both architectures from the extracted archive context with the repository
Dockerfile. The derivative BuildKit pin listed above and the existing
runtime-base pin remain in force.

```bash
for PLATFORM in linux/amd64 linux/arm64; do
  ARCH="${PLATFORM##*/}"
  docker buildx build \
    --platform "$PLATFORM" \
    --build-arg SOURCE_DATE_EPOCH=1760549395 \
    --build-arg DERIVATIVE_COMMIT=083ea5733a2d4e5bf086b662d069c845f7240e09 \
    --build-arg DERIVATIVE_TAG=RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d \
    --build-arg UPSTREAM_COMMIT=9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a \
    --load \
    --file "$PWD/infrastructure/docker/minio/Dockerfile" \
    --tag "concord-minio:RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d-$ARCH" \
    minio-build-context
done
```

The Dockerfile checks for `go1.26.11` with automatic toolchain selection
disabled. The publisher checks the compiler and exact OpenTelemetry core, log,
metric, SDK, SDK metric and trace module metadata on each staged platform.
Record build evidence with the measured platform and digest.

### Historical unpublished dependency candidate `c7d942fa5280`

The [pinned source record](https://github.com/Concord-Voice/Self-Hosted/blob/a69d038aa4c4ff9ddc75b11184093dc85b2ff970/infrastructure/docker/minio/SOURCE-BUILD.md#L89)
preserves the exact manifest patch, derivative identities and replay for
`c7d942fa5280`. The following measurements apply to that recipe.

That recipe compiled natively on linux/amd64 with Go 1.26.10 from its
source archive, using the Dockerfile's target, trimpath, build tags, CGO
setting and linker metadata. The
resulting binary SHA-256 is
`6849c95cf8dfb6276e30061900a262ee2f863ac77406e9181c2253c6033d6f25`;
its CLI reports `c7d942fa52807929e119bcb4531e21d099ccd1a8`. The arm64
cross-build has SHA-256
`2338f91735e6a52aa003c7e1a4d500bd35ea30482231e89d73f355c39c695576`. Both
binaries report Go 1.26.10 and the fifteen expected module versions, without
replacements, and pass the actual publisher module-metadata grep gates. These
are local binary builds, not image builds or native arm64 execution.

Trivy 0.74.0 with database updated `2026-11-02T01:14:05.640637121Z`
positively analyzed each candidate binary and reported six library findings:
the four Prometheus advisories, the OpenTelemetry SDK advisory and
GO-2026-5932 at the new x/crypto 0.58.0 version. The AMQP, go-jose and x/net
findings present in the published predecessor were absent. Both complete Go
function-name tables, including inlined names, retain zero matches for the
affected Prometheus remote/web packages, OpenTelemetry SDK trace and x/crypto
OpenPGP packages. Nonexistent canary checks remain zero; histogram ZeroBucket,
SDK metric and chacha20poly1305 Open controls are present. These measurements
support later digest-specific VEX review; the old product/version statements
do not cover the new image or x/crypto version.

On disposable local storage, the actual native amd64 candidate passed S3 bucket
creation, object PUT/HEAD/GET with exact payload comparison, object deletion,
missing-object 404 and bucket deletion. Its actual console JavaScript asset
(2,419,831 bytes) returned full 200, single-byte Range 206, and 201-range 200
with the exact full body, without a GODEBUG override. The candidate module graph
also passed the existing valid/malformed Parquet reader and separately labeled
Thrift TMemoryBuffer discriminator harness. That discriminator does not prove
a small allocation bound on the production StreamTransport path.

Native arm64 execution, protected-main publisher/image evidence, anonymous
pulls, fresh full-image scans and new digest-bound VEX verification remain
future gates. No previous recipe measurement transfers automatically.

For the published `512ec76c0c95` recipe, the exact amd64 and arm64 binary hashes
were `fc6d516f633474d452c4b1a70f53ad8aa724fbbc95591f2896db423cbb39e672`
and `c3197fd2b0fb6495f4b6995c1915106f5a6c4d045b6fe49508e59668b66f8327`.
Both reported Go 1.26.10 and the thirteen then-pinned module versions. Fresh
post-publication Trivy 0.74.0 scans with database updated
`2026-11-02T01:14:05.640637121Z` found 17 library advisories and 92 OS-package
findings per architecture. Six library findings had absent-code measurements;
additional AMQP, go-jose and x/net findings require this dependency refresh or
new evidence-backed dispositions. The unchanged UBI 9.6 base retains 8 HIGH,
65 MEDIUM and 19 LOW OS findings; 62 had reported fixes and 30 did not. This
candidate does not claim to remediate those base findings. A successful build
or the old VEX record is not a clean full-image scan or fleet attestation.
The canonical Go vulnerability database returned HTTP Forbidden during that
assessment. The supplementary govulncheck 1.9.0 check used the official
v1 database generator and validator at golang/vulndb commit
`8f7e390a0ff7345d74ecd7a056a1073214466db9`, modified
`2026-10-27T21:16:18Z`: both published binaries reported fourteen advisory IDs,
both candidates six. This older snapshot lacks the three newer go-jose
advisories, which the newer Trivy database covers. Because these binaries are
stripped, govulncheck falls back to module precision and synthesizes advisory
function frames; those frames do not establish linkage or reachability. JSON
mode exits zero despite findings, while the candidate text control exits three.
This is supplementary assessment evidence, not a clean or current canonical
verdict. The bounded Range harness and module-directive requirement are in
[`scripts/tests/minio/README.md`](../../../scripts/tests/minio/README.md).

### Superseded compiler trial: `c250402a45d2` (2026-10-25)

The unpublished Go 1.26.9 trial produced native amd64 and cross-built arm64
binaries with SHA-256
`120001814493933f8309064b9017722acab37b4d167dae8f76dc808c4d527982` and
`5a525309d861a3d5f3e6e9f3d4dd02a38c49bcfa77cf558f4867a9620ab202d5`,
respectively. Both reported Go 1.26.9 and all thirteen expected module versions,
with no replacements or DefaultGODEBUG range override. Its native console,
S3 lifecycle and Parquet checks passed. Fresh scanning identified
CVE-2026-111943, prompting the final Go 1.26.10 refinement. These observations
remain bound to the trial; they do not validate the final recipe's binaries.

### Historical intermediate evidence: `ee1b8c5b1ed7` (2026-10-16)

The following paragraph describes the superseded, unpublished intermediate.
It is retained under its original compiler and binary identities.

The Dockerfile requires `go1.26.8` and builds with `GOTOOLCHAIN=local`,
`-mod=readonly`, `CGO_ENABLED=0`, `-buildvcs=false`, `-tags=kqueue`, and
`-trimpath`. Rebuilt locally on 2026-10-16, the binaries have SHA-256
`e91bdd478ce9bb36b15d0a27a2f72a636e0bfe30cd6ad85885e69f4c5dfffe41` (amd64) and
`e37deb932c97b9e62f7dfdb44691247bb4845761919f11ab3e87f34568448c21` (arm64).
`go version -m` on both reports Go 1.26.8 and the thirteen module versions
recorded in the retained PR #3912 evidence below: its eleven remediation
targets, plus `prometheus` v0.303.0 and `otel/sdk` v1.44.0. Those historical
versions are independent of the current candidate table. These binary hashes and metadata are
the local build report for this correction. An independent source replay
reproduced the patch, manifests, tree, commit, tar and gzip hashes; it did not
rebuild the binaries. The internal development reference omitted
preserves the supplied local metadata, package-name counts and Parquet results,
with their provenance and limits, including the clarified `strings` command
and the supplied Thrift 0.24 control. Fresh scanner and runtime evidence remains
outstanding;
they must not be inferred from the historical results below.

### Historical scan evidence: `88c88a5bea7d` (2026-10-01)

The following scan, symbol and default-behavior observations belong to the
published `88c88a5bea7d` binaries, SHA-256
`142923973826fb7d1964ab9835b8ec9f8409b7d61c1010b97f17e3f918152774` (amd64) and
`99a4041b7ef177be0781aa33aa2fc237ba0697cd4d50289f5668ed1b4e1e1445` (arm64).
The publication receipt confirms those binaries matched the local rebuilds.
Their module and symbol checks passed 49 assertions. These are historical
measurements, not a fresh scan or reachability decision for `ee1b8c5b1ed7`.

Residual result. `trivy rootfs` (Trivy 0.74.0) on each architecture reports
exactly six findings, and none of the advisories the eleven module targets fix:
`prometheus` v0.303.0 (CVE-2026-42151, CVE-2026-42154, CVE-2026-40179,
CVE-2026-44903), `otel/sdk` v1.44.0 (CVE-2026-81870), and `x/crypto` v0.56.0
(GO-2026-5932). A symbol check of the Go function-name table in both binaries
finds none of the vulnerable code for these six: `prometheus` `storage/remote`,
`storage/remote/azuread` and `web`, `otel/sdk/trace`, and `x/crypto/openpgp` each
count 0, and so does a canary symbol. Positive controls that must be linked
(`prometheus` `model/histogram` `ZeroBucket`, `otel/sdk/metric`, and `x/crypto`
`chacha20poly1305` `Open`) each count at least 1. The six findings are recorded
in the not-affected record below. This is scanner and symbol evidence, not a
clean-scan claim. The refresh runbook defines the separate publication and
deployment gates.

govulncheck v1.6.0 in `-mode=binary` (vulnerability database updated
2026-09-28) on both binaries reports exactly one vulnerability, GO-2026-5932.
That advisory lists no symbols, so govulncheck reports a package wildcard match
(`openpgp/*`, `openpgp/armor/*`, and so on) and not a called function. The symbol
check finds no `x/crypto/openpgp` name in either binary. GO-2026-6107
(`go.etcd.io/etcd/client/pkg/v3`, unbounded TLS handshake goroutines in
`transport.NewListener` and `transport.NewListenerWithOpts`) and GO-2026-5841
(`github.com/klauspost/compress/s2`, out-of-bounds read in `s2.NewDict`) are no
longer reported. Trivy 0.74.0 did not report either on the build before these
two bumps, so the bumps that fix them rest on the govulncheck result.

The published derivative `RELEASE.2025-10-15T17-29-55Z.CONCORD.823f9aa2bd62`
carries `DefaultGODEBUG=cryptocustomrand=1,tlssecpmlkem=0,urlstrictcolons=0`,
measured with `go version -m`. This derivative's `go 1.26.0` directive, set by
`go mod tidy`, leaves `DefaultGODEBUG` empty, so three Go 1.26 defaults take
effect. `net/url.Parse` rejects hostnames with colons outside a bracketed IPv6
address (`urlstrictcolons`). `crypto/tls` enables the SecP256r1MLKEM768 and
SecP384r1MLKEM1024 post-quantum key exchanges (`tlssecpmlkem`). Most `crypto/...`
APIs ignore a random `io.Reader` supplied by the caller (`cryptocustomrand`).
The S3 lifecycle runs recorded below passed with these defaults.

For each locally built image, check `--version` for derivative tag
`RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d` and full commit
`083ea5733a2d4e5bf086b662d069c845f7240e09`. The source archive is the build
context; do not build from the checkout directory.

## Verify the derivative output

```bash
EXPECTED_VERSION_LINE='minio version RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d (commit-id=083ea5733a2d4e5bf086b662d069c845f7240e09)'
for ARCH in amd64 arm64; do
  IMAGE="concord-minio:RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d-$ARCH"
  VERSION_OUTPUT="$(docker run --rm "$IMAGE" --version)"
  test "$(printf '%s\n' "$VERSION_OUTPUT" | sed -n '1p')" = "$EXPECTED_VERSION_LINE"
done

docker image inspect \
  concord-minio:RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d-amd64 \
  --format '{{json .Config.Labels}}'
```

Both images' first output line must be:

```text
minio version RELEASE.2025-10-15T17-29-55Z.CONCORD.083ea5733a2d (commit-id=083ea5733a2d4e5bf086b662d069c845f7240e09)
```

The publisher runs the S3 lifecycle on native amd64 only. On native arm64 it
checks version metadata, readiness and a clean SIGTERM shutdown. The commands
above describe the new recipe's required version checks; the historical runtime
receipt below does not establish those checks for the new binary hashes.

To cover arm64, the full S3 lifecycle was run locally on 2026-10-01 against the
locally built `88c88a5bea7d` arm64 binary, inside the pinned Go builder on
linux/arm64. It used
the same six requests and expected codes as the publisher: bucket PUT 200,
object PUT 200, HEAD 200, GET 200 with a matching SHA-256, object DELETE 204 and
bucket DELETE 204, then SIGTERM with exit 0. The same run on the then-published
arm64 binary (`823f9aa2bd62`) passed as a control. The builder's curl
7.88.1 predates curl 8.1, which sends the `x-amz-content-sha256` header itself
for SigV4 service `s3`. The local run sends that header explicitly. The
publisher runner's curl 8 sends it automatically.

The image runs as UID 0 for compatibility with existing Concord volumes,
directly executes `/usr/bin/minio`, declares `/data`, exposes 9000/9001, and
uses SIGTERM for shutdown. Runtime `mc`, `curl`, and a shell entrypoint are not
included.

## Not-affected record

`infrastructure/docker/minio/minio.openvex.json` records five Go findings
for the published `083ea5733a2d` derivative. Both exact child images were
scanned with Trivy 0.76.2. Their binaries contain Prometheus histogram and
ChaCha20-Poly1305 code, while function-table checks found no affected
Prometheus web or remote-storage code and no OpenPGP code. The five
statements identify four Prometheus v0.303.0 findings and GO-2026-5932
at x/crypto v0.58.0. With this VEX, the exact-child Go-library scan reports
zero rows on each platform.

The prepublication full-image scan reported 105 OS findings per
platform.

The six existing statements stay scoped to the `823f9aa2bd62` rollout
and its two measured child digests, including its OpenTelemetry row and
GO-2026-5932 at x/crypto v0.55.0. Trivy 0.74.0 suppressed those six findings
on each corresponding child and left them visible when scanning the index
or using a wrong-digest control.

Each statement binds its advisory and exact module version to the two
measured platform image digests for that release
(`pkg:oci/minio@sha256:<digest>?repository_url=ghcr.io/concord-voice/minio`).
A repository-wide product suppressed a build that linked vulnerable code
at the same module version, as reproduced with Trivy. Follow the
[VEX verification runbook](../../../docs/runbooks/refresh-minio-image.md#3a-vex-verification)
for each new release.

Every subcomponent is pinned to an exact module version
(`pkg:golang/<module>@<version>`). Trivy matches only that version, so a
statement lapses on the next dependency bump and the finding returns for a
fresh decision. Never widen a product to the repository, and never widen a
subcomponent to a version-less form.

## Corresponding source

The upstream-only release's corresponding-source OCI artifact contains:

- `minio-source.tar.gz`, produced from the exact commit with `git archive` and
  normalized `gzip -n` output
- `minio-source.tar.gz.sha256`
- `runtime-manifest-digest.txt`, binding the source artifact to its runtime
- this Dockerfile
- this `SOURCE-BUILD.md` recipe

The corresponding-source artifact for the derivative must include
`dependencies.patch`, its checksum, `go.mod.sha256`, `go.sum.sha256`,
`source-provenance.txt`, and the generated `runtime-manifest-digest.txt`.
The provenance record binds the upstream and derivative tag/commit/tree, patch
and manifest hashes, archive hash, and Go builder. The archive is extracted to
a fresh `minio-build-context`, which is the context passed to the runtime
build; the OCI artifact's runtime digest binds those source bytes to that
runtime. The refresh runbook defines the separate publication and deployment
gates.

The source archive plus these build files are the inputs used to produce the
runtime binary. MinIO's upstream license materials are also copied unchanged
into `/licenses` in the runtime image. On initial package creation, GHCR defaults
the packages to private and Concord changes them to public only after required
legal review. Concord makes and anonymously verifies the corresponding-source
package public before it exposes the runtime package. Because package visibility
cannot return from public to private, every later release requires recorded
legal approval before publisher dispatch.
