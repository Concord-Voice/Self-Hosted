# BuildKit source archive

The source archive contains the BuildKit release recipe, exact upstream archives, local patches, the installed package source inventory and its checksum manifest. The archive preserves the upstream source notices and copies of the package recipes. The four runtime APK inventories must agree with the recipe lock. The protected release separately binds the raw inventory reports to the actual image digests. The source archive excludes run-specific report and image metadata so equivalent rebuilds produce identical source bytes.

## Alpine packages

The lock identifies every installed Alpine package and its `origin`. Read the corresponding aports archive under `alpine/aports/` for the upstream URL, build configuration, modifications and package licence. The commit comes from the locked APK's `.PKGINFO` or the installed package database in the pinned Alpine base child's layer. The bundle includes all aports recipes, including those for inherited packages. `alpine/distfiles/` has the original upstream inputs identified by each `APKBUILD`, verified against the recipe's SHA-512 and the collector lock's SHA-256. Aports archive payloads themselves are SHA-256 pinned.

## BuildKit and auxiliary programs

`upstream/` contains the exact BuildKit, runc, RootlessKit and CNI source trees and both Go source distributions. The BuildKit recipe lock records the corresponding upstream tag and commit, compiler images, and local patches. The modules in `upstream/rootlesskit-modules/` were selected by `go mod vendor` after applying the locked RootlessKit patch and verified against the resulting `go.sum`. Use the included Dockerfile, preparation scripts, APK locks and patches to reproduce the images. These inputs preserve the upstream source licence files and notices.

The Alpine source also covers the build-only Linux headers, libgcc, musl headers and LGPL-licensed libseccomp selected by the static runc build. The included runc source and compiler flags allow rebuilding the executable with a modified library. Assemble the patched runc source and native helper toolchain as documented in the Dockerfile, expose the rebuilt libseccomp's static archive and `libseccomp.pc` to the compiler, then run the runc `go build` command from the `helpers-compile` stage with `CGO_ENABLED=1` and the same tags and linker flags. Use `PKG_CONFIG_PATH` to select the replacement library metadata if installed at a separate prefix.

The derivative builds and validates native workers on AMD64 and ARM64. Its runtime omits QEMU emulators. The MinIO recipe compiles for both release platforms on its native worker.

## Verification and access

Run `python3 scripts/buildkit/corresponding-source.py verify --inventory-dir path/to/inventories --output-dir path/to/bundle`. The inventory directory contains the four native Trivy reports named `buildkit-amd64.json`, `buildkit-arm64.json`, `rootless-amd64.json`, and `rootless-arm64.json`. The collector verifies the archive SHA-256, its exact contents and their relation to the locked recipe and all four package inventories. The release publisher makes the corresponding source anonymously accessible by immutable OCI digest before uploading runtime manifests or blobs.
