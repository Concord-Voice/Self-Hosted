# Public CI runner migration design

**Date:** 2026-12-15
**Scope:** Self-Hosted public GitHub Actions workflows

## Goal

Move the remaining public CI jobs from provider-specific runners to GitHub's
free four-vCPU Ubuntu runner. Preserve the existing protected workflow graph,
coverage contract, OCI assertions, and cache-cold production-compose check.

## Decisions

| Surface | Decision | Safety property |
| --- | --- | --- |
| TypeScript coverage | Four deterministic Vitest shards | The merge job requires every named artifact before publishing coverage. |
| Go coverage | Ten deterministic package shards | The existing partitioner derives packages from `go list`. Every shard is required before header-deduplicated merge. |
| Warm media image | Local `docker-container` BuildKit with an immutable image digest | Admission verifies driver, readiness, selected builder, and container image identity. |
| Warm cache | GitHub Actions cache scope `media-plane-warm` | PRs restore only. Only trusted main builds on a schedule or push may write the cache. |
| Production compose | Ephemeral runner with no BuildKit cache | `--no-cache` continues to execute every production image layer. |
| Protected PR workflow | Keep current immutable pins until this implementation lands on `main` | The old pinned graph remains runnable during the transition. |

## Warm build dependencies

The warm media job reuses the [MinIO publisher](../../../.github/workflows/publish-minio-image.yml)
pins. Docker maintains both Apache-2.0 actions. Dependabot tracks the
GitHub Actions ecosystem here. Review upgrades as full commit SHAs because
the actions execute on the runner and control the build.

- [setup-buildx-action](https://github.com/docker/setup-buildx-action/tree/594f3bf4285d9ea8dc53c9a0c9c4092420091003)
  v4.4.0 starts a local container builder. The job checks its selected name,
  driver, status, image reference and local image ID before building.
- [build-push-action](https://github.com/docker/build-push-action/tree/c3c9e263c25d99ce0380d002d59b67737d91b0dc)
  v7.4.0 builds the media image and loads it locally for the existing image
  checks. Publishing stays disabled. Only trusted main runs can export cache.

Concord Voice maintains the [BuildKit image](../../../infrastructure/docker/buildkit/README.md)
and [publishes it from protected main](../../../.github/workflows/publish-buildkit.yml)
after native checks. Upstream [BuildKit](https://github.com/moby/buildkit) is
Apache-2.0. Its bundled components retain their own licenses and corresponding
source obligations. The worker executes build steps, so the workflow fixes
the image to the reviewed OCI index digest. The tag `v0.35.1-concord.1`
and pinned digest resolved anonymously to the same index on December 15,
2026. Both native manifests and the full Linux amd64 image were readable
without registry credentials. The newer recipe requires a separate release
and consumer review before adoption.

## Acceptance criteria

- The native `build.yml` jobs target no Blacksmith runner or action. The
  separately pinned protected workflow remains unchanged until this commit is
  reachable from `main`.
- Coverage merge jobs download every configured shard and fail if any artifact is
  absent or empty.
- The warm Docker job validates the selected local BuildKit container before it
  builds, and keeps every existing runtime-image assertion.
- Untrusted PRs cannot populate the shared warm Docker cache.
- The cold production-compose job uses neither `cache-from` nor `cache-to`.
- The existing protected workflow pin remains unchanged in this change.

## Rollout

Merge the native workflow change, then make a separate protected-pin update to
the reachable `main` commit. Verify a new required PR run shows the GitHub
Ubuntu label and all coverage artifacts before retiring the old provider.
