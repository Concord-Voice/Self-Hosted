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
