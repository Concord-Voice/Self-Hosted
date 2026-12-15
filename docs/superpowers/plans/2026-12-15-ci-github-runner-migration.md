# Public CI runner migration plan

**Design:** [2026-12-15-ci-github-runner-migration-design.md](../specs/2026-12-15-ci-github-runner-migration-design.md)

1. Move the public TypeScript, Go, warm Docker, and cache-cold compose jobs to
   `ubuntu-24.04`.
2. Increase TypeScript coverage to four shards and Go coverage to ten shards.
   Extend both merge jobs so a missing artifact fails the coverage producer.
3. Replace the warm remote builder with pinned official Buildx actions, a
   digest-pinned local BuildKit image, local admission, and main-only GHA cache
   writes.
4. Update the runner allowlist and scan-relevance tests, then validate workflow
   syntax, the selector contract, and the BuildKit admission parser.
5. After this branch reaches `main`, submit the protected workflow pin update
   as a follow-up and verify a fresh required PR run.
