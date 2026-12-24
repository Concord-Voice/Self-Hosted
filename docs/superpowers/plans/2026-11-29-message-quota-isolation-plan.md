# Message quota isolation implementation plan

1. Add a paired successor migration with capacity, anonymous pool shards,
   author/server bindings, and dormant routing in the existing insert trigger.
   Implement operator-only staging, activation, and bounded capacity grants.
2. Add focused disposable-PostgreSQL migration tests for the design's
   accounting, routing, retries, rollback, concurrency, erasure, and guarded
   down invariants. Preserve 000208 tests in legacy mode.
3. Update the reservation operator guide, migration index, and prerelease
   changelog. Check links, generated docs, and migration rules.
4. Run focused tests against a disposable database, then build, vet, lint,
   migration checks, and the applicable hook/CI gates. Obtain independent
   migration and security review before publication.
5. Publish an upstream PR for review. Keep Hosted #4529 held until that fix is
   merged, imported, and activated for the intended protected principals.
