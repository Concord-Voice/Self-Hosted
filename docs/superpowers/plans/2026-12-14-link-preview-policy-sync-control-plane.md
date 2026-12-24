# Control-plane implementation plan for independent link-preview sync

2026-12-14 · Ad hoc · [Design and protocol](../specs/2026-12-14-link-preview-policy-sync-design.md)

Paths below start at `services/control-plane/` unless specified. Use disposable isolated PostgreSQL and Redis services. No production requests, shared test databases or private Go caches. Implementation starts after design approval.

## 1. Storage — migration specialist

- [ ] Recheck the migration tip and reserve the next free number. Add paired `create_link_preview_policies` files using the design's schema. Update `migrations/README.md` and applicable migration inventory.
- [ ] Exercise up, down and up on disposable data. Check an empty initial table, primary key, cascade on account deletion, version constraints and runtime read/write access after migrations 000229 and 000230. Verify ordinary users cannot select another account through the API.

## 2. Contract fixture — test writer

- [ ] Extend the existing encrypted-record harness in `internal/users`. Create a policy, submit a v0.4.3-shaped general preferences PUT and compare policy ciphertext, version and timestamp byte-for-byte. Verify the general version advances independently. Check GET absence, first insert, valid update and a version-only owner event after commit.
- [ ] Test omitted and invalid versions, wrong account scope, stale epoch, invalid base64, the maximum valid ciphertext, the new ceiling and one character over it. Preserve existing encrypted-record limits. Use the actual router for body-size and rate-limit tests.
- [ ] Exercise two creators, general write versus import, stale update and password rotation versus creation in both orders. Assert the losing transaction never emits a successful event. Keep all ciphertext synthetic.

## 3. API and persistence — backend developer

- [ ] Follow `internal/users/presence_overrides.go` for conditional saves and `internal/users/handlers.go` for encrypted row reads and credential serialization. Implement the paired version checks under the user lock and validate explicit field presence. Keep unrelated encrypted writers unchanged.
- [ ] Wire authenticated routes and per-user throttles in `internal/api/router.go`. Register the owner-only notification where required. Implement the capability in `internal/servercapabilities` only together with the completed password flow. Update route and schema checks.
- [ ] Extend `changePasswordSyncDomains`, validation, transactional rotation, error mapping and response versions. Keep the policy lock after presence. Protect both omitted-domain legacy request forms. Preserve the existing version-only marker and terminal session handling. Confirm whether key-loss paths clear other encrypted domains and apply the same lifecycle where applicable.

## 4. Rotation proof and release — test writer, docs writer and orchestrator

- [ ] Extend `internal/users/sync_domains_test.go` and `key_rotation_sync_domains_test.go` for absence, preserve, rotate, malformed data, mismatched versions and full rollback. Verify legacy requests pass without a policy and receive the upgrade conflict with one. Verify no intermediate rotation broadcast. Check maximum ciphertext via both PUT and password change.
- [ ] Update repository-root `docs/api/openapi.yaml`, capabilities and encrypted recovery documentation. Describe the release order, password client requirement and rollback restrictions. Check generated references and migration counts.
- [ ] Run focused Go tests with the race detector against isolated services, migration and API checks, then the configured project gates. Record independent migration, authorization, security, correctness, documentation and scope review evidence as required. Confirm the client and server agree on payloads, limits and status codes.
- [ ] Verify the server release separately before enabling dependent clients. Any Hosted import, deployment and live acceptance require separate evidence. Keep the stored record and password protection intact during rollback.
