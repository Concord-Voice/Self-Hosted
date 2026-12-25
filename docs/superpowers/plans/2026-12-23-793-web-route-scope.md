# Web client route scope implementation plan (Issue #793, PR 1 of 5)

1. Let `newAdminRoutesRouter` take config changes, so a second test can reuse the production-router fixture. Write the route table and both tests in `internal/api/web_origin_scope_test.go` and see them fail to compile.
2. Add `Config.WebClientOrigins`, `internal/api/web_origin_scope.go` and one mount line before CORS in `router.go`. Both tests pass.
3. Break the code on purpose and see a test fail each time: no mount, mount after CORS, a refused group listed, a service entry removed, unlisted treated as allowed, a new group without a row, an optional group off in the fixture, preflights refused, origins compared by prefix, the raw path judged or logged, no `Cache-Control`, no security event.
4. Add the trust boundary to `docs/threat-model.md` and the rule for new route groups to `.claude/rules/domains/backend.md`.
5. Run `go test -race` on the control plane with an isolated `DATABASE_URL` and `REDIS_URL`, then golangci-lint and `scripts/api/check-openapi-coverage.sh`.

`docs/api/openapi.yaml` and `CHANGELOG.md` do not change. No deployment can return the new refusal until PR 2 adds the setting.
