# Verify the BuildKit package refresh

[Scope and versions](../specs/2026-12-15-buildkit-alpine-locks-design.md)

1. Check the Alpine 3.24 indexes for both platforms. Verify each replacement
   package and record its SHA-256 and exact installed version.
2. Update the corresponding source inventory, aports commits and artifact
   digests. Verify the upstream tarballs against the SHA-512 values in the
   matching APKBUILDs.
3. Check all four installed inventories and the static build inputs against
   the source lock. Keep the compiled, source and publication revisions in sync.
4. Review the native amd64 and arm64 PR results. Keep image publication and
   consumer adoption separate. Once the repair reaches main, bring it into
   the runner migration branch and verify both native jobs there.
