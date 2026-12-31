# Minimatch advisory repair in CI tooling

GHSA-g3hv-75wg-m249 affects minimatch versions from 7.0.0 up to, but not including, 11.0.1, and is first fixed in 11.0.1. The 3.x line is outside the affected range. Self-Hosted CI found affected versions in the media-plane lint dependencies (`services/media-plane/package-lock.json`) and its license inventory tool (`.github/tools/license-checker/package-lock.json`). The media lockfile resolves minimatch 11.0.25 for ESLint and TypeScript-ESLint, inside the ranges they now declare.

The old CI license checker depends on `glob@7`, which reads minimatch's `_glob` matcher field. Forcing minimatch 11 under that old glob crashes the checker during a real production inventory. The locked tool therefore uses `license-checker-rseidelsohn@5.0.1` with tool-local overrides: minimatch `^11.0.26` and glob `^15.0.14` (glob 15.0.14 is the first version that clears GHSA-w4g8-mp59-hhc3; it also clears GHSA-ph72-6qx5-m2gq, GHSA-c2rc-mfgr-7g6v, GHSA-hp5p-9wvv-f553 and GHSA-3g3m-2fjr-6pw4), tar `8.2.2`, and node-gyp `^13.2.0`. node-gyp 13 moves undici off 6.29.2, which carries CVE-2026-133487 and has no patched 6.x release. The tree installs with `--ignore-scripts`, so node-gyp never runs. These overrides cross nine declared dependency ranges, recorded in the tool's `.override-range-baseline.json`; the linter must continue to expose any new consumer or range change.

The root workspace now resolves minimatch 11.0.25 within the ranges declared by ESLint 10.17.0, `@eslint/config-array` 0.23.7, and `@typescript-eslint/typescript-estree` 8.77.0. The two temporary scoped minimatch overrides and their three baseline rows have been removed.

The root workspace keeps the scoped `@microsoft/eslint-formatter-sarif` override to `$eslint`. The formatter declares `eslint@^8.9.0` and loads the host ESLint through `require.main.require('eslint')`. The override removes the unused nested ESLint 8 tree, which previously brought in four minimatch 3.1.5 copies and `glob@7`. The root baseline records the formatter’s exact resolution at ESLint 10.17.0.

The admin and media workspaces each retain their minimatch override as a version floor. Neither
needs a baseline row for it, because their consumers now declare minimatch 11.
Their lockfiles resolve ESLint 10.17.0. The media lockfile resolves TypeScript-ESLint 8.77.0 and
`@typescript/native` 7.1.2, with one `@typescript-eslint/typescript-estree` 8.77.0 entry. The admin
lockfile resolves TypeScript-ESLint 8.76.0 and `@typescript/native` 7.0.2, with four nested
`@typescript-eslint/typescript-estree` 8.76.0 entries. All five entries declare the optional peer
`npm:typescript@>=7.1.0-dev.20261009.1 || >=7.1.0-beta <7.1.0-dev`. The media compiler is inside
that range. The admin compiler is outside it. Verify peer compatibility in the admin workspace
when it moves to a supported compiler.
Before retiring either minimatch override, verify that workspace's dependency tree with the
override-range check, a frozen npm install, and workspace lint.

In an isolated install, the replacement checker returned byte-identical media production CSV to the old checker and matched its positive and negative allowlist outcomes. The CI workflow keeps the same license allowlist and still runs the NOTICE drift guard over each selected workspace. `scripts/update-notice-md.py` uses the same replacement binary for its installed-dependency inventory. Changes to the allowlist, private-package exclusion, CSV parsing, or NOTICE comparison require separate review; this dependency repair does not authorize weakening them.

The isolated media lint, typecheck and build checks passed, as did npm audit for both repaired trees. The complete native media test suite, admin inventory, NOTICE checks and OSV scan remain CI gates for the branch. Do not remove the overrides or their baseline rows until upstream parent ranges admit patched versions and those gates pass without the overrides.

This change also touches the pre-commit configuration to keep dependency pin checks attached to the shared package manifests. Its eight remote hook revisions are public Git commit IDs, all unchanged from the previous commit. Detect-secrets reported seven of those 40-character IDs as hex entropy when the file was staged. `.secrets.baseline` records exactly those seven hash-and-line findings as false positives, without excluding the file or detector. The eighth revision already passed the scanner. The revision guard still rejects tags, malformed hashes, missing frozen-version comments and unrecognized suffixes; its regression test reads the configured pattern.
