# Control-plane Go security update plan

1. Update the Go directive and x/net, tidy the module and inspect the resulting dependency graph.
2. Resolve the official Go 1.27.5 Alpine 3.24 image index. Pin it in the four control-plane builders and align the in-image version assertion and development instructions.
3. Verify module checksums, run the toolchain guard and its tests, build and vet the module, then run govulncheck. Repeat the backfill package tests with the race detector and an isolated database.
4. Review the patch and verify the pull request checks before merging.
