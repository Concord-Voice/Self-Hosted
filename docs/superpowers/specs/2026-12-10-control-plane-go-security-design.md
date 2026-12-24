# Control-plane Go security update

Build the control plane and its companion binaries with Go 1.27.5. Use golang.org/x/net v0.64.0 for the networking fixes and the golang.org/x/crypto version required by that module. Keep the four service builders on the existing Alpine 3.25 line using the official multi-platform image digest.

Acceptance requires the module, running compiler and four service builders to agree. The control-plane vulnerability scan must clear GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052. The backfill timeout and retry tests must still pass with an isolated PostgreSQL instance.
