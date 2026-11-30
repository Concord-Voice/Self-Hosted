# MinIO compiler and OpenTelemetry refresh

Hosted issues [#3716](https://github.com/Concord-Voice/Hosted/issues/3716) and [#4123](https://github.com/Concord-Voice/Hosted/issues/4123) require a published, verified replacement before East can change its MinIO consumer pin. The unpublished `c7d942fa5280` candidate fixes the original compiler findings. Its linked `net/http` and OpenTelemetry trace code still match two later advisories. [Go advisory](https://pkg.go.dev/vuln/GO-2026-6859) · [OpenTelemetry advisory](https://github.com/open-telemetry/opentelemetry-go/security/advisories/GHSA-q7gw-24fr-5p69)

## Source contract

- Start from the verified MinIO upstream release commit `9e49d5e7a648f00e26f2246f4dc28e6b07f8c84a` and the locked `c7d942fa5280` manifest patch. Advance to Go `1.26.11` and align existing OpenTelemetry `otel`, `otel/trace`, `otel/metric`, `otel/sdk`, and `otel/sdk/metric` modules at `v1.47.0`. Review changes selected transitively and keep existing remediation floors.
- The Go build and both binary inspection jobs use the official `golang:1.26.11-bookworm` index pinned at `sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52`. Verify the locally installed compiler with toolchain auto-selection disabled. Verify linked versions separately from the source module graph.
- Change only MinIO's upstream `go.mod` and `go.sum`. Recompute the cumulative patch, tree, commit, tag and archive hashes. Use the existing source-first promotion and immutable tag contract. Keep the existing runtime base and BuildKit release contract. The independent BuildKit update remains in [Self-Hosted #465](https://github.com/Concord-Voice/Self-Hosted/pull/465).
- Keep `c7d942fa5280` source and evidence reproducible at its recorded Git revision. The documentation must identify which evidence applies to the current recipe and which applies to earlier releases. Existing release approvals and digest-bound dispositions keep their original scope.

## Acceptance

1. Two pristine replays yield the same upstream-relative manifest changes, tree, single-parent commit and Linux source archive. The checked-in publisher asserts the new identities.
2. The publisher contract accepts the exact fixed compiler and linked modules. It rejects the stale compiler or OpenTelemetry trace dependency, altered source identities and replacements. Run the base-image and workflow validators.
3. Build Linux amd64 and arm64 artifacts without registry writes. Record the measured platform and build information. Run available native S3 and shutdown checks, and scan both binaries. Record the separation between native and emulated execution and between binary and full-image findings.
4. Before publication, obtain Security and deployment review for the final integrated recipe and legal approval for its exact new release identity. Use the protected publisher’s native amd64 and arm64 checks and read back the runtime/source digest pair. Consumer promotion requires the fresh scans, digest-bound dispositions and cloned-storage rehearsal in the release runbook.
5. Import the canonical recipe through the Hosted mirror. Coordinate the Hosted-only test fixtures with the imported patch and compiler identities. The consumer pin is a separate change after publication and acceptance.
