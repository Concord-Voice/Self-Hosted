# Keep tracked npm lockfiles in recursive OSV scans

The pinned OSV Scanner walks this repository using ignore files. Git index membership alone does not make a lockfile discoverable. An exact scanner run reproduced missing tracked lockfiles. Add root-anchored exceptions for the omitted npm lockfiles and make the scanner's own inventory observable and testable for the scheduled and protected scan paths.

Keep the existing scanner version, recursive scan, advisory matching and publication boundaries. A read-only inventory check must handle a lockfile with no findings and fail on a missing tracked lockfile. A new candidate must be able to restore coverage even while the base revision still has the known omissions.

Verify the scanner using benign local lockfiles and no advisory service. Use exact CI evidence to verify the scheduled and protected paths after publication.
