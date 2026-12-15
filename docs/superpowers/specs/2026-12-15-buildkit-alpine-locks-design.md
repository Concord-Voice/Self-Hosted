# Restore native BuildKit validation

The [native validation run](https://github.com/Concord-Voice/Self-Hosted/actions/runs/49480611695)
failed before building either architecture. Fourteen out of 138 distinct
Alpine package URLs in the locked build and runtime sets returned HTTP 404.

Keep Alpine 3.24 and the current base images. Refresh the affected families
together on both architectures, including the matching XZ package where
an earlier download still works. The two platforms need the same source
inventory. Preserve APK signature verification, offline installation and
exact inventory checks.

| Source | New Alpine version | Uses |
| --- | --- | --- |
| libseccomp | 2.6.2-r0 | Static runc build and compile assertions |
| OpenSSL | 3.5.10-r0 | CLI and runtime libraries |
| XZ | 5.8.5-r0 | Runtime tool and library |

The candidate has its own revision, `v0.35.1+concord.2`, with OCI tag
`v0.35.1-concord.2` if published. The bootstrap image and all consumers
remain on their current digests. A future publication requires a separate
protected-main dispatch and release decision.
