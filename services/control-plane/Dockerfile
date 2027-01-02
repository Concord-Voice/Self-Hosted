# Admin Portal build stage. The base is the reviewed node:26-alpine multi-platform
# index; the named admin_ui context keeps the primary Go context narrow.
# The `node:26-alpine` tag component is load-bearing, not decorative: a bare
# `FROM node@sha256:` gives Dependabot no variant to anchor on, so it resolves
# the default tag (`node:latest`, currently Debian-based `node:26`). PR #2800
# did exactly that -- swapping this stage to a 443 MB Debian image with nothing
# in the diff to show it. Keep tag+digest together on every bump.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS admin-ui-builder

WORKDIR /src
COPY --from=admin_ui package.json package-lock.json ./
# Cache mounts (here and in the Go stage) persist on the builder between builds
# and never enter a layer. A fresh builder starts them empty, so the cache-cold
# CI job (ADR-0006/0016) still downloads and compiles everything.
RUN --mount=type=cache,target=/root/.npm \
    npm ci --ignore-scripts
COPY --from=admin_ui . .
RUN npm run build && npm run build:recovery && test -f dist/index.html && test -f dist-recovery/index.html

# Go build stage
# Pin the patch tag and reviewed digest to go.mod's `toolchain` directive
# (or its `go` directive when no toolchain is declared). The builder supplies
# the shipped stdlib directly, without a GOTOOLCHAIN build-time download.
# The `go` directive separately controls the module's compatibility defaults.
# scripts/check-go-toolchain.py enforces alignment with Dockerfile.ops-agent.
FROM golang:1.27.5-alpine3.25@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git

# Copy go mod files
COPY go.mod go.sum ./
# Dockerfile.ops-agent mounts the same two cache targets, so builds of either
# image on one builder share compiled packages.
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# Copy source code
COPY . .

# Build the application and tools in one invocation so shared packages compile
# once. No -a: Go's build cache keys on CGO_ENABLED, so forcing a full rebuild
# buys nothing. -trimpath and -s -w match Dockerfile.ops-agent.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ \
      ./cmd/server ./cmd/migrate-media ./cmd/mfa-rekey ./cmd/issue-codes

# Final stage. Tracks the supported Alpine line -- 3.21 reaches EOL 2026-11-01.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

LABEL org.opencontainers.image.source="https://github.com/Concord-Voice/Self-Hosted"
LABEL org.opencontainers.image.description="Concord Voice control-plane service"
LABEL org.opencontainers.image.licenses="LicenseRef-CVSL-1.1"
LABEL org.concord.redis-credential-modes="legacy,managed"

# zlib: CVE-2026-4738 is fixed in 1.4-r0, which the pinned base predates.
# busybox, ssl_client: CVE-2026-140044 is fixed in 1.37.0-r32. OpenSSL
# (libcrypto3, libssl3): CVE-2026-107494 and CVE-2026-124709 are fixed in 3.5.10-r0.
RUN apk --no-cache upgrade zlib busybox ssl_client libcrypto3 libssl3 \
    && apk --no-cache add ca-certificates \
    && addgroup -S -g 10006 appuser && adduser -S -u 10006 -G appuser appuser

# Run as non-root user. UID/GID 10006 is fixed and differs from media-plane
# (10007) so the managed Redis controller can tell the two apart by peer UID.
WORKDIR /home/appuser

# Copy binaries from builder
COPY --from=builder /out/server ./main
COPY --from=builder /out/migrate-media /out/mfa-rekey /out/issue-codes ./

# Copy migrations
COPY --from=builder /app/migrations ./migrations

# The runtime serves these files through the injected admin fs.FS. Node and npm
# remain confined to admin-ui-builder and are absent from this Alpine stage.
COPY --chown=appuser:appuser --from=admin-ui-builder /src/dist ./admin-ui
# The runtime serves these files through the injected recovery fs.FS.
COPY --chown=appuser:appuser --from=admin-ui-builder /src/dist-recovery ./recovery-ui

# GID 10001 is reserved for the host security-event bind mounts, and GID 10002
# for host secret files under /opt/concord/etc (apple_signin.p8). Keep any
# image-local inode from inheriting either runtime supplementary identity.
RUN matches="$(find / -xdev \( -group 10001 -o -group 10002 \) -print -quit)" && test -z "$matches"

USER appuser

# Expose port
EXPOSE 8080

# Run the binary
CMD ["./main"]
