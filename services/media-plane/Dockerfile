# Build stage
FROM ghcr.io/concord-voice/node-buildtools:26-alpine-2026-12-22@sha256:e86013e7ee2dfa9f99f0fb7165138de5a4cbf6f9a71f2c9f1e5c16aebc84a809 AS builder

WORKDIR /app

# stubs/ must precede npm ci — package.json overrides node-domexception → ./stubs/node-domexception
COPY package*.json ./
COPY stubs ./stubs
# Compile the worker from the source in the locked npm package. mediasoup's
# installer would otherwise first try a prebuilt binary that no lockfile hash
# covers. The build tools it fetches with pip are not locked either.
ENV MEDIASOUP_SKIP_WORKER_PREBUILT_DOWNLOAD=true
RUN npm ci

# Copy source code
COPY . .

# Build TypeScript
RUN npm run build

# Drop dev deps after build, then verify the `file:` override symlink survived prune.
# Defense against future npm versions changing prune semantics in a way that
# would silently break the node-domexception override (per #1083 → #1097).
# worker/prebuild exists only if mediasoup's installer tried its download.
RUN npm prune --omit=dev \
 && test -L node_modules/node-domexception \
 && test -d node_modules/node-domexception/ \
 && npm ls node-domexception \
 && test ! -e node_modules/mediasoup/worker/prebuild

# Production stage — NO compilation toolchain.
# mediasoup-worker (native ELF) was compiled in the builder stage above.
# node_modules carries the worker binary + pruned prod deps + the node-domexception override symlink.
# stubs/ must persist at runtime — fetch-blob resolves the symlink at require time.
# See [internal]rules/media-plane.md "Docker Build Context Invariant" for the discipline.
# Pin the runtime independently so deploy rebuilds cannot reuse a stale floating Node base.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33

LABEL org.opencontainers.image.source="https://github.com/Concord-Voice/Self-Hosted"
LABEL org.opencontainers.image.description="Concord Voice media-plane (mediasoup SFU)"
LABEL org.opencontainers.image.licenses="LicenseRef-CVSL-1.1"
LABEL org.concord.redis-credential-modes="legacy,managed"

WORKDIR /app

COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/stubs ./stubs
COPY --from=builder /app/package*.json ./

# The runtime only runs `node dist/index.js`. Drop the base image's bundled
# npm/npx/corepack: unused here, and their vendored deps carry fixable HIGH
# CVEs that container-image-scan.yml fails on.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

# zlib: CVE-2026-4738 is fixed in 1.4-r0. The pinned base already has it; the
# upgrade keeps the floor if a later pin does not.
# busybox, ssl_client: CVE-2026-140044 is fixed in 1.37.0-r32. OpenSSL
# (libcrypto3, libssl3): CVE-2026-107494 and CVE-2026-124709 are fixed in 3.5.10-r0.
# Same upgrade as the control-plane runtime stage.
RUN apk --no-cache upgrade zlib busybox ssl_client libcrypto3 libssl3

# As PID 1, Node ignores a SIGTERM that arrives before its handler exists. Docker
# then kills it after the grace period. tini forwards the signal instead.
RUN apk --no-cache add tini

# Run as non-root user. UID/GID 10007 is fixed and differs from control-plane
# (10006) so the managed Redis controller can tell the two apart by peer UID.
RUN addgroup -S -g 10007 appuser && adduser -S -u 10007 -G appuser appuser
RUN chown -R appuser:appuser /app

# GID 10001 is reserved for the host security-event bind mounts. Keep any
# image-local inode from inheriting that runtime supplementary identity.
RUN matches="$(find / -xdev -group 10001 -print -quit)" && test -z "$matches"

USER appuser

# Expose ports
EXPOSE 3000
EXPOSE 40000-49999/udp

# Run the application
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "dist/index.js"]
