# syntax=docker.io/docker/dockerfile:1.7.1@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM docker.io/library/golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS buildkit-compile
ARG BUILDPLATFORM
ARG TARGETPLATFORM
ENV GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0
WORKDIR /src
RUN --network=none --mount=type=bind,source=source/buildkit,target=/src \
    test "$BUILDPLATFORM" = "$TARGETPLATFORM" \
    && test "$(go env GOVERSION)" = go1.26.11 \
    && revision=git:412cc86ad3c4252b82e929f9b1b1ad167376ded8 \
    && test "$(git rev-parse HEAD)" = "${revision#git:}" \
    && ldflags="-X github.com/moby/buildkit/version.Package=github.com/moby/buildkit -X github.com/moby/buildkit/version.Version=v0.35.1+concord.1 -X github.com/moby/buildkit/version.Revision=${revision#git:}" \
    && go build -p 2 -mod=vendor -trimpath -buildvcs=true -tags 'osusergo netgo static_build seccomp grpcnotrace' \
    -ldflags "$ldflags -extldflags '-static'" -o /out/buildkitd ./cmd/buildkitd \
    && go build -p 2 -mod=vendor -trimpath -buildvcs=true -tags grpcnotrace \
    -ldflags "$ldflags" -o /out/buildctl ./cmd/buildctl

FROM docker.io/library/golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS helpers-compile
ARG BUILDPLATFORM
ARG TARGETPLATFORM
ARG TARGETARCH
ENV GOTOOLCHAIN=local GOPROXY=off
RUN --network=none --mount=type=bind,source=apk,target=/lock \
    test "$BUILDPLATFORM" = "$TARGETPLATFORM" \
    && test "$(go env GOVERSION)" = go1.27.4 \
    && sh /lock/install-apks.sh build "$TARGETARCH" \
    && test "$(pkg-config --modversion libseccomp)" = 2.6.1

WORKDIR /src
RUN --network=none --mount=type=bind,source=source/runc,target=/src \
    CGO_ENABLED=1 go build -p 2 -mod=vendor -trimpath -buildvcs=true \
    -tags 'apparmor seccomp netgo cgo static_build osusergo' -ldflags '-extldflags -static' \
    -o /out/buildkit-runc .

RUN --network=none --mount=type=bind,source=source/cni,target=/src \
    set -eu; \
    for plugin in main/bridge main/loopback ipam/host-local meta/firewall; do \
        CGO_ENABLED=0 go build -p 2 -mod=vendor -trimpath -buildvcs=true \
            -ldflags '-extldflags -static -X github.com/containernetworking/plugins/pkg/utils/buildversion.BuildVersion=v1.9.1' \
            -o "/out/buildkit-cni-${plugin##*/}" "./plugins/$plugin"; \
    done

FROM docker.io/library/golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS rootlesskit-compile
ARG BUILDPLATFORM
ARG TARGETPLATFORM
ARG TARGETARCH
ENV GOTOOLCHAIN=local GOPROXY=off
RUN --network=none --mount=type=bind,source=apk,target=/lock \
    test "$BUILDPLATFORM" = "$TARGETPLATFORM" \
    && test "$(go env GOVERSION)" = go1.27.4 \
    && sh /lock/install-apks.sh build "$TARGETARCH" \
    && test "$(pkg-config --modversion libseccomp)" = 2.6.1
WORKDIR /src
COPY source/rootlesskit/ ./
# Upstream RootlessKit does not vendor modules. Only the locked module
# download step uses the network. The compiler consumes the verified vendor tree.
RUN sha256sum go.mod go.sum >/tmp/modules.sha256 \
    && GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org go mod vendor \
    && sha256sum -c /tmp/modules.sha256 \
    && rm /tmp/modules.sha256
RUN --network=none CGO_ENABLED=0 go build -p 2 -mod=vendor -trimpath -buildvcs=true \
    -o /out/rootlesskit ./cmd/rootlesskit

FROM scratch AS binaries
COPY --from=buildkit-compile /out/ /out/
COPY --from=helpers-compile /out/ /out/

FROM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS buildkit
ARG TARGETARCH
RUN --network=none --mount=type=bind,source=apk,target=/lock \
    sh /lock/install-apks.sh buildkit "$TARGETARCH" \
    && ln -s fusermount3 /usr/bin/fusermount \
    && mkdir -p /etc/cdi /var/run/cdi /etc/buildkit/cdi
COPY --from=binaries /out/ /usr/bin/
COPY --chmod=0755 source/buildkit/examples/buildctl-daemonless/buildctl-daemonless.sh source/buildkit/hack/buildkitd-entrypoint source/buildkit/hack/with-cgroupfs-remount /usr/bin/
COPY locks/ /usr/share/doc/concord-buildkit/locks/
COPY notices/ /usr/share/doc/concord-buildkit/notices/
ENV BUILDKIT_SETUP_CGROUPV2_ROOT=1
VOLUME /var/lib/buildkit
# This image is the rootful Buildx docker-container driver. The managed
# deployment consumes the separate rootless target below.
USER 0:0
ENTRYPOINT ["/usr/bin/buildkitd-entrypoint"]

FROM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS rootless
ARG TARGETARCH
RUN --network=none --mount=type=bind,source=apk,target=/lock \
    sh /lock/install-apks.sh rootless "$TARGETARCH" \
    && adduser -D -u 1000 user \
    && mkdir -p /run/user/1000 /home/user/.local/tmp /home/user/.local/share/buildkit \
    && chown -R user /run/user/1000 /home/user \
    && printf '%s\n' user:100000:65536 > /etc/subuid \
    && cp /etc/subuid /etc/subgid
COPY --from=binaries /out/ /usr/bin/
COPY --from=rootlesskit-compile /out/rootlesskit /usr/bin/
COPY --chmod=0755 source/buildkit/examples/buildctl-daemonless/buildctl-daemonless.sh /usr/bin/
COPY locks/ /usr/share/doc/concord-buildkit/locks/
COPY notices/ /usr/share/doc/concord-buildkit/notices/
USER 1000:1000
ENV HOME=/home/user \
    USER=user \
    XDG_RUNTIME_DIR=/run/user/1000 \
    TMPDIR=/home/user/.local/tmp \
    BUILDKIT_HOST=unix:///run/user/1000/buildkit/buildkitd.sock
VOLUME /home/user/.local/share/buildkit
ENTRYPOINT ["rootlesskit", "buildkitd"]
