FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder
# Build identity (A64): source-built images report the same version/commit/
# date metadata goreleaser injects, so incident reports from a source build
# don't masquerade as a clean release ("dev"). CI passes the checked-out
# revision; a local build stays visibly "dev".
ARG VERSION=dev
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
RUN apk add --no-cache git ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${VCS_REF} -X main.date=${BUILD_DATE}" \
        -o /teploy-dash \
        ./cmd/teploy-dash

# Local builds may override this stage with a named archive context.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS teploy-input

# runtime-base is the whole OS package set the image ships: the digest-pinned
# Alpine (audit B-1: 3.21 is past its support window; bump the tag and digest
# together), upgraded so fixes published after the digest was cut are in,
# plus what Dash and its delegated CLI calls need. It is a named stage so CI
# builds exactly this and scans it (the image-scan job): the later stages
# only add binaries from pinned, digest-verified archives.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime-base
# tini is PID 1 (see ENTRYPOINT): it reaps orphaned healthcheck processes,
# which teploy-dash itself never does.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata wget tini git rsync openssh-client

FROM runtime-base
# Supply a signed strict-capable release pin, or a locally built archive via
# the teploy-input build context with its independently verified digest.
ARG TARGETARCH
ARG TEPLOY_VERSION
ARG TEPLOY_SHA256
RUN --mount=type=bind,from=teploy-input,target=/teploy-input set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac; \
    digest="${TEPLOY_SHA256:?provide the approved CLI archive digest}"; \
    echo "$digest" | grep -Eq '^[0-9a-f]{64}$'; \
    archive="/tmp/teploy_linux_${arch}.tar.gz"; \
    if [ -f /teploy-input/teploy.tar.gz ]; then \
        cp /teploy-input/teploy.tar.gz "$archive"; \
    else \
        version="${TEPLOY_VERSION:?provide the signed strict CLI release tag}"; \
        wget -qO "$archive" "https://github.com/useteploy/teploy-cli/releases/download/$version/${archive##*/}"; \
    fi; \
    printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -; \
    tar xzf "$archive" -C /usr/local/bin teploy; \
    chmod +x /usr/local/bin/teploy; \
    rm -f "$archive"; \
    probe="$(TEPLOY_SSH_STRICT=1 /usr/local/bin/teploy version --ssh-strict)"; \
    if [ "$probe" != teploy-ssh-strict-v1 ]; then \
        echo "The pinned teploy CLI does not support TEPLOY_SSH_STRICT=1" >&2; exit 1; \
    fi

COPY --from=builder /teploy-dash /usr/local/bin/teploy-dash

# How `teploy server siblings` recognizes this container, and how Dash proves which
# server hosts it.
LABEL dev.teploy.product="dash"

EXPOSE 3456
VOLUME ["/var/teploy-dash"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -T 2 --spider http://localhost:3456/api/health || exit 1

ENTRYPOINT ["/sbin/tini", "--", "teploy-dash"]
