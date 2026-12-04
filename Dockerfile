FROM golang:1.27.4-alpine AS builder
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

FROM alpine:3.21
# tini is PID 1 (see ENTRYPOINT): it reaps orphaned healthcheck processes,
# which teploy-dash itself never does.
RUN apk add --no-cache ca-certificates tzdata wget tini git rsync openssh-client

# Bootstrap pins captured from GitHub's v0.1.56 release asset metadata.
# A different release requires an independently approved digest build arg.
ARG TARGETARCH
ARG TEPLOY_VERSION=v0.1.56
ARG TEPLOY_SHA256
RUN set -eu; \
    arch="${TARGETARCH:-amd64}"; \
    case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac; \
    digest="${TEPLOY_SHA256:-}"; \
    if [ -z "$digest" ]; then \
        case "${TEPLOY_VERSION}:$arch" in \
            v0.1.56:amd64) digest=7d3c514c7a42a7223479ff9aedbe7fe2eac202af9f108573ee3d77c2106e642c ;; \
            v0.1.56:arm64) digest=41e858d00107e191f3328240f84984be0e3101374e16c0239abf1e3583a16155 ;; \
            *) echo "TEPLOY_SHA256 is required for this release" >&2; exit 1 ;; \
        esac; \
    fi; \
    echo "$digest" | grep -Eq '^[0-9a-f]{64}$'; \
    archive="teploy_linux_${arch}.tar.gz"; \
    wget -qO "/tmp/$archive" "https://github.com/useteploy/teploy-cli/releases/download/${TEPLOY_VERSION}/$archive"; \
    printf '%s  %s\n' "$digest" "/tmp/$archive" | sha256sum -c -; \
    tar xzf "/tmp/$archive" -C /usr/local/bin teploy; \
    chmod +x /usr/local/bin/teploy; \
    rm -f "/tmp/$archive"; \
    teploy version

COPY --from=builder /teploy-dash /usr/local/bin/teploy-dash

# How `teploy server siblings` recognizes this container, and how Dash proves which
# server hosts it.
LABEL dev.teploy.product="dash"

EXPOSE 3456
VOLUME ["/var/teploy-dash"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -T 2 --spider http://localhost:3456/api/health || exit 1

ENTRYPOINT ["/sbin/tini", "--", "teploy-dash"]
