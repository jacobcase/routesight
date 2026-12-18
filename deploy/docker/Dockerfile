# syntax=docker/dockerfile:1

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
ARG VERSION=dev
ARG REVISION=unknown
WORKDIR /src
COPY go/go.mod go/go.sum ./go/
RUN cd go && go mod download
COPY go ./go
RUN cd go && CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/jacobcase/routesight/go/internal/cp.VersionString=${VERSION} -X github.com/jacobcase/routesight/go/internal/cp.GitCommit=${REVISION} -X github.com/jacobcase/routesight/go/internal/agent.VersionString=${VERSION} -X github.com/jacobcase/routesight/go/internal/agent.GitCommit=${REVISION}" \
    -o /out/routesight ./cmd/routesight

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates setpriv \
    && (getent group 65532 >/dev/null || addgroup -g 65532 -S routesight-cp) \
    && adduser -u 65532 -S -G "$(getent group 65532 | cut -d: -f1)" -H -s /sbin/nologin routesight-cp \
    && (getent group 65533 >/dev/null || addgroup -g 65533 -S routesight-agent) \
    && adduser -u 65533 -S -G "$(getent group 65533 | cut -d: -f1)" -H -s /sbin/nologin routesight-agent \
    && mkdir -p /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
                /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chown 65532:65532 /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
    && chown 65533:65533 /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chmod 0700 /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
                  /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent

COPY --from=builder /out/routesight /usr/local/bin/routesight
ENTRYPOINT ["/usr/local/bin/routesight"]
