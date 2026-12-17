# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go/go.mod go/go.sum ./go/
RUN cd go && go mod download
COPY go ./go
RUN cd go && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/routesight ./cmd/routesight

FROM alpine:3.21
RUN apk add --no-cache ca-certificates util-linux-misc \
    && addgroup -g 65532 -S routesight-cp \
    && adduser -u 65532 -S -G routesight-cp -H -s /sbin/nologin routesight-cp \
    && addgroup -g 65533 -S routesight-agent \
    && adduser -u 65533 -S -G routesight-agent -H -s /sbin/nologin routesight-agent \
    && mkdir -p /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
                /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chown routesight-cp:routesight-cp /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
    && chown routesight-agent:routesight-agent /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chmod 0700 /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
                  /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent

COPY --from=builder /out/routesight /usr/local/bin/routesight
ENTRYPOINT ["/usr/local/bin/routesight"]
