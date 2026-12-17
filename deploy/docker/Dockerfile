# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go/go.mod go/go.sum ./go/
RUN cd go && go mod download
COPY go ./go
RUN cd go && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/routesight ./cmd/routesight

FROM alpine:3.21
RUN apk add --no-cache ca-certificates util-linux-misc \
    && addgroup -S routesight \
    && adduser -S -G routesight -H -s /sbin/nologin routesight-cp \
    && adduser -S -G routesight -H -s /sbin/nologin routesight-agent \
    && mkdir -p /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
                /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chown routesight-cp:routesight /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp \
    && chown routesight-agent:routesight /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent \
    && chmod 0700 /var/lib/routesight-cp /var/lib/routesight-agent

COPY --from=builder /out/routesight /usr/local/bin/routesight
ENTRYPOINT ["/usr/local/bin/routesight"]
