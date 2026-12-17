# routesight

A Go-based network reliability tester for internal and WAN networks at any scale — from a handful of hosts on a single LAN to a globally distributed mesh. routesight runs as a mesh of agents that probe each other (and external targets) over ICMP, UDP, and TCP, push high-resolution metrics to VictoriaMetrics, and forward structured event logs to VictoriaLogs. It captures the things off-the-shelf monitoring misses: per-direction one-way delay, jitter, asymmetric loss, path changes, and PMTU shifts.

See [docs/design.md](./docs/design.md) for the design, [docs/security-spec.md](./docs/security-spec.md) for the security specification, [docs/decisions.md](./docs/decisions.md) for the decision log, [docs/checks.md](./docs/checks.md) for test/lint/CI checks, [docs/user-guide.md](./docs/user-guide.md) for the operator guide, and [docs/release-qualification.md](./docs/release-qualification.md) for v1 release gates.

## Repo layout

- `go/` — Go service (single `routesight` binary; agent and control-plane modes)
- `proto/` — protobuf / gRPC definitions shared between the Go service and the future UI
- `ui/` — web UI (placeholder; v1 ships without it)
- `deploy/{systemd,docker,compose}/` — committed reference deployment artifacts
- `docs/` — design specs, security spec, decision log, checks, operator guide, and release-qualification checklist

## Building

```
cd go
go build ./...        # build the routesight binary
go test -race ./...   # run unit tests
```

The `go/` Makefile wraps these as `make build` / `make test` / `make lint` / `make fmt`.

Build-time Go tools (`golangci-lint`, `staticcheck`, `govulncheck`, `buf`, `protoc-gen-go`, `protoc-gen-go-grpc`, etc.) are version-pinned in `go/tools.mod` (never installed via `@latest`; see [docs/security-spec.md](./docs/security-spec.md) §Build and supply chain) and invoked via `go tool -modfile=tools.mod` through `go/Makefile`.

## Regenerating gRPC stubs

The committed `go/internal/proto/v1/` tree means contributors only doing build-only work do **not** need `protoc` or `buf` installed. To regenerate after editing anything in `proto/`:

```
cd go && make proto
```

`make proto` runs the pinned generator tools from `go/tools.mod`.

## Contributing

Setup steps for a fresh checkout — toolchain prereqs, Claude Code plugin
configuration, and GPG key bootstrap — live in
[docs/developer-guide.md](./docs/developer-guide.md).

## Status

Pre-alpha. Phase 0 scaffolding in progress.
