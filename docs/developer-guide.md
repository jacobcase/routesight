# RouteSight Developer Guide

Setup and workflow for building, testing, and contributing to RouteSight. End-user operator documentation lives in [`user-guide.md`](./user-guide.md).

## Prerequisites

- **Go 1.27+** (matching the `go` directive in `go/go.mod`)
- **Docker** (optional — required only for the local monitoring stack and containerized `live-smoke.sh` suite)

All build-time Go tools (`buf`, `protoc-gen-go`, `protoc-gen-go-grpc`, `golangci-lint`, `staticcheck`, `gofumpt`, `govulncheck`) are version-pinned in [`go/tools.mod`](../go/tools.mod) and invoked via `go tool -modfile=tools.mod`. You do **not** need to globally install `protoc`, `buf`, or linters.

## Common Commands

All commands below run from the `go/` directory:

```sh
cd go

# Build the routesight binary (outputs go/bin/routesight)
make build

# Run unit & integration tests with the race detector
make test

# Run the zero-allocation hot-path benchmark gate (wire, listeners, probes)
make test-zero-alloc

# Format with pinned gofumpt
make fmt

# Run vet, golangci-lint, staticcheck, and buf lint
make lint

# Run call-graph vulnerability scan
make vuln
```

## Regenerating Protobuf / gRPC Stubs

Generated Go protobuf files are committed under `go/internal/proto/v1/`, so contributors not editing `.proto` files do not need to regenerate them. After editing anything under `proto/`:

```sh
cd go
make proto-lint
make proto
```

## End-to-End & Container Smoke Testing

The Go test suite includes full-stack in-process E2E tests (`go/internal/e2e/`) covering 3-voter Raft failover, PKI/mTLS, PSK rotation, and real HTTP remote-write / VictoriaLogs ingestion:

```sh
cd go
go test -v -race -count=1 ./internal/e2e/...
```

To run the full Linux container smoke test (UID/capability drop via `setpriv`, on-wire IPv4/IPv6 probes, privileged port `< 1024` binding, and TLS 1.3 telemetry push into VictoriaMetrics & VictoriaLogs):

```sh
RUNTIME=docker ./deploy/compose/live-smoke.sh
```

## Spec-Driven Architecture & Parity Gates

RouteSight maintains strict code-to-spec parity enforced by tests in `go/internal/lint/` and CI:

- **Specs are the source of truth:**
  - [`docs/security-spec.md`](./security-spec.md) defines security boundaries, wire formats, crypto, authn/authz, egress controls, and supply-chain rules.
  - [`docs/design.md`](./design.md) defines user-visible behavior, package boundaries, CLI contracts, and observability schemas.
  - [`docs/decisions.md`](./decisions.md) records *why* long-lived choices were made (`D-NNNN`).
- **Automated parity tests (`go/internal/lint/`):**
  - Package import-graph confinement (`importgraph_test.go`)
  - Security AST rules & `govulncheck` allowlist expiry (`security_rules_test.go`)
  - Three-way sync across `dashboards/alerts/routesight.yaml`, `dashboards/CATALOG.md`, and `docs/runbook.md` (`runbook_test.go`)

When changing behavior, update the relevant spec, dashboard/catalog/runbook, and tests in the same pull request.

## Supply-Chain & CI Standards

CI (`.github/workflows/ci.yml`) runs on every pull request and push to `main`:

- Enforces `GOFLAGS=-mod=readonly`, `GOSUMDB=sum.golang.org`, and `GOPROXY=https://proxy.golang.org,direct`
- Rejects unpinned `@latest` tool installs in Makefiles and workflows
- Verifies `buf lint`, `go mod verify`, `go mod tidy -diff`, `make test-zero-alloc`, `go test -race ./...`, `go vet`, `golangci-lint`, `staticcheck`, `gofumpt`, and `govulncheck`

## Pull Requests

- Target the `main` branch.
- Use clear, scoped commits (Conventional Commits style preferred).
- Ensure `make test`, `make test-zero-alloc`, and `make lint` pass locally before opening a PR.
