# RouteSight

> **Pre-v1 Status (`0.x`):** RouteSight is under active pre-v1 development. The full v1 feature set, HA control plane, security model, observability stack, and end-to-end tests are implemented and passing, but configuration schemas, wire formats, protobuf APIs, and CLI flags may still undergo breaking changes prior to `v1.0.0`.

**RouteSight** is a Go-based network reliability monitoring platform for internal, cloud, and WAN networks — from a handful of hosts on a LAN to a distributed full-mesh fleet.

A single `routesight` binary runs in three roles: **Control Plane** (1- or 3-voter Raft cluster), **Agent** (mesh prober and responder), and **CLI** (cluster administration plus standalone ad-hoc probes for incident response). Agents push metrics directly to **VictoriaMetrics** (Prometheus remote-write) and structured diagnostic events to **VictoriaLogs**, backed by pre-built **Grafana** dashboards and alerting rules.

---

## Architecture

```mermaid
flowchart LR
    CLI["routesight CLI<br/>(mTLS / Unix socket)"] -->|Apply / Inspect / PSK| CP["Control Plane<br/>(1 or 3-voter Raft + bbolt)"]
    CP -->|Long-poll signed bundles<br/>mTLS + HKDF pair keys| A1["Agent A<br/>(Prober + Listeners)"]
    CP -->|Long-poll signed bundles| A2["Agent B<br/>(Prober + Listeners)"]
    A1 <-->|"ICMP / UDP Two-Way (HMAC) /<br/>TCP+TLS / Path / PMTUD"| A2
    A1 -->|Prometheus remote-write| VM["VictoriaMetrics"]
    A2 -->|Prometheus remote-write| VM
    CP -->|Prometheus remote-write| VM
    A1 -->|JSON-lines events| VL["VictoriaLogs"]
    A2 -->|JSON-lines events| VL
    CP -->|Audit & events| VL
    VM --> GF["Grafana<br/>(4 Dashboards + 24 Alerts)"]
    VL --> GF
```

## Key Capabilities

- **Five probe types in one binary:**
  - **ICMP Echo** (IPv4 & IPv6, masked `Echo.ID` demux, kernel timestamping)
  - **UDP Two-Way** (authenticated wire HMAC-SHA256, sequence/replay defense, directional one-way delay & IPDV jitter, loss attribution)
  - **TCP / TLS** (connect latency, TLS handshake, optional authenticated app-ping, socket retransmit counters)
  - **Path Analysis** (ECMP-aware traceroute / hop change detection)
  - **PMTUD Sweep** (binary-search path MTU discovery)
- **Cross-probe diagnostic triggers:** Automatically fire rate-limited path traces or PMTUD sweeps when steady-state ICMP/UDP/TCP loss or latency degrades.
- **Zero-allocation hot paths:** Steady-state ICMP/UDP probe and listener loops are gated at `0 allocs/op` in CI (`make test-zero-alloc`).
- **HA Control Plane:** 1- or 3-voter `hashicorp/raft` consensus over `bbolt`, encrypted PSK storage (AES-256-GCM), immutable hash-chained audit logs, safe-mode recovery, and named inventory sources for GitOps + dynamic fleet registration.
- **Defense-in-depth security:** Mutual TLS 1.3 everywhere, per-pair HKDF-derived wire HMAC keys with zero-downtime rotation, fail-closed egress denylists (`@private`, `@link_local`, `@metadata`, etc.), privilege dropping (`CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` + `no_new_privs`), and pinned supply-chain tooling.
- **Batteries-included observability:** 4 pre-provisioned Grafana dashboards (`Mesh Overview`, `Fault Localization`, `Chain Visibility`, `Control Plane & Fleet Rollout`), 24 `vmalert` rules with planned-restart grace masking and `vmui` deep links, reference Alertmanager routing, and a 1-to-1 operator runbook.

---

## Quickstart

### Prerequisites

- **Go 1.27+** (matching [`go/go.mod`](./go/go.mod))
- Optional: Docker (or Apple `container` on macOS) for the local VictoriaMetrics / VictoriaLogs / Grafana stack

### Container image (GHCR)

Multi-arch (`linux/amd64`, `linux/arm64`) signed container images are published to GitHub Container Registry on tagged releases:

```sh
docker pull ghcr.io/jacobcase/routesight:v0.1.0-alpha.1
```

### Build from source

```sh
cd go
make build          # produces go/bin/routesight
make test           # runs unit & integration tests with -race
make test-zero-alloc
```

### Run standalone ad-hoc probes (no control plane required)

The `routesight` binary works out of the box as a standalone network debugging tool on any host:

```sh
# ICMP echo
./go/bin/routesight probe icmp 1.1.1.1

# Path analysis (traceroute)
./go/bin/routesight probe path 1.1.1.1

# Bare TCP connect check
./go/bin/routesight probe tcp example.com:443 --bare

# Ad-hoc UDP two-way responder + prober between two hosts
./go/bin/routesight probe listen udp --bind 0.0.0.0:7001 --acl 198.51.100.7
./go/bin/routesight probe udp-twoway 203.0.113.10:7001
```

### Start the local observability stack

Launch VictoriaMetrics, `vmalert`, VictoriaLogs, and Grafana (with all 4 RouteSight dashboards pre-provisioned at `http://localhost:3000`, `admin`/`admin`):

```sh
docker compose -f deploy/compose/monitoring-stack.yml up -d
```

To run the full containerized end-to-end smoke test (real CP + Agents with Linux capability isolation, all 5 probe types, TLS 1.3 telemetry ingestion into VictoriaMetrics & VictoriaLogs):

```sh
RUNTIME=docker ./deploy/compose/live-smoke.sh
```

For full Day-0 cluster bootstrap, PKI setup, systemd deployment, and Kubernetes StatefulSet recipes, see the [**User Guide**](./docs/user-guide.md).

---

## Documentation

| Document | Audience | Contents |
|---|---|---|
| [**User Guide**](./docs/user-guide.md) | Operators & SREs | Day-0 quickstart, ad-hoc CLI probes, PKI/mTLS setup, `mesh.yaml` & inventory config, Raft HA operations, systemd/container/Kubernetes deployment |
| [**Operator Runbook**](./docs/runbook.md) | On-call SREs | 1-to-1 remediation procedures for all 24 alerts (`RouteSight*`) |
| [**Dashboards & Alerts Catalog**](./dashboards/CATALOG.md) | Operators | All 4 Grafana dashboards, recording rules, and alert-to-runbook mapping |
| [**CLI JSON Schema**](./docs/cli-json-schema.md) | Automation / Scripts | Line-delimited `--json` output shapes and exit-code contract |
| [**Design Specification**](./docs/design.md) | Architects & Contributors | Full system design, package map, data model, probe mechanics, and observability contracts |
| [**Security Specification**](./docs/security-spec.md) | Security Reviewers | Threat model, wire formats, crypto/HKDF/HMAC, authn/authz, egress controls, audit chain, and supply-chain verification |
| [**Decision Log**](./docs/decisions.md) | Contributors | Architecture decisions (`D-NNNN`) with rationale and rejected alternatives |
| [**Developer Guide**](./docs/developer-guide.md) | Contributors | Toolchain setup, pinned linters, protobuf regeneration, testing, and contribution workflow |
| [**Release Qualification**](./docs/release-qualification.md) | Maintainers | Pre-`v1.0` test, documentation, and release gates |
| [**Security Policy**](./SECURITY.md) | Security Researchers | Vulnerability reporting and release signature verification |

---

## Repository Layout

- [`go/`](./go/) — Go service (`cmd/routesight`, `internal/` packages, pinned build tools in `tools.mod`, and `Makefile`)
- [`proto/`](./proto/) — Protobuf / gRPC service and config definitions (`buf` linted)
- [`dashboards/`](./dashboards/) — Provisioned Grafana dashboards (`*.json`), `vmalert` recording/alert rules (`alerts/routesight.yaml`), and `CATALOG.md`
- [`deploy/`](./deploy/) — Hardened `systemd/` units, Kubernetes `k8s/` Kustomize manifests + `kind` smoke test, multi-stage `docker/Dockerfile`, local `compose/` monitoring & smoke stacks, and reference `monitoring/alertmanager.yml`
- [`docs/`](./docs/) — Operator guides, runbook, design & security specs, decision log, and verification checks
- [`ui/`](./ui/) — Reserved placeholder for a future web UI (v1 ships CLI + Grafana dashboards only)

---

## License

MIT — see [LICENSE](./LICENSE).
