# Release qualification checklist

Items that must be addressed before a `v1.0.0` public release. Each is a small, scoped commitment — not a design decision (those live in the decision log, [`decisions.md`](./decisions.md)).

## Test commitments

- [x] **ICMP Echo.ID mask.** Release-blocking unit test in the ICMP wire parser (`go/internal/wire/icmp_test.go`, security-spec.md §ICMP Echo body — Probes 1, 6, 7): verifies the 16-bit ICMP header Identifier (`Echo.ID`) is masked to `uint16(instance_id_lo & 0xffff)` on send and recovered and matched on receive, across IPv4 and IPv6.
- [x] **ICMPv6 pseudo-header.** On-wire verification in `deploy/compose/live-smoke.sh` (IPv6 echo inside Linux container network) confirming kernel ICMPv6 checksum computation using the v6 pseudo-header.
- [x] **Three-voter CP failover.** Implemented in `go/internal/cp/cluster/chaos_test.go` (in-memory Raft chaos + linearizability verification, leader kill mid-`Apply`, partitions, audit-disk-full handover, clock skew, disk loss/rollback) and `go/internal/e2e/three_voter_e2e_test.go` (3-node live cluster with agents and leadership transfer).
- [x] **Agent hot-path zero-allocation benchmark gate.** Release-blocking `make test-zero-alloc` gate in `go/internal/wire`, `go/internal/listeners`, and `go/internal/probes` verifying `0 allocs/op` on steady-state Probe 1 and Probe 2 send/receive hot paths; enforced in `.github/workflows/ci.yml` and `.github/workflows/release.yml`.
- [ ] **Agent container start on every runtime.** Verified on Docker and Apple `container` via `deploy/compose/live-smoke.sh` and on **containerd** (Kubernetes `kind`) via `deploy/k8s/kind-smoke.sh` (`65533:65533`, `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` + `no_new_privs`, read-only `AgentAdmin` Unix socket, ICMP send, port `< 1024` bind). Remaining for `v1.0.0`: verify under CRI-O.
- [x] **Mesh config and named inventory sources.** Verified end-to-end in `go/internal/e2e/three_voter_e2e_test.go` (admin `mesh` apply alongside scoped `inventory/<source>` certs, exit `65` cross-source denial + audit, dangling-reference recording on removal, and exit `73` limit enforcement).

## Documentation cleanup

- [x] **CLI subcommand naming.** Reviewed and aligned across `inspect`, `agent`, `inventory`, `egress`, `trigger`, `probe`, `psk`, and `cp` subcommands.
- [x] **Operator runbook.** [`docs/runbook.md`](./runbook.md) exists with one remediation section per alert rule in [`dashboards/CATALOG.md`](../dashboards/CATALOG.md); three-way coverage (`routesight.yaml` ↔ `CATALOG.md` ↔ `runbook.md`) is enforced by `go/internal/lint/runbook_test.go`.
- [x] **Dashboard panel and alert-rule catalog.** [`dashboards/CATALOG.md`](../dashboards/CATALOG.md) enumerates all 4 Grafana dashboards, recording rules, and 24 alert rules.
- [x] **CLI `--json` output schema.** [`docs/cli-json-schema.md`](./cli-json-schema.md) documents the line-delimited JSON output schema and exit-code contract.
- [x] **Operator guides & CI recipes.** [`docs/user-guide.md`](./user-guide.md) and [`docs/runbook.md`](./runbook.md) cover `node_exporter` label alignment, `routesight trigger test`, and serialized GitOps apply workflows.

## Release process (remaining before `v1.0.0`)

- [ ] **External security review.** Complete an external security review of the wire protocol, cryptographic boundary, and CP/agent privilege separation prior to tagging `v1.0.0`.
- [x] **Release-signature IDs.** Numeric GitHub repository ID (`1501093113`) and owner ID (`5490736`) for `github.com/jacobcase/routesight` recorded in [`docs/runbook.md`](./runbook.md) binary and container-image Cosign verification recipes (security-spec.md §Build and supply chain).
