# RouteSight Dashboards & Alert Catalog

Every alert listed below matches a rule in [`alerts/routesight.yaml`](alerts/routesight.yaml), carries a VictoriaMetrics `vmui` deep link (`vmui_url`, plus `vlui_url` for log-correlated alerts), and maps 1-to-1 to a remediation anchor in [`../docs/runbook.md`](../docs/runbook.md). Reference Alertmanager routing lives in [`../deploy/monitoring/alertmanager.yml`](../deploy/monitoring/alertmanager.yml).

## Dashboards

All dashboards target the provisioned Prometheus/VictoriaMetrics datasource UID `routesight-vm` and VictoriaLogs datasource UID `routesight-vl`, and include header links to VictoriaMetrics `vmui` and VictoriaLogs `select/vmui`.

| Dashboard | File | Panels |
|---|---|---|
| RouteSight — Mesh Overview | [`mesh-overview.json`](mesh-overview.json) | `Fleet Pair Loss Matrix (5m)`, `Fleet Pair RTT p95 Matrix (5m)`, `Fleet Probe RTT p95 (seconds)`, `Fleet Probe Loss Ratio (5m)`, `Active Probe Samples / sec`, `Metrics Push Buffered Blobs`, `Control Plane Leadership & Safe Mode`, `TLS Certificate Days Remaining`, `Connected Agents & Cached Bundle Fallback`, `Metrics Push Failures & Ring Drops` |
| RouteSight — Fault Localization | [`fault-localization.json`](fault-localization.json) | `Rule 1: Source-Side Uplink Loss & Send Errors (by Agent)`, `Rule 2: Destination-Side Downlink Loss (by Target)`, `Top Degraded Pairs (Loss > 0)`, `Top Slowest Pairs (RTT p95)`, `Rule 4: Probe 2 OWD Forward vs. Reverse & Jitter (p95)`, `Probe 3 TCP Connect, TLS Handshake & Retransmits`, `Per-Direction Packet Rate (Sent vs. Listener Reflected vs. Replies)`, `Probe Failures by Error Reason`, `ICMP Redirects & Queue Drops`, `Listener Wire-HMAC Auth Failures & Replay Drops`, `DNS Unresolved & Egress Policy Denials`, `Recent Path Trace & PMTUD Events (VictoriaLogs)` |
| RouteSight — Cross-Probe Trigger & Chain Visibility | [`chain-visibility.json`](chain-visibility.json) | `Trigger Fires by Trigger ID`, `Trigger Budget Exhaustion`, `Control Plane Authz Denials & Audit Write Errors`, `Recent Trigger & Diagnostic Events (VictoriaLogs)`, `Recent Control Plane Audit Trail (VictoriaLogs)` |
| RouteSight — Control Plane & Fleet Rollout | [`cp-cluster.json`](cp-cluster.json) | `Raft Leader & Voting Members`, `Raft Leader Changes (1h)`, `Agents Registered vs. Not Current`, `Active PSK Key Window`, `Raft Election Term & Applied Index`, `Agent Last Fetch Age (seconds)`, `Listener Replay Slab Utilization`, `Per-Daemon TLS Certificate Days Remaining`, `Control Plane Safe Mode & Master Key Failures`, `Recent Control Plane Audit Events (VictoriaLogs)` |

## Recording Rules (`routesight.recording`)

| Rule | Purpose |
|---|---|
| `routesight:restart_grace` | Masks daemons during announced shutdown (15m) or post-start warm-up (5m) |
| `routesight:probe_loss_ratio:5m` | 5m round-trip loss ratio per `(agent, test_set, probe, target)` |
| `routesight:probe_rtt_p95:5m` | 5m p95 RTT in seconds per `(agent, test_set, probe, target)` |
| `routesight:probe_owd_forward_p95:5m` | 5m p95 Probe 2 forward OWD queuing delay in seconds |
| `routesight:probe_owd_reverse_p95:5m` | 5m p95 Probe 2 reverse OWD queuing delay in seconds |
| `routesight:probe_jitter_p95:5m` | 5m p95 Probe 2 inter-packet delay variation (IPDV) in seconds |

## Alert Rules (3-Way Matched to `docs/runbook.md`)

| Group | Alert | Severity | Runbook Anchor |
|---|---|---|---|
| `routesight.cp.consensus` | `RouteSightCPNoLeader` | critical | [`docs/runbook.md#cp-no-leader`](../docs/runbook.md#cp-no-leader) |
| `routesight.cp.consensus` | `RouteSightCPSafeMode` | critical | [`docs/runbook.md#cp-safe-mode`](../docs/runbook.md#cp-safe-mode) |
| `routesight.cp.consensus` | `RouteSightCPLeaderFlapping` | warning | [`docs/runbook.md#cp-leader-flapping`](../docs/runbook.md#cp-leader-flapping) |
| `routesight.cp.consensus` | `RouteSightCPAgentsNotCurrent` | warning | [`docs/runbook.md#cp-agents-not-current`](../docs/runbook.md#cp-agents-not-current) |
| `routesight.cp.security` | `RouteSightMasterKeyLoadFailed` | critical | [`docs/runbook.md#master-key-load`](../docs/runbook.md#master-key-load) |
| `routesight.cp.security` | `RouteSightCPRebuildRequired` | critical | [`docs/runbook.md#cp-rebuild`](../docs/runbook.md#cp-rebuild) |
| `routesight.cp.security` | `RouteSightAuditWriteErrors` | critical | [`docs/runbook.md#audit-write-errors`](../docs/runbook.md#audit-write-errors) |
| `routesight.cp.security` | `RouteSightAuthzDeniedSpike` | warning | [`docs/runbook.md#authz-denied-spike`](../docs/runbook.md#authz-denied-spike) |
| `routesight.cp.storage` | `RouteSightCPHWMViolation` | critical | [`docs/runbook.md#hwm-violation`](../docs/runbook.md#hwm-violation) |
| `routesight.cp.certs` | `RouteSightCertExpiringSoon` | warning | [`docs/runbook.md#cert-expiring`](../docs/runbook.md#cert-expiring) |
| `routesight.agent.delivery` | `RouteSightAgentDisconnectedFromCP` | warning | [`docs/runbook.md#agent-cp-disconnected`](../docs/runbook.md#agent-cp-disconnected) |
| `routesight.agent.delivery` | `RouteSightAgentUsingCachedBundle` | warning | [`docs/runbook.md#agent-cached-bundle`](../docs/runbook.md#agent-cached-bundle) |
| `routesight.agent.telemetry` | `RouteSightMetricsPushFailing` | warning | [`docs/runbook.md#metrics-push-failing`](../docs/runbook.md#metrics-push-failing) |
| `routesight.agent.telemetry` | `RouteSightMetricsPushDropping` | critical | [`docs/runbook.md#metrics-push-dropping`](../docs/runbook.md#metrics-push-dropping) |
| `routesight.agent.listeners` | `RouteSightListenerAuthFailures` | warning | [`docs/runbook.md#listener-auth-failures`](../docs/runbook.md#listener-auth-failures) |
| `routesight.agent.listeners` | `RouteSightListenerReplayDrops` | warning | [`docs/runbook.md#listener-replay-drops`](../docs/runbook.md#listener-replay-drops) |
| `routesight.agent.listeners` | `RouteSightListenerReplayStateHigh` | warning | [`docs/runbook.md#listener-replay-state-high`](../docs/runbook.md#listener-replay-state-high) |
| `routesight.agent.network` | `RouteSightICMPRedirectsDropped` | warning | [`docs/runbook.md#icmp-redirects-dropped`](../docs/runbook.md#icmp-redirects-dropped) |
| `routesight.agent.network` | `RouteSightICMPErrQueueDrops` | warning | [`docs/runbook.md#icmperr-queue-drops`](../docs/runbook.md#icmperr-queue-drops) |
| `routesight.agent.probes` | `RouteSightProbeHighPacketLoss` | critical | [`docs/runbook.md#probe-high-loss`](../docs/runbook.md#probe-high-loss) |
| `routesight.agent.probes` | `RouteSightProbeLatencyDegraded` | warning | [`docs/runbook.md#probe-latency-degraded`](../docs/runbook.md#probe-latency-degraded) |
| `routesight.agent.triggers` | `RouteSightTriggerBudgetExhausted` | warning | [`docs/runbook.md#trigger-budget-exhausted`](../docs/runbook.md#trigger-budget-exhausted) |
| `routesight.agent.dns` | `RouteSightDNSUnresolved` | warning | [`docs/runbook.md#dns-unresolved`](../docs/runbook.md#dns-unresolved) |
| `routesight.agent.egress` | `RouteSightEgressDeniedSpike` | warning | [`docs/runbook.md#egress-denied-spike`](../docs/runbook.md#egress-denied-spike) |
