# RouteSight Operator Runbook

Every anchor below maps 1-to-1 to alerts in [`dashboards/alerts/routesight.yaml`](../dashboards/alerts/routesight.yaml) and [`dashboards/CATALOG.md`](../dashboards/CATALOG.md).

## Control Plane Consensus & Storage

### <a id="cp-no-leader"></a>CP No Leader (`RouteSightCPNoLeader`)
1. Run `routesight cp cluster status` on each CP node via its local `admin.sock`.
2. Verify cluster mTLS connectivity on `cluster_bind` and check `host_policy.cluster_peers` SANs match each peer's leaf certificate.
3. If a majority of voters are permanently lost, run `routesight cp cluster recover --confirm --reason "quorum loss"` on the survivor with the highest `applied_index`, verify state, then run `routesight cp recovery-complete`.

### <a id="cp-safe-mode"></a>CP Safe Mode (`RouteSightCPSafeMode`)
1. Run `routesight inspect status` to inspect `safe_mode_reasons`.
2. Resolve the underlying cause (`hwm_violation` or `recovery_pending`).
3. Clear recovery safe mode via `routesight cp recovery-complete --reason "<ticket>"`.

### <a id="master-key-load"></a>Master Key Load Failure (`RouteSightMasterKeyLoadFailed`)
1. Check permissions (`chmod 0600 /var/lib/routesight-cp/master.key`), ownership (`chown routesight-cp:routesight-cp`), and length (`wc -c` must be `32..1024`).
2. Restart `routesight-cp.service` and confirm `routesight inspect status` shows `serving=true`.

### <a id="cp-rebuild"></a>CP Rebuild Required (`RouteSightCPRebuildRequired`)
1. `key_mismatch` indicates `master.key` does not match the encrypted PSK records in `state.db`.
2. Restore the original `master.key` from backup, OR move aside `state.db`/`raft.db` using `routesight cp store move-aside`, bootstrap a clean cluster, rotate PSKs, and re-apply `Inventory` and `MeshConfig`.

### <a id="audit-write-errors"></a>Audit Write Errors (`RouteSightAuditWriteErrors`)
1. Check disk space and inode availability on the CP `audit` directory.
2. Archive older rotated audit files via `routesight cp audit archive <dest_dir>` and free disk space.

### <a id="authz-denied-spike"></a>Authz Denied Spike (`RouteSightAuthzDeniedSpike`)
1. Run `routesight cp audit inspect --limit 50` to inspect denied principals, methods, and reasons (`WRITER_CERT_LIFETIME_EXCEEDED`, `PRINCIPAL_DENIED`, `CERT_REVOKED_OR_UNTRUSTED`).
2. Revoke compromised certificates immediately with `routesight cp revoke <serial-hex> --reason "<incident>"`.

### <a id="hwm-violation"></a>High-Water Mark Violation (`RouteSightCPHWMViolation`)
1. A snapshot or `state.db` restore moved total generation backwards below this host's persisted HWM.
2. Confirm the rollback is intentional (disaster recovery, not replay attack), then run `routesight cp hwm-reset --confirm --reason "<ticket>"`.

### <a id="cert-expiring"></a>TLS Certificate Expiring Soon (`RouteSightCertExpiringSoon`)
1. Renew the leaf cert/key pair in place (atomic rename); both CP and Agent poll certs every 30 s with zero downtime.

## Agent Delivery, Telemetry & Probes

### <a id="agent-cp-disconnected"></a>Agent Disconnected From CP (`RouteSightAgentDisconnectedFromCP`)
1. Run `routesight agent status` on the affected host to inspect `last_cp_error`.
2. Verify CP reachability, mTLS client cert validity, and `host_policy.agent_allowlist`.

### <a id="agent-cached-bundle"></a>Agent Using Cached Bundle (`RouteSightAgentUsingCachedBundle`)
1. The agent booted offline and loaded `last_reconciled.bundle`. Restore CP connectivity; the agent will automatically reconcile once `FetchConfig` succeeds.

### <a id="metrics-push-failing"></a>Metrics Push Failing (`RouteSightMetricsPushFailing`)
1. Check VictoriaMetrics / Prometheus remote-write endpoint reachability, TLS trust bundle, and bearer token.

### <a id="metrics-push-dropping"></a>Metrics Push Dropping (`RouteSightMetricsPushDropping`)
1. The in-memory push ring buffer reached `buffer_capacity`. Restore remote-write backend capacity; older snapshots were evicted to preserve bounded RAM.

### <a id="listener-auth-failures"></a>Listener Auth Failures (`RouteSightListenerAuthFailures`)
1. Check for PSK rotation skew (`routesight psk list`), unaligned `key_epoch`, or spoofed traffic on the listener port.

### <a id="listener-replay-drops"></a>Listener Replay Drops (`RouteSightListenerReplayDrops`)
1. Check for duplicate network packet delivery, replayed probe frames, or an agent that lost `sender.state` (`sender_state_reset` event).

### <a id="icmp-redirects-dropped"></a>ICMP Redirects Dropped (`RouteSightICMPRedirectsDropped`)
1. RouteSight drops all ICMP Redirects in userspace. Ensure kernel `net.ipv4.conf.*.accept_redirects=0` and `net.ipv6.conf.*.accept_redirects=0` on Linux hosts.

### <a id="icmperr-queue-drops"></a>ICMP Error Queue Drops (`RouteSightICMPErrQueueDrops`)
1. High burst of ICMP errors saturated a probe instance's demuxer queue. Check for routing loops or aggressive path sweeps.

### <a id="probe-high-loss"></a>Probe High Packet Loss (`RouteSightProbeHighPacketLoss`)
1. Open the Fault Localization dashboard and inspect correlated `probe:path_trace` and `icmperr:error` events to localize the failing hop or peer.

### <a id="probe-latency-degraded"></a>Probe Latency Degraded (`RouteSightProbeLatencyDegraded`)
1. Compare forward vs. reverse OWD queueing delay and path traces to determine asymmetric congestion or route changes.

### <a id="trigger-budget-exhausted"></a>Trigger Budget Exhausted (`RouteSightTriggerBudgetExhausted`)
1. Cross-probe diagnostic trigger hit `max_per_hour` during persistent degradation; inspect the underlying source probe degradation and consider adjusting cooldown/budget.

### <a id="dns-unresolved"></a>DNS Unresolved (`RouteSightDNSUnresolved`)
1. Verify local resolver (`/etc/resolv.conf` or macOS resolver) and authoritative DNS for the target hostname. Expired entries fail closed by design.

### <a id="egress-denied-spike"></a>Egress Denied Spike (`RouteSightEgressDeniedSpike`)
1. Run `routesight egress explain <ip>` to see which layer (`@link-local`, `@rfc1918`, explicit `deny`, or NAT64 embedded IPv4) blocked the resolved target address.

## Host Metrics Cross-Join & GitOps CI Recipes

### Aligning `node_exporter` `instance` with RouteSight `agent`/`node` Labels
Add this `relabel_configs` snippet to your Prometheus / vmagent `node_exporter` scrape job so host CPU/NIC/softirq metrics join directly with `routesight_*` metrics on `agent` (or `node` for CP hosts):

```yaml
- job_name: node_exporter
  relabel_configs:
    - source_labels: [__meta_ec2_tag_Name] # or __address__
      regex: '([^:]+)(?::\d+)?'
      target_label: agent
      replacement: '$1'
```

### <a id="exit-78-auth-failed"></a>CLI Exit `78` vs. Exit `69` (Cert Revocation / Auth Failure vs. Network Glitch)
- **Exit `78` (`AuthFailed`)**: The CP actively rejected your credentials (`Unauthenticated`, `CERT_REVOKED_OR_UNTRUSTED`, `CERT_EXPIRED`, `WRITER_CERT_LIFETIME_EXCEEDED`, or local socket `EACCES`). Do **not** blindly retry in automation. Inspect `routesight cp audit inspect --limit 20` on the CP host to determine whether the certificate expired, exceeded `writer_cert_max_lifetime` (24 h default for writer certs), was revoked, or lacks a matching principal template in `host-policy.yaml`.
- **Exit `69` (`Unavailable`)**: Transport or cluster availability error (CP unreachable, `NOT_LEADER`, Raft apply failure, or missing/refusing local `admin.sock`). Safe for read retries or leader failover.

### GitOps CI Validation & Serialized Merge-Queue Apply
Run offline config + trigger validation on every pull request, and serialize `apply` with optimistic concurrency (`--expected-generation`) and `--detailed-exitcode` (`3` = diff found) in your merge queue:

```bash
# PR check (no CP access required):
routesight validate -f mesh.yaml --inventory inventory.yaml --json
routesight trigger test --expr 'loss_rate("1m") > 0.05 && consecutive_failures() >= 3' --json

# Serialized merge-queue apply with optimistic concurrency:
GEN=$(routesight inspect status --json | jq -r '.mesh_generation')
routesight diff -f mesh.yaml --detailed-exitcode || {
  rc=$?
  if [ "$rc" -eq 3 ]; then
    routesight apply -f mesh.yaml --expected-generation "$GEN"
  else
    exit "$rc"
  fi
}
```

