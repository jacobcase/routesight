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

### <a id="cp-leader-flapping"></a>CP Leader Flapping (`RouteSightCPLeaderFlapping`)
1. Inspect `routesight cp cluster status` across all 3 CP voters and check the **Control Plane & Fleet Rollout** dashboard (`Raft Election Term & Applied Index`).
2. Check inter-CP latency/loss on `cluster_bind`, bbolt disk fsync latency, and NTP clock skew across CP nodes.
3. Drill down in VictoriaMetrics `vmui`: `http://127.0.0.1:8428/vmui/#/?g0.expr=increase(routesight_cp_raft_leader_changes_total%5B1h%5D)&g0.range_input=3h`.

### <a id="cp-agents-not-current"></a>CP Agents Not Current (`RouteSightCPAgentsNotCurrent`)
1. Run `routesight inspect agents` to identify which agents have a missing or stale `last_seen_version_token`.
2. Check the **Control Plane & Fleet Rollout** dashboard (`Agent Last Fetch Age`) and run `routesight agent status` on lagging hosts to inspect `last_cp_error`.
3. Drill down in VictoriaMetrics `vmui`: `http://127.0.0.1:8428/vmui/#/?g0.expr=time()-max%20by%20(agent)(routesight_cp_agent_last_fetch_timestamp_seconds%20%3E%200)&g0.range_input=1h`.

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

### <a id="listener-replay-state-high"></a>Listener Replay Slab Utilization High (`RouteSightListenerReplayStateHigh`)
1. Inspect `routesight_replay_state_utilization_ratio` on the **Control Plane & Fleet Rollout** dashboard to see which `(agent, listener)` is approaching its slab ceiling.
2. Check for unexpected source fan-in or raise `replay_state_total` / `replay_state_per_source` on the listener definition in `MeshConfig`.
3. Drill down in VictoriaMetrics `vmui`: `http://127.0.0.1:8428/vmui/#/?g0.expr=routesight_replay_state_utilization_ratio&g0.range_input=1h`.

### <a id="icmp-redirects-dropped"></a>ICMP Redirects Dropped (`RouteSightICMPRedirectsDropped`)
1. RouteSight drops all ICMP Redirects in userspace. Ensure kernel `net.ipv4.conf.*.accept_redirects=0` and `net.ipv6.conf.*.accept_redirects=0` on Linux hosts.

### <a id="icmperr-queue-drops"></a>ICMP Error Queue Drops (`RouteSightICMPErrQueueDrops`)
1. High burst of ICMP errors saturated a probe instance's demuxer queue. Check for routing loops or aggressive path sweeps.

### <a id="probe-high-loss"></a>Probe High Packet Loss (`RouteSightProbeHighPacketLoss`)
1. Open the **Fault Localization** dashboard: compare Rule 1 (`Source-Side Uplink Loss`), Rule 2 (`Destination-Side Downlink Loss`), `Top Degraded Pairs`, and `Per-Direction Packet Rate` to separate uplink, downlink, peer-pair, and asymmetric faults.
2. Inspect correlated `probe:path_trace` / `probe:path_hop` events in VictoriaLogs (`http://127.0.0.1:9428/select/vmui/#/?query=service%3A%3D%22events%22%20AND%20event_type%3Ain(%22trigger_fire%22%2C%20%22probe%3Apath_trace%22%2C%20%22probe%3Apath_hop%22)`).
3. Note: agents in planned restart grace (`routesight:restart_grace`) are masked automatically for 15 m after announced stop and 5 m after startup.

### <a id="probe-latency-degraded"></a>Probe Latency Degraded (`RouteSightProbeLatencyDegraded`)
1. Open the **Fault Localization** dashboard (`Top Slowest Pairs (RTT p95)` and `Rule 1`/`Rule 2` aggregations) to distinguish localized pair congestion from host uplink/downlink issues.
2. Inspect `probe:pmtud_sweep`, `probe:path_trace`, and `probe:owd_rebase` events in VictoriaLogs (`http://127.0.0.1:9428/select/vmui/#/?query=service%3A%3D%22events%22%20AND%20event_type%3Ain(%22probe%3Apmtud_sweep%22%2C%20%22probe%3Apath_trace%22%2C%20%22probe%3Aowd_rebase%22)`).

### <a id="trigger-budget-exhausted"></a>Trigger Budget Exhausted (`RouteSightTriggerBudgetExhausted`)
1. Cross-probe diagnostic trigger hit `max_per_hour` during persistent degradation; inspect the underlying source probe degradation and consider adjusting cooldown/budget.

### <a id="dns-unresolved"></a>DNS Unresolved (`RouteSightDNSUnresolved`)
1. Verify local resolver (`/etc/resolv.conf` or macOS resolver) and authoritative DNS for the target hostname. Expired entries fail closed by design.

### <a id="egress-denied-spike"></a>Egress Denied Spike (`RouteSightEgressDeniedSpike`)
1. Run `routesight egress explain <ip>` to see which layer (`@link-local`, `@rfc1918`, explicit `deny`, or NAT64 embedded IPv4) blocked the resolved target address.

## Alertmanager Routing & `vmui` Quick Triage Links

- Reference Alertmanager routing (grouping by `[alertname, target, node]`, `critical` page vs. `warning` ticket receivers, and CP root-cause inhibition rules) ships in [`deploy/monitoring/alertmanager.yml`](../deploy/monitoring/alertmanager.yml).
- Every alert in [`dashboards/alerts/routesight.yaml`](../dashboards/alerts/routesight.yaml) carries a `vmui_url` annotation (plus `vlui_url` for log-correlated alerts) for one-click drill-down in VictoriaMetrics `vmui` (`:8428/vmui`) and VictoriaLogs `select/vmui` (`:9428/select/vmui`). Replace `http://127.0.0.1:8428` / `http://127.0.0.1:9428` with your production `vmui` URLs via Alertmanager templates or sed during deploy.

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
routesight trigger test --expr 'loss_ratio("1m") > 0.05 && consecutive_losses >= 3' --json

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

### Release Artifact & Container Image Cosign Verification
Verify every release binary and container image against all four pinned Sigstore identity constants (`docs/security-spec.md §Build and supply chain`):

- **OIDC issuer:** `https://token.actions.githubusercontent.com`
- **Signing identity:** `https://github.com/jacobcase/routesight/.github/workflows/release.yml@refs/tags/${VERSION}`
- **Source Repository Identifier (OID `1.3.6.1.4.1.57264.1.15`):** `1501093113`
- **Source Repository Owner Identifier (OID `1.3.6.1.4.1.57264.1.17`):** `5490736`

```bash
VERSION="v0.1.0-alpha.1" # replace with the exact release tag being installed
ISSUER="https://token.actions.githubusercontent.com"
IDENTITY="https://github.com/jacobcase/routesight/.github/workflows/release.yml@refs/tags/${VERSION}"
REPO_ID="1501093113"
OWNER_ID="5490736"

# 1. Verify release SHA256SUMS bundle & pin GitHub numeric repository + owner IDs:
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity "$IDENTITY" \
  SHA256SUMS

# Extract Fulcio leaf cert from the Sigstore bundle and assert both numeric GitHub OIDs:
jq -r '.verificationMaterial.certificate.rawBytes // .verificationMaterial.x509CertificateChain.certificates[0].rawBytes' \
  SHA256SUMS.sigstore.json | base64 -d | openssl x509 -inform DER -text -noout > /tmp/rs-release.cert.txt
grep -A1 '1.3.6.1.4.1.57264.1.15:' /tmp/rs-release.cert.txt | grep -q "$REPO_ID"
grep -A1 '1.3.6.1.4.1.57264.1.17:' /tmp/rs-release.cert.txt | grep -q "$OWNER_ID"
rm -f /tmp/rs-release.cert.txt

# Verify binary checksum against the verified SHA256SUMS:
sha256sum -c --ignore-missing SHA256SUMS

# 2. Verify container image digest (always pin by @sha256:...):
IMAGE_DIGEST="ghcr.io/jacobcase/routesight@sha256:<digest>"
cosign verify \
  --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity "$IDENTITY" \
  "$IMAGE_DIGEST" | jq -e \
    --arg repo "$REPO_ID" --arg owner "$OWNER_ID" \
    'all(.[]; .optional.Issuer == "https://token.actions.githubusercontent.com" and .optional["1.3.6.1.4.1.57264.1.15"] == $repo and .optional["1.3.6.1.4.1.57264.1.17"] == $owner)'
```


