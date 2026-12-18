# RouteSight on Kubernetes (`deploy/k8s/`)

Kustomize starter manifests for running RouteSight on Kubernetes using the published multi-arch GHCR image (`ghcr.io/jacobcase/routesight:v0.1.0-alpha.1`):

- **Control Plane (`StatefulSet`):** 1-voter default (explicitly bootstrapped via `routesight cp cluster bootstrap`), `restricted` Pod Security (`65532:65532`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`), headless Service (`publishNotReadyAddresses: true`), PDB, and `routesight cp cluster status` probes.
- **Agent (`DaemonSet`):** `hostNetwork: true`, `dnsPolicy: ClusterFirstWithHostNet`, Downward API `spec.nodeName` config rendering, `setpriv` drop to `65533:65533` with ambient `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` (`CapEff=0x2400`, `NoNewPrivs=1`), and `routesight agent status` probes.

> For 3-voter HA Control Plane details, cross-cluster L4 LoadBalancer exposure, and offline DR Jobs, see [`docs/user-guide.md`](../../docs/user-guide.md).

---

## Prerequisites & Secrets

RouteSight enforces mTLS everywhere and refuses world-readable key files (`mode & 0o007 != 0`). All Secret volumes in these manifests use `defaultMode: 0440` with `fsGroup: 65532` (CP) or `65533` (agent), and mount as directories (never `subPath`, so cert rotation works).

Before running `kubectl apply -k deploy/k8s`, create three Secrets in the `routesight` namespace:

| Secret | Keys | Notes |
|---|---|---|
| `routesight-cp-tls` | `tls.crt`, `tls.key`, `ca.crt` | CP server cert covering `cp.routesight.local` and `routesight-cp-0.routesight-cp.routesight.svc.cluster.local` |
| `routesight-cp-master-key` | `master.key` | 32 random bytes (`openssl rand 32 > master.key`) |
| `routesight-agent-certs` | `ca.crt`, `<node>.crt`, `<node>.key` | One leaf cert per node with SAN `DNS:<node>.agents.routesight.local` (RouteSight binds `agent_id` to the client cert SAN) |

If your cluster already runs `cert-manager`, see [`examples/cert-manager.yaml`](./examples/cert-manager.yaml) for Issuer, Certificate, and `csi.cert-manager.io` DaemonSet examples (which mint per-node certs automatically for autoscaling node fleets).

---

## Quick Deploy

1. **Create the namespace and Secrets** (or run [`kind-smoke.sh`](./kind-smoke.sh) locally to see the exact `openssl` + `kubectl create secret` commands).
2. **Apply the manifests and bootstrap the single-node cluster:**
   ```sh
   kubectl apply -k deploy/k8s
   kubectl -n routesight wait --for=jsonpath='{.status.containerStatuses[0].started}'=true pod/routesight-cp-0 --timeout=120s
   kubectl -n routesight exec routesight-cp-0 -- \
     routesight --endpoint unix:///run/routesight-cp/admin.sock cp cluster bootstrap --reason "initial deploy"
   kubectl -n routesight rollout status statefulset/routesight-cp
   kubectl -n routesight rollout status daemonset/routesight-agent
   ```
3. **Apply node Inventory, MeshConfig, and (optionally) rotate the initial PSK:**
   Build an `inventory.yaml` mapping each node name to its InternalIP (using ports `19400`/`19401` to match [`examples/mesh.yaml`](./examples/mesh.yaml)), then apply over the CP's local admin socket:
   ```sh
   kubectl -n routesight exec -i routesight-cp-0 -- sh -c 'cat > /tmp/inventory.yaml' < inventory.yaml
   kubectl -n routesight exec -i routesight-cp-0 -- sh -c 'cat > /tmp/mesh.yaml' < deploy/k8s/examples/mesh.yaml

   kubectl -n routesight exec routesight-cp-0 -- \
     routesight --endpoint unix:///run/routesight-cp/admin.sock inventory apply -f /tmp/inventory.yaml
   kubectl -n routesight exec routesight-cp-0 -- \
     routesight --endpoint unix:///run/routesight-cp/admin.sock apply -f /tmp/mesh.yaml
   kubectl -n routesight exec routesight-cp-0 -- \
     routesight --endpoint unix:///run/routesight-cp/admin.sock psk rotate --yes --reason "initial deploy"
   ```
4. **Verify agents are connected and probing:**
   ```sh
   kubectl -n routesight exec routesight-cp-0 -- \
     routesight --endpoint unix:///run/routesight-cp/admin.sock inspect agents
   ```

---

## Metrics, Logs & Grafana Dashboards

RouteSight **pushes** metrics via Prometheus Remote-Write (rather than exposing a `/metrics` scrape endpoint):

- **VictoriaMetrics:** set `metrics_push.endpoint` in [`cp-config.yaml`](./cp-config.yaml) and `METRICS_PUSH_ENDPOINT` in [`agent-daemonset.yaml`](./agent-daemonset.yaml) to `https://<vm-host>:8428/api/v1/write`.
- **Prometheus:** enable `--web.enable-remote-write-receiver` and point `metrics_push.endpoint` at `https://<prom-host>:9090/api/v1/write`.
- **Dashboards & Alerts:** import `dashboards/*.json` into Grafana (datasource UIDs `routesight-vm` and `routesight-vl`) and load `dashboards/alerts/routesight.yaml` into `vmalert` or Prometheus.

---

## Local End-to-End Test on Docker (`kind`)

To test these exact manifests on a local 3-node Kubernetes cluster (1 control-plane + 2 workers) running in Docker:

```sh
./deploy/k8s/kind-smoke.sh
```

Set `KEEP_CLUSTER=1` to keep the cluster running after verification for manual inspection.
