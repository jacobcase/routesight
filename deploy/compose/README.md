# deploy/compose/

Convenience compose stacks for local development. Not the primary deployment story — production runs the agent and control plane under hardened systemd units (`deploy/systemd/`) or the distroless container image (`deploy/docker/`). These files exist so you can stand up routesight's metrics and logs backends on one workstation while iterating on the Go service.

## monitoring-stack.yml

Brings up VictoriaMetrics, VictoriaLogs, and Grafana (plus an optional `vmauth-tls` TLS+auth front-end under the `tls` profile):

| Service          | URL                       | Notes                                            |
| ---------------- | ------------------------- | ------------------------------------------------ |
| VictoriaMetrics  | http://127.0.0.1:8428     | Metrics ingest + query (Prometheus-compatible)   |
| VictoriaLogs     | http://127.0.0.1:9428     | Event-log ingest + query (LogsQL)                |
| Grafana          | http://127.0.0.1:3000     | Default credentials: `admin` / `admin`           |
| `vmauth-tls`     | https://127.0.0.1:8427    | Optional (`--profile tls`); TLS + bearer-token parity |

All ports bind to `127.0.0.1` only.

### Bring-up (dev loopback mode)

```sh
docker compose -f deploy/compose/monitoring-stack.yml up -d
```

To push metrics to the plain-HTTP loopback VictoriaMetrics in local dev, set `metrics_push.allow_insecure_loopback: true` alongside `metrics_push.endpoint: http://127.0.0.1:8428/api/v1/write` in your daemon's local `config.yaml` (logs a startup `WARN`; rejected for any non-loopback host). Or omit `metrics_push.endpoint` to run without a metrics backend.

### Bring-up (authenticated TLS mode)

To test production-like TLS + `authorization_file` pushing locally, place a dev `server.crt`, `server.key`, and `vmauth.yml` (routing `/api/v1/write` → `victoriametrics:8428` and `/insert/jsonline` → `victorialogs:9428`) under `deploy/compose/tls/` and start with the `tls` profile:

```sh
docker compose -f deploy/compose/monitoring-stack.yml --profile tls up -d
```

Then point daemons at `https://127.0.0.1:8427/api/v1/write` and `https://127.0.0.1:8427` with `trust_bundle` + `authorization_file`.

### Note on macOS

Linux agents require host networking and `CAP_NET_RAW`; on macOS (Docker Desktop / OrbStack / Lima), run the monitoring stack here and run Linux agents in a Lima/Colima VM or Linux hosts.

Grafana starts shortly after VM and VL launch and retries the data-source connection internally, so the dashboard is usable within ~15s. The two data sources are pre-provisioned (UIDs `routesight-vm` and `routesight-vl`) — visit `http://localhost:3000/datasources` to verify.

> Note: the VictoriaMetrics and VictoriaLogs images are built `FROM scratch` (static-binary only, no shell), which is why this compose file does not declare per-service `healthcheck:` blocks. Grafana's data-source retry handles the small startup gap.

### Persistence

State lives in three named docker volumes (`*-data`). To wipe:

```
docker compose -f deploy/compose/monitoring-stack.yml down -v
```

### Plugin: `victoriametrics-logs-datasource`

Grafana installs the VictoriaLogs data-source plugin on first start via `GF_INSTALL_PLUGINS`. If the install fails (typically due to network restrictions), the VL data source will appear in the provisioning UI as type-not-found until the plugin lands. Restart the Grafana container after fixing connectivity.
