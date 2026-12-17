# deploy/compose/

Convenience compose stacks for local development. Not the primary deployment story — production runs the agent and control plane under hardened systemd units (`deploy/systemd/`) or the distroless container image (`deploy/docker/`). These files exist so you can stand up routesight's metrics and logs backends on one workstation while iterating on the Go service.

## monitoring-stack.yml

Brings up VictoriaMetrics, VictoriaLogs, and Grafana (plus an optional `vmauth-tls` TLS+auth front-end under the `tls` profile):

| Service          | URL                       | Notes                                                 |
| ---------------- | ------------------------- | ----------------------------------------------------- |
| VictoriaMetrics  | http://127.0.0.1:8428     | Metrics ingest + query (Prometheus-compatible)        |
| vmalert          | http://127.0.0.1:8880     | Evaluates recording & alert rules (`dashboards/alerts/`) |
| VictoriaLogs     | http://127.0.0.1:9428     | Event-log ingest + query (LogsQL)                     |
| Grafana          | http://127.0.0.1:3000     | Default credentials: `admin` / `admin`                |
| `vmauth-tls`     | https://127.0.0.1:8427    | Optional (`--profile tls`); TLS + bearer-token parity |
| `alertmanager`   | http://127.0.0.1:9093     | Optional (`--profile alerts`); reference routing (`deploy/monitoring/alertmanager.yml`) |

All ports bind to `127.0.0.1` only.

### Bring-up (dev loopback mode)

```sh
docker compose -f deploy/compose/monitoring-stack.yml up -d
```

To push metrics to the plain-HTTP loopback VictoriaMetrics in local dev, set `metrics_push.allow_insecure_loopback: true` alongside `metrics_push.endpoint: http://127.0.0.1:8428/api/v1/write` in your daemon's local `config.yaml` (logs a startup `WARN`; rejected for any non-loopback host). Or omit `metrics_push.endpoint` to run without a metrics backend.

### Bring-up (authenticated TLS mode)

To test production-like TLS + `bearer_token_path` pushing locally, place a dev `server.crt`, `server.key`, and `vmauth.yml` (routing `/api/v1/write` → `victoriametrics:8428` and `/insert/jsonline` → `victorialogs:9428`) under `deploy/compose/tls/` and start with the `tls` profile:

```sh
docker compose -f deploy/compose/monitoring-stack.yml --profile tls up -d
```

Then point daemons at `https://127.0.0.1:8427/api/v1/write` and `https://127.0.0.1:8427/insert/jsonline` with `trust_bundle_path` + `bearer_token_path`.

### Note on macOS

Linux agents require host networking and `CAP_NET_RAW`; on macOS (Docker Desktop / OrbStack / Lima), run the monitoring stack here and run Linux agents in a Lima/Colima VM or Linux hosts.

Grafana starts shortly after VM and VL launch and retries the data-source connection internally, so the dashboards are usable within ~15s. Both data sources (UIDs `routesight-vm` and `routesight-vl`) and all four RouteSight dashboards (`dashboards/*.json`, under the **RouteSight** folder) are pre-provisioned automatically — visit `http://localhost:3000/dashboards` to open them.

### Alertmanager Profile & `vmui` Deep Links

Start the reference Alertmanager config (`deploy/monitoring/alertmanager.yml`) alongside the stack with `--profile alerts` (and switch `vmalert` from `--notifier.blackhole=true` to `--notifier.url=http://alertmanager:9093` when testing alert delivery). Every alert in `dashboards/alerts/routesight.yaml` and every dashboard header also includes direct deep links into VictoriaMetrics `vmui` (`http://127.0.0.1:8428/vmui`) and VictoriaLogs `vmui` (`http://127.0.0.1:9428/select/vmui`).

## live-smoke.sh (End-to-End Container Telemetry & Privilege Smoke Test)

To verify the full platform end-to-end inside Linux containers — including UID/capability isolation (`65532` with 0 caps for CP; `65533` with `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` + `no_new_privs` for agents), on-wire ICMPv6 pseudo-header checksum verification, all 5 probe types (`icmp`, `udp_twoway`, `tcp`, `path`, `pmtud`) on ports `< 1024`, and private-CA TLS 1.3 HTTPS ingestion into real VictoriaMetrics `v1.140.0` and VictoriaLogs `v1.50.0` — run:

```sh
./deploy/compose/live-smoke.sh            # auto-detects Apple `container` or `docker`
RUNTIME=docker ./deploy/compose/live-smoke.sh
```

> Note: the VictoriaMetrics and VictoriaLogs images are built `FROM scratch` (static-binary only, no shell), which is why this compose file does not declare per-service `healthcheck:` blocks. Grafana's data-source retry handles the small startup gap.

### Persistence

State lives in three named docker volumes (`*-data`). To wipe:

```
docker compose -f deploy/compose/monitoring-stack.yml down -v
```

### Plugin: `victoriametrics-logs-datasource`

Grafana installs the VictoriaLogs data-source plugin on first start via `GF_INSTALL_PLUGINS`. If the install fails (typically due to network restrictions), the VL data source will appear in the provisioning UI as type-not-found until the plugin lands. Restart the Grafana container after fixing connectivity.
