# RouteSight systemd Deployment

These unit files enforce strict role separation between `routesight-cp` and `routesight-agent`:

- **Separate UNIX service users** (`routesight.sysusers`): the Control Plane holds `master.key`, `state.db`, `raft.db`, and `host-admin.sock` under `0700` owned by `routesight-cp`; the Agent runs as `routesight-agent` and cannot read CP secrets.
- **Exact capability isolation**: `routesight-cp` runs with zero Linux capabilities; `routesight-agent` runs with `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` (`0x2400`) and `NoNewPrivileges=yes`.
- **Watchdog & readiness**: Both daemons emit `READY=1`, periodic `WATCHDOG=1`, `RESTART_RESET=1` after 10 minutes healthy, and `STOPPING=1` on graceful stop.

## Installation

```bash
sudo install -m 0644 routesight.sysusers /etc/sysusers.d/routesight.conf
sudo systemd-sysusers
sudo install -m 0644 routesight-cp.service /etc/systemd/system/
sudo install -m 0644 routesight-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
```
