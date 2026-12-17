# RouteSight Container Image

Build the static Linux binary container from the repository root:

```bash
docker build -f deploy/docker/Dockerfile -t routesight:local .
```

## Running the Control Plane (zero capabilities, UID/GID 65532)

```bash
docker run --rm --read-only --user 65532:65532 --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --ulimit nofile=65536:65536 --pids-limit=512 \
  --tmpfs /run/routesight-cp:mode=0700,uid=65532,gid=65532 \
  -v /etc/routesight-cp:/etc/routesight-cp:ro \
  -v /var/lib/routesight-cp:/var/lib/routesight-cp \
  routesight:local serve --config /etc/routesight-cp/cp.yaml
```

## Running the Agent (`CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` via `setpriv`, UID/GID 65533)

Use `--network=host` for accurate physical NIC latency/PMTUD/DSCP measurement, and drop to `65533:65533` with ambient `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` (`CapEff=0x2400`, `NoNewPrivs=1`):

```bash
docker run --rm --read-only --network=host \
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_BIND_SERVICE \
  --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP \
  --ulimit nofile=65536:65536 --pids-limit=512 \
  --tmpfs /run/routesight-agent:mode=0700,uid=65533,gid=65533 \
  -v /etc/routesight-agent:/etc/routesight-agent:ro \
  -v /var/lib/routesight-agent:/var/lib/routesight-agent \
  --entrypoint /usr/bin/setpriv \
  routesight:local \
  --reuid=65533 --regid=65533 --clear-groups \
  --inh-caps=-all,+net_raw,+net_bind_service \
  --ambient-caps=-all,+net_raw,+net_bind_service \
  --bounding-set=-all,+net_raw,+net_bind_service \
  --no-new-privs \
  /usr/local/bin/routesight agent --config /etc/routesight-agent/agent.yaml
```
