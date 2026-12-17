# RouteSight Container Image

Build the static Linux binary container from the repository root:

```bash
docker build -f deploy/docker/Dockerfile -t routesight:local .
```

## Running the Control Plane (zero capabilities)

```bash
docker run --rm --user routesight-cp --cap-drop=ALL \
  -v /etc/routesight-cp:/etc/routesight-cp:ro \
  -v /var/lib/routesight-cp:/var/lib/routesight-cp \
  routesight:local serve --config /etc/routesight-cp/cp.yaml
```

## Running the Agent (`CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` via `setpriv`)

```bash
docker run --rm --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_BIND_SERVICE \
  -v /etc/routesight-agent:/etc/routesight-agent:ro \
  -v /var/lib/routesight-agent:/var/lib/routesight-agent \
  routesight:local agent --config /etc/routesight-agent/agent.yaml
```
