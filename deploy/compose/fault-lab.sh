#!/usr/bin/env bash
# 6-Node HA Full-Mesh Fault-Injection Lab + Web UI + VictoriaMetrics/VictoriaLogs/vmalert
#
# Topology on Docker bridge rs-lab-net (172.30.0.0/24):
#   - 3 CP + Agent nodes:   rs-lab-cp1 (172.30.0.11), rs-lab-cp2 (172.30.0.12), rs-lab-cp3 (172.30.0.13)
#   - 3 Agent-only nodes:   rs-lab-ag1 (172.30.0.21), rs-lab-ag2 (172.30.0.22), rs-lab-ag3 (172.30.0.23)
#   - Observability stack:  rs-lab-vm  (172.30.0.30, host :18428)
#                           rs-lab-vl  (172.30.0.31, host :19428)
#                           rs-lab-vmalert (172.30.0.32, host :18880)
#   - Web UI (BFF + SPA):   rs-lab-ui  (172.30.0.40, host http://127.0.0.1:8080)
#
# Usage:
#   ./deploy/compose/fault-lab.sh up
#   ./deploy/compose/fault-lab.sh status
#   ./deploy/compose/fault-lab.sh down
#   ./deploy/compose/fault-lab.sh netem <container> <tc-netem-args...>   # e.g. netem rs-lab-ag1 loss 25% delay 60ms 15ms
#   ./deploy/compose/fault-lab.sh mtu <container> <mtu>                  # e.g. mtu rs-lab-ag2 1360
#   ./deploy/compose/fault-lab.sh partition <container> <peer-ip>        # drop traffic to/from peer-ip
#   ./deploy/compose/fault-lab.sh heal [container]                       # clear tc/iptables/mtu faults
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LAB_DIR="${LAB_DIR:-/tmp/routesight-fault-lab}"
NET_NAME="rs-lab-net"
SUBNET="172.30.0.0/24"
LAB_IMAGE="${LAB_IMAGE:-routesight-lab:local}"

ADMIN_TOKEN="${ROUTESIGHT_UI_ADMIN_TOKEN:-routesight-lab-admin}"
VIEWER_TOKEN="${ROUTESIGHT_UI_VIEWER_TOKEN:-routesight-lab-viewer}"
UI_PORT="${ROUTESIGHT_UI_PORT:-8090}"

ALL_CONTAINERS=(rs-lab-cp1 rs-lab-cp2 rs-lab-cp3 rs-lab-ag1 rs-lab-ag2 rs-lab-ag3 rs-lab-vm rs-lab-vl rs-lab-vmalert rs-lab-ui)
NODE_CONTAINERS=(rs-lab-cp1 rs-lab-cp2 rs-lab-cp3 rs-lab-ag1 rs-lab-ag2 rs-lab-ag3)

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) GOARCH="arm64" ;;
  x86_64|amd64)  GOARCH="amd64" ;;
  *) echo "ERROR: unsupported arch $ARCH" >&2; exit 1 ;;
esac

cmd_down() {
  echo "==> Tearing down RouteSight fault-injection lab..."
  docker rm -f "${ALL_CONTAINERS[@]}" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  docker volume rm rs-lab-run >/dev/null 2>&1 || true
  rm -rf "$LAB_DIR"
  echo "    Cleaned up containers, network $NET_NAME, volume rs-lab-run, and $LAB_DIR."
}

cmd_status() {
  echo "==> Containers"
  docker ps -a --filter "name=^/rs-lab-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
  echo ""
  echo "==> Raft Cluster Status (probing cp-1..3)"
  for c in rs-lab-cp1 rs-lab-cp2 rs-lab-cp3; do
    if docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; then
      printf "  [%s] " "$c"
      idx="${c#rs-lab-cp}"
      docker exec "$c" /work/bin/routesight --host-admin-socket "/shared-run/cp-${idx}/admin.sock" cp cluster status 2>&1 | tr '\n' ' ' || true
      echo ""
    else
      echo "  [$c] NOT RUNNING"
    fi
  done
  echo ""
  echo "==> Active Faults (tc / iptables)"
  for c in "${NODE_CONTAINERS[@]}"; do
    if docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; then
      tc_out="$(docker exec "$c" tc qdisc show dev eth0 2>/dev/null | grep -E 'netem|tbf' || true)"
      ipt_out="$(docker exec "$c" iptables -S 2>/dev/null | grep -E 'DROP|REJECT' || true)"
      mtu_out="$(docker exec "$c" ip link show dev eth0 2>/dev/null | awk '/mtu/{for(i=1;i<=NF;i++) if($i=="mtu") print $(i+1)}')"
      if [[ -n "$tc_out" || -n "$ipt_out" || "$mtu_out" != "1500" ]]; then
        echo "  [$c] mtu=$mtu_out tc=${tc_out:-none} ipt=${ipt_out:-none}"
      fi
    fi
  done
}

cmd_netem() {
  local target="$1"; shift
  docker exec -u 0 "$target" tc qdisc replace dev eth0 root netem "$@"
  echo "==> Applied netem on $target: $*"
}

cmd_mtu() {
  local target="$1" mtu="$2"
  docker exec -u 0 "$target" ip link set dev eth0 mtu "$mtu"
  echo "==> Set MTU on $target eth0 to $mtu"
}

cmd_partition() {
  local target="$1" peer_ip="$2"
  docker exec -u 0 "$target" iptables -A INPUT -s "$peer_ip" -j DROP
  docker exec -u 0 "$target" iptables -A OUTPUT -d "$peer_ip" -j DROP
  echo "==> Partitioned $target <-> $peer_ip via iptables DROP"
}

cmd_heal() {
  local targets=("${NODE_CONTAINERS[@]}")
  if [[ $# -ge 1 ]]; then
    targets=("$1")
  fi
  for c in "${targets[@]}"; do
    if docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; then
      docker exec -u 0 "$c" sh -c 'tc qdisc del dev eth0 root 2>/dev/null || true; iptables -F 2>/dev/null || true; ip link set dev eth0 mtu 1500 2>/dev/null || true'
    fi
  done
  echo "==> Healed network faults on: ${targets[*]}"
}

cmd_up() {
  cmd_down >/dev/null 2>&1 || true

  echo "==> 1. Building embedded SPA + static linux/$GOARCH routesight & routesight-ui binaries"
  mkdir -p "$LAB_DIR"/{bin,pki,configs,logs,run/cp-1,run/cp-2,run/cp-3}
  chmod 0777 "$LAB_DIR/run" "$LAB_DIR/run/cp-1" "$LAB_DIR/run/cp-2" "$LAB_DIR/run/cp-3" "$LAB_DIR/logs"

  if [[ "${SKIP_BUILD:-0}" != "1" ]]; then
    if [[ ! -f "$REPO_ROOT/go/internal/bff/static/dist/index.html" ]]; then
      (cd "$REPO_ROOT/ui" && npm run build:embed)
    fi
    (cd "$REPO_ROOT/go" && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$LAB_DIR/bin/routesight" ./cmd/routesight)
    (cd "$REPO_ROOT/go" && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$LAB_DIR/bin/routesight-ui" ./cmd/routesight-ui)
  else
    cp "$PREBUILT_DIR/routesight" "$LAB_DIR/bin/routesight"
    cp "$PREBUILT_DIR/routesight-ui" "$LAB_DIR/bin/routesight-ui"
  fi
  chmod +x "$LAB_DIR/bin/routesight" "$LAB_DIR/bin/routesight-ui"

  echo "==> 2. Generating separate Cluster CA + API CA + mTLS PKI + shared master.key"
  (
    cd "$LAB_DIR/pki"
    # Cluster CA (dedicated Raft peer transport trust root)
    openssl ecparam -name prime256v1 -genkey -noout -out cluster-ca.key
    openssl req -x509 -new -key cluster-ca.key -sha256 -days 7 -subj "/CN=routesight-lab-cluster-ca" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out cluster-ca.pem

    # API CA (CP API servers, agents, admin CLI, VM/VL TLS)
    openssl ecparam -name prime256v1 -genkey -noout -out api-ca.key
    openssl req -x509 -new -key api-ca.key -sha256 -days 7 -subj "/CN=routesight-lab-api-ca" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out api-ca.pem

    mkleaf() {
      local ca="$1" name="$2" san="$3" days="${4:-1}"
      openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
      openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
      printf "subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n" "$san" >"$name.ext"
      openssl x509 -req -in "$name.csr" -CA "$ca.pem" -CAkey "$ca.key" -CAcreateserial -out "$name.pem" -days "$days" -sha256 -extfile "$name.ext" 2>/dev/null
      chmod 0644 "$name.pem" "$name.key"
    }

    # CP cluster transport certs (Cluster CA)
    mkleaf cluster-ca cp-1-cluster "DNS:cp-1.cluster.routesight.local,IP:172.30.0.11" 5
    mkleaf cluster-ca cp-2-cluster "DNS:cp-2.cluster.routesight.local,IP:172.30.0.12" 5
    mkleaf cluster-ca cp-3-cluster "DNS:cp-3.cluster.routesight.local,IP:172.30.0.13" 5

    # CP API server certs (API CA)
    mkleaf api-ca cp-1-api "DNS:cp.routesight.local,DNS:cp-1.api.routesight.local,IP:172.30.0.11" 5
    mkleaf api-ca cp-2-api "DNS:cp.routesight.local,DNS:cp-2.api.routesight.local,IP:172.30.0.12" 5
    mkleaf api-ca cp-3-api "DNS:cp.routesight.local,DNS:cp-3.api.routesight.local,IP:172.30.0.13" 5

    # Admin client cert (< 24h writer_cert_max_lifetime cap -> 1 day, host_policy sets 48h for lab longevity)
    mkleaf api-ca admin "DNS:admin.routesight.local,URI:cli:lab-admin:admin" 1

    # 6 Agent client certs (3 co-located on CP nodes + 3 standalone agent-only nodes)
    mkleaf api-ca agent-cp-1    "DNS:cp-1.agents.routesight.local" 5
    mkleaf api-ca agent-cp-2    "DNS:cp-2.agents.routesight.local" 5
    mkleaf api-ca agent-cp-3    "DNS:cp-3.agents.routesight.local" 5
    mkleaf api-ca agent-agent-1 "DNS:agent-1.agents.routesight.local" 5
    mkleaf api-ca agent-agent-2 "DNS:agent-2.agents.routesight.local" 5
    mkleaf api-ca agent-agent-3 "DNS:agent-3.agents.routesight.local" 5

    # VictoriaMetrics & VictoriaLogs TLS certs
    mkleaf api-ca vm "DNS:vm.routesight.local,IP:172.30.0.30,IP:127.0.0.1" 5
    mkleaf api-ca vl "DNS:vl.routesight.local,IP:172.30.0.31,IP:127.0.0.1" 5

    # Shared 32-byte CP AES-256-GCM master key (all 3 Raft voters must share the same master key)
    openssl rand 32 > master.key
    chmod 0644 cluster-ca.pem api-ca.pem master.key
  )

  echo "==> 3. Creating Docker bridge network $NET_NAME ($SUBNET) & shared Unix socket volume rs-lab-run"
  docker network create --subnet="$SUBNET" "$NET_NAME" >/dev/null
  docker volume create rs-lab-run >/dev/null

  echo "==> 4. Starting VictoriaMetrics, VictoriaLogs, and vmalert (TLS 1.3)"
  docker run -d --name rs-lab-vm --network "$NET_NAME" --ip 172.30.0.30 \
    -p 127.0.0.1:18428:8428 \
    -v "$LAB_DIR:/work:ro" \
    victoriametrics/victoria-metrics:v1.140.0 \
    -storageDataPath=/tmp/vm-data -search.latencyOffset=1s -httpListenAddr=:8428 \
    -tls -tlsCertFile=/work/pki/vm.pem -tlsKeyFile=/work/pki/vm.key >/dev/null

  docker run -d --name rs-lab-vl --network "$NET_NAME" --ip 172.30.0.31 \
    -p 127.0.0.1:19428:9428 \
    -v "$LAB_DIR:/work:ro" \
    victoriametrics/victoria-logs:v1.50.0 \
    -storageDataPath=/tmp/vl-data -httpListenAddr=:9428 \
    -tls -tlsCertFile=/work/pki/vl.pem -tlsKeyFile=/work/pki/vl.key >/dev/null

  docker run -d --name rs-lab-vmalert --network "$NET_NAME" --ip 172.30.0.32 \
    -p 127.0.0.1:18880:8880 \
    -v "$LAB_DIR/pki:/pki:ro" \
    -v "$REPO_ROOT/dashboards/alerts:/etc/vmalert/rules:ro" \
    victoriametrics/vmalert:v1.140.0 \
    -rule=/etc/vmalert/rules/*.yaml \
    -datasource.url=https://172.30.0.30:8428 -datasource.tlsCAFile=/pki/api-ca.pem \
    -remoteWrite.url=https://172.30.0.30:8428 -remoteWrite.tlsCAFile=/pki/api-ca.pem \
    -remoteRead.url=https://172.30.0.30:8428 -remoteRead.tlsCAFile=/pki/api-ca.pem \
    -notifier.blackhole=true -evaluationInterval=10s -httpListenAddr=:8880 >/dev/null

  echo "==> 5. Writing HostPolicy, CP configs (cp-1..3), Inventory sources, and 6-node Full-Mesh config"
  cat >"$LAB_DIR/configs/host-policy.yaml" <<'EOF'
kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, 65532]
writer_cert_max_lifetime: 48h
egress_relaxable:
  - "172.30.0.0/24"
cluster_peers:
  - node_id: cp-1
    address: "172.30.0.11:9444"
    san: "dns:cp-1.cluster.routesight.local"
  - node_id: cp-2
    address: "172.30.0.12:9444"
    san: "dns:cp-2.cluster.routesight.local"
  - node_id: cp-3
    address: "172.30.0.13:9444"
    san: "dns:cp-3.cluster.routesight.local"
principals:
  admins: ["dns:admin.routesight.local", "uri:cli:{name}:admin"]
  operators: ["uri:cli:{name}"]
  inventory: ["uri:inventory:{name}"]
  agents: ["dns:{name}.agents.routesight.local"]
EOF

  for idx in 1 2 3; do
    ip="172.30.0.1${idx}"
    cat >"$LAB_DIR/configs/cp-${idx}.yaml" <<EOF
kind: CPConfig
schema_version: 1
node_id: cp-${idx}
state_dir: /var/lib/routesight-cp
runtime_dir: /shared-run/cp-${idx}
master_key_path: /var/lib/routesight-cp/master.key
host_policy_path: /etc/routesight-cp/host-policy.yaml
cert_path: /etc/routesight-cp/api.pem
key_path: /etc/routesight-cp/api.key
trust_bundle_path: /etc/routesight-cp/api-ca.pem
cluster_bind: "0.0.0.0:9444"
cluster_advertise: "${ip}:9444"
cluster_cert_path: /etc/routesight-cp/cluster.pem
cluster_key_path: /etc/routesight-cp/cluster.key
cluster_trust_path: /etc/routesight-cp/cluster-ca.pem
metrics_push:
  endpoint: "https://172.30.0.30:8428/api/v1/write"
  flush_interval: 2s
  trust_bundle: /etc/routesight-cp/api-ca.pem
audit_log:
  dir: /var/lib/routesight-cp/audit
  forward_endpoint: "https://172.30.0.31:9428/insert/jsonline"
  trust_bundle: /etc/routesight-cp/api-ca.pem
api_listeners:
  - name: public-mtls
    network: tcp
    address: "0.0.0.0:9443"
    auth_mode: mtls
    allowed_services: [routesight.v1.ControlPlane, routesight.v1.PSKService]
  - name: host-admin-unix
    network: unix
    address: /shared-run/cp-${idx}/admin.sock
    auth_mode: local_uid
    socket_mode: "0600"
    allowed_services: [routesight.v1.HostAdmin, routesight.v1.ControlPlane, routesight.v1.PSKService]
EOF
  done

  cat >"$LAB_DIR/configs/inventory-cp-nodes.yaml" <<'EOF'
kind: Inventory
schema_version: 1
agents:
  cp-1:
    labels: {role: cp, mesh: full, zone: az-1}
    advertised_endpoints:
      default:  {address: "172.30.0.11"}
      udp_hmac: {address: "172.30.0.11", port: 19400}
      tcp_hmac: {address: "172.30.0.11", port: 19401}
  cp-2:
    labels: {role: cp, mesh: full, zone: az-2}
    advertised_endpoints:
      default:  {address: "172.30.0.12"}
      udp_hmac: {address: "172.30.0.12", port: 19400}
      tcp_hmac: {address: "172.30.0.12", port: 19401}
  cp-3:
    labels: {role: cp, mesh: full, zone: az-3}
    advertised_endpoints:
      default:  {address: "172.30.0.13"}
      udp_hmac: {address: "172.30.0.13", port: 19400}
      tcp_hmac: {address: "172.30.0.13", port: 19401}
EOF

  cat >"$LAB_DIR/configs/inventory-agent-nodes.yaml" <<'EOF'
kind: Inventory
schema_version: 1
agents:
  agent-1:
    labels: {role: agent, mesh: full, zone: az-1}
    advertised_endpoints:
      default:  {address: "172.30.0.21"}
      udp_hmac: {address: "172.30.0.21", port: 19400}
      tcp_hmac: {address: "172.30.0.21", port: 19401}
  agent-2:
    labels: {role: agent, mesh: full, zone: az-2}
    advertised_endpoints:
      default:  {address: "172.30.0.22"}
      udp_hmac: {address: "172.30.0.22", port: 19400}
      tcp_hmac: {address: "172.30.0.22", port: 19401}
  agent-3:
    labels: {role: agent, mesh: full, zone: az-3}
    advertised_endpoints:
      default:  {address: "172.30.0.23"}
      udp_hmac: {address: "172.30.0.23", port: 19400}
      tcp_hmac: {address: "172.30.0.23", port: 19401}
EOF

  cat >"$LAB_DIR/configs/mesh.yaml" <<'EOF'
kind: MeshConfig
schema_version: 1
limits:
  max_probes_per_agent: 256
  max_instances_per_agent: 2048
  max_pps_per_agent: 1000
  max_triggers_per_probe: 8
  max_trigger_chain_depth: 4
  max_trigger_window: 5m
address_sets:
  lab_mesh:
    - "172.30.0.0/24"
egress_policy:
  egress_denylist_exclude:
    - "@lab_mesh"
  allow:
    - "@lab_mesh"
listeners:
  udp_hmac:
    protocol: udp
    bind: "0.0.0.0"
    port: 19400
    auth: hmac
    replay_state_total: 16384
    replay_state_per_source: 64
    agent_selector:
      mesh: full
  tcp_hmac:
    protocol: tcp
    bind: "0.0.0.0"
    port: 19401
    auth: hmac
    max_conns: 512
    idle_timeout: 5m
    agent_selector:
      mesh: full
probes:
  icmp_mesh:
    type: icmp
    interval: 1s
    timeout: 500ms
    payload_bytes: 56
    log_icmp_anomaly_events: true
    labels: {plane: underlay}
  udp_mesh:
    type: udp_twoway
    interval: 1s
    timeout: 500ms
    auth: hmac
    listener_ref: udp_hmac
    burst_size: 2
    burst_spacing: 20ms
    labels: {plane: underlay}
  tcp_mesh:
    type: tcp
    interval: 2s
    timeout: 1s
    app_ping: true
    auth: hmac
    listener_ref: tcp_hmac
    labels: {plane: transport}
  path_diag:
    type: path
    interval: 30s
    timeout: 2s
    max_hops: 16
    path_protocol: udp
    on_demand_only: true
    labels: {plane: diagnostic}
  pmtud_diag:
    type: pmtud
    interval: 60s
    timeout: 2s
    min_mtu: 1200
    max_mtu: 1500
    on_demand_only: true
    labels: {plane: diagnostic}
triggers:
  loss_to_path:
    source_probe: icmp_mesh
    target_probe: path_diag
    condition: 'loss_ratio("30s") > 0.05 && count("30s") >= 5'
    cooldown: 30s
    max_per_hour: 30
    pin_dst_addr: true
  jitter_to_pmtud:
    source_probe: udp_mesh
    target_probe: pmtud_diag
    condition: 'quantile("ipdv_upstream_ms", 0.95, "30s") > 25 || loss_ratio("30s") > 0.10'
    cooldown: 45s
    max_per_hour: 30
    pin_dst_addr: true
  tcp_fail_to_path:
    source_probe: tcp_mesh
    target_probe: path_diag
    condition: 'consecutive_losses >= 2'
    cooldown: 30s
    max_per_hour: 30
    pin_dst_addr: true
test_sets:
  six_node_full_mesh:
    source_selector: {mesh: full}
    target_selector: {mesh: full}
    probes: [icmp_mesh, udp_mesh, tcp_mesh]
    triggers: [loss_to_path, jitter_to_pmtud, tcp_fail_to_path]
    labels: {mesh: six-node-lab}
EOF

  echo "==> 6. Launching 6 Linux node containers (3 CP+Agent, 3 Agent-only) with NET_ADMIN for fault injection"
  start_node_container() {
    local cname="$1" ip="$2" extra_vol="${3:-}"
    local vol_args=(-v "$LAB_DIR:/work")
    if [[ -n "$extra_vol" ]]; then
      vol_args+=(-v "$extra_vol")
    fi
    docker run -d --name "$cname" --hostname "$cname" \
      --network "$NET_NAME" --ip "$ip" \
      --cap-add=NET_ADMIN --cap-add=NET_RAW --cap-add=NET_BIND_SERVICE \
      --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP \
      "${vol_args[@]}" \
      --entrypoint sleep "$LAB_IMAGE" infinity >/dev/null
  }

  start_node_container rs-lab-cp1 172.30.0.11 "rs-lab-run:/shared-run"
  start_node_container rs-lab-cp2 172.30.0.12 "rs-lab-run:/shared-run"
  start_node_container rs-lab-cp3 172.30.0.13 "rs-lab-run:/shared-run"
  start_node_container rs-lab-ag1 172.30.0.21
  start_node_container rs-lab-ag2 172.30.0.22
  start_node_container rs-lab-ag3 172.30.0.23

  echo "==> 7. Starting 3 Control Plane daemons (UID 65532, 0 caps)"
  for idx in 1 2 3; do
    cname="rs-lab-cp${idx}"
    docker exec "$cname" sh -c "
      set -eu
      mkdir -p /etc/routesight-cp /var/lib/routesight-cp /shared-run/cp-${idx}
      cp /work/configs/host-policy.yaml /etc/routesight-cp/host-policy.yaml
      cp /work/configs/cp-${idx}.yaml /etc/routesight-cp/cp.yaml
      cp /work/pki/cp-${idx}-api.pem /etc/routesight-cp/api.pem
      cp /work/pki/cp-${idx}-api.key /etc/routesight-cp/api.key
      cp /work/pki/api-ca.pem /etc/routesight-cp/api-ca.pem
      cp /work/pki/cp-${idx}-cluster.pem /etc/routesight-cp/cluster.pem
      cp /work/pki/cp-${idx}-cluster.key /etc/routesight-cp/cluster.key
      cp /work/pki/cluster-ca.pem /etc/routesight-cp/cluster-ca.pem
      cp /work/pki/master.key /var/lib/routesight-cp/master.key
      chown -R 65532:65532 /etc/routesight-cp /var/lib/routesight-cp /shared-run/cp-${idx}
      chmod 0700 /etc/routesight-cp /var/lib/routesight-cp /shared-run/cp-${idx}
      chmod 0600 /etc/routesight-cp/*.key /etc/routesight-cp/host-policy.yaml /var/lib/routesight-cp/master.key
      nohup setpriv --reuid=65532 --regid=65532 --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        /work/bin/routesight serve --config /etc/routesight-cp/cp.yaml >/work/logs/cp-${idx}.log 2>&1 </dev/null &
    "
  done
  sleep 2

  echo "==> 8. Bootstrapping 3-voter Raft cluster (cp-1 leader + cp-2, cp-3 voters)"
  docker exec rs-lab-cp1 /work/bin/routesight --host-admin-socket /shared-run/cp-1/admin.sock cp cluster bootstrap
  sleep 1
  docker exec rs-lab-cp1 /work/bin/routesight --host-admin-socket /shared-run/cp-1/admin.sock cp cluster join cp-2 172.30.0.12:9444
  docker exec rs-lab-cp1 /work/bin/routesight --host-admin-socket /shared-run/cp-1/admin.sock cp cluster join cp-3 172.30.0.13:9444
  sleep 2

  echo "==> 9. Applying named inventory sources (cp-nodes, agent-nodes) + 6-node Full-Mesh config"
  docker exec rs-lab-cp1 /work/bin/routesight --endpoint unix:///shared-run/cp-1/admin.sock inventory apply --source cp-nodes -f /work/configs/inventory-cp-nodes.yaml
  docker exec rs-lab-cp1 /work/bin/routesight --endpoint unix:///shared-run/cp-1/admin.sock inventory apply --source agent-nodes -f /work/configs/inventory-agent-nodes.yaml
  docker exec rs-lab-cp1 /work/bin/routesight --endpoint unix:///shared-run/cp-1/admin.sock apply -f /work/configs/mesh.yaml

  echo "==> 10. Starting all 6 Agents (UID 65533, CAP_NET_RAW + CAP_NET_BIND_SERVICE, multi-CP failover)"
  start_agent() {
    local cname="$1" aid="$2"
    cat >"$LAB_DIR/configs/agent-${aid}.yaml" <<EOF
kind: AgentConfig
schema_version: 1
agent_id: ${aid}
cp_endpoints:
  - "172.30.0.11:9443"
  - "172.30.0.12:9443"
  - "172.30.0.13:9443"
server_name: cp.routesight.local
state_dir: /var/lib/routesight-agent
runtime_dir: /run/routesight-agent
admin_socket: /run/routesight-agent/admin.sock
cert_path: /etc/routesight-agent/agent.pem
key_path: /etc/routesight-agent/agent.key
trust_bundle_path: /etc/routesight-agent/api-ca.pem
metrics_push:
  endpoint: "https://172.30.0.30:8428/api/v1/write"
  flush_interval: 2s
  trust_bundle: /etc/routesight-agent/api-ca.pem
event_log:
  path: /var/lib/routesight-agent/events.jsonl
  forward_endpoint: "https://172.30.0.31:9428/insert/jsonline"
  trust_bundle: /etc/routesight-agent/api-ca.pem
EOF
    docker exec "$cname" sh -c "
      set -eu
      mkdir -p /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent
      cp /work/configs/agent-${aid}.yaml /etc/routesight-agent/agent.yaml
      cp /work/pki/agent-${aid}.pem /etc/routesight-agent/agent.pem
      cp /work/pki/agent-${aid}.key /etc/routesight-agent/agent.key
      cp /work/pki/api-ca.pem /etc/routesight-agent/api-ca.pem
      chown -R 65533:65533 /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent
      chmod 0700 /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent
      chmod 0600 /etc/routesight-agent/agent.key
      nohup setpriv --reuid=65533 --regid=65533 --clear-groups \
        --inh-caps=-all,+net_raw,+net_bind_service \
        --ambient-caps=-all,+net_raw,+net_bind_service \
        --bounding-set=-all,+net_raw,+net_bind_service \
        --no-new-privs \
        /work/bin/routesight agent --config /etc/routesight-agent/agent.yaml >/work/logs/agent-${aid}.log 2>&1 </dev/null &
    "
  }

  start_agent rs-lab-cp1 cp-1
  start_agent rs-lab-cp2 cp-2
  start_agent rs-lab-cp3 cp-3
  start_agent rs-lab-ag1 agent-1
  start_agent rs-lab-ag2 agent-2
  start_agent rs-lab-ag3 agent-3

  echo "==> 11. Starting RouteSight Web UI (3-CP leader failover + full bbolt HostAdmin + VM/VL + Token Auth)"
  docker run -d --name rs-lab-ui --network "$NET_NAME" --ip 172.30.0.40 \
    --user 65532:65532 \
    -p "127.0.0.1:${UI_PORT}:8080" \
    -v "$LAB_DIR:/work:ro" \
    -v "rs-lab-run:/shared-run" \
    --entrypoint /work/bin/routesight-ui "$LAB_IMAGE" \
    --listen 0.0.0.0:8080 \
    --auth-mode token \
    --admin-token "$ADMIN_TOKEN" \
    --viewer-token "$VIEWER_TOKEN" \
    --endpoint "unix:///shared-run/cp-1/admin.sock,unix:///shared-run/cp-2/admin.sock,unix:///shared-run/cp-3/admin.sock" \
    --vm-endpoint "https://172.30.0.30:8428" \
    --vl-endpoint "https://172.30.0.31:9428" \
    --observability-ca "/work/pki/api-ca.pem" >/dev/null

  sleep 4
  echo ""
  echo "======================================================================"
  echo "  RouteSight 6-Node HA Full-Mesh Fault-Injection Lab is UP"
  echo "======================================================================"
  echo "  Web UI URL:     http://127.0.0.1:${UI_PORT}"
  echo "  Auth Mode:      token (AEAD AES-256-GCM HttpOnly session cookie)"
  echo "  Admin Token:    ${ADMIN_TOKEN}"
  echo "  Viewer Token:   ${VIEWER_TOKEN}"
  echo "  VictoriaMetrics: https://127.0.0.1:18428 (TLS)"
  echo "  VictoriaLogs:    https://127.0.0.1:19428 (TLS)"
  echo "  vmalert UI:      http://127.0.0.1:18880"
  echo "  Lab state/logs:  ${LAB_DIR}"
  echo "======================================================================"
}

case "${1:-up}" in
  up)        cmd_up ;;
  down)      cmd_down ;;
  status)    cmd_status ;;
  netem)     shift; cmd_netem "$@" ;;
  mtu)       shift; cmd_mtu "$@" ;;
  partition) shift; cmd_partition "$@" ;;
  heal)      shift; cmd_heal "$@" ;;
  *)
    echo "Usage: $0 {up|down|status|netem|mtu|partition|heal}" >&2
    exit 2
    ;;
esac
