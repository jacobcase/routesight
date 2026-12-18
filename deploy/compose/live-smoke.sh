#!/usr/bin/env bash
# End-to-end Linux container smoke test for RouteSight v1:
#   - Verifies CP (UID 65532, 0 caps) and Agents (UID 65533, CAP_NET_RAW + CAP_NET_BIND_SERVICE, no_new_privs)
#   - Verifies AgentAdmin Unix socket (`routesight agent status`)
#   - Verifies on-wire ICMPv6 pseudo-header checksum over `ip6:ipv6-icmp` (`routesight probe icmp ::1`)
#   - Runs all 5 probe types (ICMP, UDP-HMAC, TCP-HMAC, Path, PMTUD) on ports < 1024
#   - Verifies private-CA TLS 1.3 HTTPS ingestion into real VictoriaMetrics v1.140.0 & VictoriaLogs v1.50.0
#
# Usage:
#   ./deploy/compose/live-smoke.sh
#   RUNTIME=docker ./deploy/compose/live-smoke.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if [[ -n "${RUNTIME:-}" ]]; then
  CTR="$RUNTIME"
elif command -v container >/dev/null 2>&1; then
  CTR="container"
elif command -v docker >/dev/null 2>&1; then
  CTR="docker"
else
  echo "ERROR: neither Apple 'container' nor 'docker' found in PATH" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) GOARCH="arm64" ;;
  x86_64|amd64)  GOARCH="amd64" ;;
  *) echo "ERROR: unsupported arch $ARCH" >&2; exit 1 ;;
esac

WORK="$(mktemp -d "${TMPDIR:-/tmp}/routesight-smoke.XXXXXX")"
mkdir -p "$WORK"/{pki,cp,edge1,edge2,bin}

cleanup() {
  if [[ "$CTR" == "container" ]]; then
    container delete -f rs-smoke-cp rs-smoke-edge1 rs-smoke-edge2 rs-smoke-vm rs-smoke-vl >/dev/null 2>&1 || true
  else
    "$CTR" rm -f rs-smoke-cp rs-smoke-edge1 rs-smoke-edge2 rs-smoke-vm rs-smoke-vl >/dev/null 2>&1 || true
    "$CTR" network rm rs-smoke-net >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

echo "==> [runtime=$CTR arch=linux/$GOARCH] Building static routesight binary + TLS query helper"
(cd "$REPO_ROOT/go" && GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$WORK/bin/routesight" ./cmd/routesight)

cat >"$WORK/vmquery.go" <<'GOEOF'
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: vmquery <ca.pem> <url>")
		os.Exit(2)
	}
	caPEM, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		fmt.Fprintln(os.Stderr, "bad CA pem")
		os.Exit(1)
	}
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := c.Get(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", resp.StatusCode, string(body))
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(body)
}
GOEOF
(cd "$WORK" && GOFLAGS="" GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$WORK/bin/vmquery" vmquery.go)
chmod +x "$WORK/bin/routesight" "$WORK/bin/vmquery"

NET_ARGS=()
if [[ "$CTR" == "docker" ]]; then
  "$CTR" network create rs-smoke-net >/dev/null
  NET_ARGS=(--network rs-smoke-net)
fi

echo "==> 1. Starting Linux containers for CP and 2 Agents"
"$CTR" run -d --name rs-smoke-cp    ${NET_ARGS[@]+"${NET_ARGS[@]}"} -v "$WORK:/work" ubuntu:24.04 sleep 600 >/dev/null
"$CTR" run -d --name rs-smoke-edge1 ${NET_ARGS[@]+"${NET_ARGS[@]}"} -v "$WORK:/work" ubuntu:24.04 sleep 600 >/dev/null
"$CTR" run -d --name rs-smoke-edge2 ${NET_ARGS[@]+"${NET_ARGS[@]}"} -v "$WORK:/work" ubuntu:24.04 sleep 600 >/dev/null

get_ip() {
  "$CTR" exec "$1" sh -c "hostname -I | awk '{print \$1}'"
}
CP_IP="$(get_ip rs-smoke-cp)"
E1_IP="$(get_ip rs-smoke-edge1)"
E2_IP="$(get_ip rs-smoke-edge2)"
SUBNET_PREFIX="$(echo "$CP_IP" | awk -F. '{print $1"."$2"."$3}')"
echo "    CP=$CP_IP  edge-1=$E1_IP  edge-2=$E2_IP"

echo "==> 2. Generating private CA, mTLS PKI, and TLS 1.3 certs for VictoriaMetrics & VictoriaLogs"
VM_SANS="DNS:vm.routesight.local,IP:127.0.0.1"
VL_SANS="DNS:vl.routesight.local,IP:127.0.0.1"
for i in $(seq 1 128); do
  VM_SANS="${VM_SANS},IP:${SUBNET_PREFIX}.${i}"
  VL_SANS="${VL_SANS},IP:${SUBNET_PREFIX}.${i}"
done

(
  cd "$WORK/pki"
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 2 -subj "/CN=routesight-smoke-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem

  mkleaf() {
    local name="$1" san="$2"
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
    printf "subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n" "$san" >"$name.ext"
    openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$name.pem" -days 1 -sha256 -extfile "$name.ext" 2>/dev/null
    chmod 0644 "$name.pem" "$name.key"
  }

  mkleaf cp    "DNS:cp.routesight.local,IP:$CP_IP"
  mkleaf admin "DNS:admin.routesight.local"
  mkleaf edge1 "DNS:edge-1.agents.routesight.local"
  mkleaf edge2 "DNS:edge-2.agents.routesight.local"
  mkleaf vm    "$VM_SANS"
  mkleaf vl    "$VL_SANS"
  chmod 0644 ca.pem
)

echo "==> 3. Starting VictoriaMetrics v1.140.0 & VictoriaLogs v1.50.0 over TLS"
"$CTR" run -d --name rs-smoke-vm ${NET_ARGS[@]+"${NET_ARGS[@]}"} -v "$WORK:/work" victoriametrics/victoria-metrics:v1.140.0 \
  -storageDataPath=/tmp/vm-data -search.latencyOffset=1s -httpListenAddr=:8428 \
  -tls -tlsCertFile=/work/pki/vm.pem -tlsKeyFile=/work/pki/vm.key >/dev/null

"$CTR" run -d --name rs-smoke-vl ${NET_ARGS[@]+"${NET_ARGS[@]}"} -v "$WORK:/work" victoriametrics/victoria-logs:v1.50.0 \
  -storageDataPath=/tmp/vl-data -httpListenAddr=:9428 \
  -tls -tlsCertFile=/work/pki/vl.pem -tlsKeyFile=/work/pki/vl.key >/dev/null

sleep 2
extract_ip() {
  if [[ "$CTR" == "docker" ]]; then
    "$CTR" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
  else
    "$CTR" inspect "$1" | python3 -c 'import json,re,sys; raw=sys.stdin.read(); d=json.loads(raw); entry=d[0] if isinstance(d,list) else d; nets=entry.get("networks") or []; addr=(nets[0].get("address","") if nets else "").split("/")[0]; m=re.search(r"\"(192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?:/\d+)?\"", raw); print(addr if addr else (m.group(1) if m else ""))'
  fi
}
VM_IP="$(extract_ip rs-smoke-vm)"
VL_IP="$(extract_ip rs-smoke-vl)"
echo "    VM=https://$VM_IP:8428  VL=https://$VL_IP:9428"

echo "==> 4. Starting Control Plane (UID 65532, 0 caps, no_new_privs)"
cat >"$WORK/cp/host-policy.yaml" <<EOF
kind: HostPolicy
schema_version: 1
serial: 1
host_admin_uids: [0, 65532]
writer_cert_max_lifetime: 48h
egress_relaxable: ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
principals:
  admins: ["dns:admin.routesight.local"]
  agents: ["dns:{name}.agents.routesight.local"]
EOF

cat >"$WORK/cp/cp.yaml" <<EOF
kind: CPConfig
schema_version: 1
node_id: cp-1
state_dir: /var/lib/routesight-cp
runtime_dir: /run/routesight-cp
master_key_path: /var/lib/routesight-cp/master.key
host_policy_path: /etc/routesight-cp/host-policy.yaml
cert_path: /etc/routesight-cp/cp.pem
key_path: /etc/routesight-cp/cp.key
trust_bundle_path: /etc/routesight-cp/ca.pem
metrics_push:
  endpoint: "https://$VM_IP:8428/api/v1/write"
  flush_interval: 1s
  trust_bundle: /etc/routesight-cp/ca.pem
audit_log:
  dir: /var/lib/routesight-cp/audit
  forward_endpoint: "https://$VL_IP:9428/insert/jsonline"
  trust_bundle: /etc/routesight-cp/ca.pem
api_listeners:
  - name: public-mtls
    network: tcp
    address: "0.0.0.0:9443"
    auth_mode: mtls
    allowed_services: [routesight.v1.ControlPlane, routesight.v1.PSKService]
  - name: host-admin-unix
    network: unix
    address: /run/routesight-cp/admin.sock
    auth_mode: local_uid
    socket_mode: "0600"
    allowed_services: [routesight.v1.HostAdmin, routesight.v1.ControlPlane, routesight.v1.PSKService]
EOF

"$CTR" exec rs-smoke-cp sh -c '
  set -eu
  mkdir -p /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp
  cp /work/cp/host-policy.yaml /work/cp/cp.yaml /work/pki/cp.pem /work/pki/cp.key /work/pki/ca.pem /etc/routesight-cp/
  cp /work/pki/admin.pem /work/pki/admin.key /etc/routesight-cp/
  chown -R 65532:65532 /etc/routesight-cp /var/lib/routesight-cp /run/routesight-cp
  chown 0:0 /etc/routesight-cp/admin.pem /etc/routesight-cp/admin.key
  chmod 0700 /var/lib/routesight-cp
  chmod 0600 /etc/routesight-cp/cp.key /etc/routesight-cp/host-policy.yaml /etc/routesight-cp/admin.key
  setpriv --reuid=65532 --regid=65532 --clear-groups --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    /work/bin/routesight cp master-key generate /var/lib/routesight-cp/master.key
  nohup setpriv --reuid=65532 --regid=65532 --clear-groups --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    /work/bin/routesight serve --config /etc/routesight-cp/cp.yaml >/work/cp/cp.log 2>&1 </dev/null &
'
sleep 2
"$CTR" exec rs-smoke-cp /work/bin/routesight --host-admin-socket /run/routesight-cp/admin.sock cp cluster bootstrap --reason 'live-smoke'
sleep 1

echo "==> 5. Applying Inventory + 5-probe MeshConfig + PSK rotation over mTLS"
cat >"$WORK/cp/inventory.yaml" <<EOF
kind: Inventory
schema_version: 1
agents:
  edge-1:
    labels: {role: edge}
    advertised_endpoints:
      default:  {address: "$E1_IP"}
      udp_hmac: {address: "$E1_IP", port: 940}
      tcp_hmac: {address: "$E1_IP", port: 941}
  edge-2:
    labels: {role: edge}
    advertised_endpoints:
      default:  {address: "$E2_IP"}
      udp_hmac: {address: "$E2_IP", port: 940}
      tcp_hmac: {address: "$E2_IP", port: 941}
EOF

cat >"$WORK/cp/mesh.yaml" <<EOF
kind: MeshConfig
schema_version: 1
egress_policy:
  egress_denylist_exclude: ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
  allow: ["@all"]
listeners:
  udp_hmac: {protocol: udp, bind: "0.0.0.0", port: 940, auth: hmac, agent_selector: {role: edge}}
  tcp_hmac: {protocol: tcp, bind: "0.0.0.0", port: 941, auth: hmac, agent_selector: {role: edge}}
probes:
  p1_icmp:  {type: icmp, interval: 500ms, timeout: 400ms}
  p2_udp:   {type: udp_twoway, interval: 500ms, timeout: 400ms, auth: hmac, listener_ref: udp_hmac}
  p3_tcp:   {type: tcp, interval: 500ms, timeout: 400ms, app_ping: true, auth: hmac, listener_ref: tcp_hmac}
  p6_path:  {type: path, interval: 1s, timeout: 800ms, max_hops: 4}
  p7_pmtud: {type: pmtud, interval: 1s, timeout: 800ms, min_mtu: 1280, max_mtu: 1500}
test_sets:
  full_mesh:
    source_selector: {role: edge}
    target_selector: {role: edge}
    probes: [p1_icmp, p2_udp, p3_tcp, p6_path, p7_pmtud]
EOF

MTLS_FLAGS="--endpoint $CP_IP:9443 --server-name cp.routesight.local --cert /etc/routesight-cp/admin.pem --key /etc/routesight-cp/admin.key --trust-bundle /etc/routesight-cp/ca.pem"
"$CTR" exec rs-smoke-cp sh -c "/work/bin/routesight $MTLS_FLAGS inventory apply -f /work/cp/inventory.yaml"
"$CTR" exec rs-smoke-cp sh -c "/work/bin/routesight $MTLS_FLAGS apply -f /work/cp/mesh.yaml"
"$CTR" exec rs-smoke-cp sh -c "/work/bin/routesight $MTLS_FLAGS psk rotate --yes --reason 'live-smoke'"

echo "==> 6. Starting edge-1 & edge-2 Agents (UID 65533, CapEff=0x2400, NoNewPrivs=1)"
start_agent() {
  local cname="$1" aid="$2" certbase="$3"
  cat >"$WORK/$certbase/agent.yaml" <<EOF
kind: AgentConfig
schema_version: 1
agent_id: $aid
cp_endpoints: ["$CP_IP:9443"]
server_name: cp.routesight.local
state_dir: /var/lib/routesight-agent
runtime_dir: /run/routesight-agent
admin_socket: /run/routesight-agent/admin.sock
cert_path: /etc/routesight-agent/$certbase.pem
key_path: /etc/routesight-agent/$certbase.key
trust_bundle_path: /etc/routesight-agent/ca.pem
metrics_push:
  endpoint: "https://$VM_IP:8428/api/v1/write"
  flush_interval: 1s
  trust_bundle: /etc/routesight-agent/ca.pem
event_log:
  path: /var/lib/routesight-agent/events.jsonl
  forward_endpoint: "https://$VL_IP:9428/insert/jsonline"
  trust_bundle: /etc/routesight-agent/ca.pem
EOF
  "$CTR" exec "$cname" sh -c "
    set -eu
    mkdir -p /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent
    cp /work/$certbase/agent.yaml /work/pki/$certbase.pem /work/pki/$certbase.key /work/pki/ca.pem /etc/routesight-agent/
    chown -R 65533:65533 /etc/routesight-agent /var/lib/routesight-agent /run/routesight-agent
    chmod 0700 /var/lib/routesight-agent
    chmod 0600 /etc/routesight-agent/$certbase.key
    nohup setpriv --reuid=65533 --regid=65533 --clear-groups \
      --inh-caps=-all,+net_raw,+net_bind_service \
      --ambient-caps=-all,+net_raw,+net_bind_service \
      --bounding-set=-all,+net_raw,+net_bind_service \
      --no-new-privs \
      /work/bin/routesight agent --config /etc/routesight-agent/agent.yaml >/work/$certbase/agent.log 2>&1 </dev/null &
  "
}

start_agent rs-smoke-edge1 edge-1 edge1
start_agent rs-smoke-edge2 edge-2 edge2
sleep 6

echo "==> 7. Verifying Linux UID/capability isolation, AgentAdmin socket, and ICMPv6 pseudo-header checksum"
"$CTR" exec rs-smoke-cp sh -c '
  set -eu
  pid="$(pidof routesight)"
  [ -n "$pid" ]
  grep -Eq "^Uid:[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532" "/proc/$pid/status"
  grep -Eq "^CapEff:[[:space:]]+0000000000000000" "/proc/$pid/status"
  grep -Eq "^NoNewPrivs:[[:space:]]+1" "/proc/$pid/status"
'
"$CTR" exec rs-smoke-edge1 sh -c '
  set -eu
  pid="$(pidof routesight)"
  [ -n "$pid" ]
  grep -Eq "^Uid:[[:space:]]+65533[[:space:]]+65533[[:space:]]+65533[[:space:]]+65533" "/proc/$pid/status"
  grep -Eq "^CapEff:[[:space:]]+0000000000002400" "/proc/$pid/status"
  grep -Eq "^CapBnd:[[:space:]]+0000000000002400" "/proc/$pid/status"
  grep -Eq "^CapAmb:[[:space:]]+0000000000002400" "/proc/$pid/status"
  grep -Eq "^NoNewPrivs:[[:space:]]+1" "/proc/$pid/status"
  /work/bin/routesight agent status --agent-socket /run/routesight-agent/admin.sock --json | grep -Eq "\"agent_id\":[[:space:]]*\"edge-1\""
  # On-wire ICMPv6 pseudo-header checksum verification under UID 65533 + CAP_NET_RAW:
  setpriv --reuid=65533 --regid=65533 --clear-groups \
    --inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw --bounding-set=-all,+net_raw --no-new-privs \
    /work/bin/routesight probe icmp ::1 --count 2 --json | grep -Eq "\"success\":[[:space:]]*true"
'

echo "==> 8. Querying VictoriaMetrics (PromQL) & VictoriaLogs (LogsQL) over TLS 1.3"
vmq() {
  "$CTR" exec rs-smoke-cp /work/bin/vmquery /etc/routesight-cp/ca.pem "$1"
}
vmq "https://$VM_IP:8428/internal/force_flush" >/dev/null || true
sleep 1

PROBE_OK="$(vmq "https://$VM_IP:8428/prometheus/api/v1/query?query=count(routesight_replies_received_total)" | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)')"
CP_LEADER="$(vmq "https://$VM_IP:8428/prometheus/api/v1/query?query=routesight_cp_raft_leader" | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else 0)')"
AUDIT_CNT="$(vmq "https://$VL_IP:9428/select/logsql/query?query=service%3Aaudit" | wc -l | tr -d ' ')"
EVENT_CNT="$(vmq "https://$VL_IP:9428/select/logsql/query?query=service%3Aevents" | wc -l | tr -d ' ')"

echo "SMOKE SUMMARY: cp_leader=$CP_LEADER ok_probe_series=$PROBE_OK audit_log_records=$AUDIT_CNT agent_event_records=$EVENT_CNT icmpv6_checksum=ok"

test "$CP_LEADER" = "1"
test "$PROBE_OK" -ge 6
test "$AUDIT_CNT" -ge 4
test "$EVENT_CNT" -ge 4
echo "ALL LIVE SMOKE ASSERTIONS PASSED"
