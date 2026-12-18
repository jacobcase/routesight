#!/usr/bin/env bash
# End-to-end Kubernetes smoke test for deploy/k8s/ on a local multi-node `kind` cluster.
#
# Requirements: docker, kind, kubectl, openssl
# Usage:
#   ./deploy/k8s/kind-smoke.sh
#   KEEP_CLUSTER=1 ./deploy/k8s/kind-smoke.sh   # leave kind cluster running for inspection
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-routesight-smoke}"
IMAGE="${IMAGE:-ghcr.io/jacobcase/routesight:v0.1.0-alpha.1}"
KEEP_CLUSTER="${KEEP_CLUSTER:-0}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/routesight-k8s-smoke.XXXXXX")"

for bin in docker kind kubectl openssl; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: required command '$bin' not found" >&2; exit 1; }
done

cleanup() {
  rm -rf "$WORK"
  if [[ "$KEEP_CLUSTER" != "1" ]]; then
    echo "==> Cleaning up kind cluster '$CLUSTER_NAME'"
    kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
  else
    echo "==> KEEP_CLUSTER=1 set; cluster '$CLUSTER_NAME' left running (delete with: kind delete cluster --name $CLUSTER_NAME)"
  fi
}
trap cleanup EXIT

echo "==> 1. Creating 3-node kind cluster '$CLUSTER_NAME' (1 control-plane + 2 workers)"
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
cat >"$WORK/kind-config.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF
kind create cluster --name "$CLUSTER_NAME" --config "$WORK/kind-config.yaml" --wait 120s
KCTX="kind-$CLUSTER_NAME"

echo "==> 2. Pulling and loading container image '$IMAGE' into kind"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker pull "$IMAGE"
fi
kind load docker-image "$IMAGE" --name "$CLUSTER_NAME"

echo "==> 3. Minting dev PKI + master.key Secrets"
mkdir -p "$WORK/pki"
(
  cd "$WORK/pki"
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -new -x509 -key ca.key -out ca.crt -days 30 -subj "/CN=routesight-k8s-smoke-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

  mkleaf() {
    local name="$1" sans="$2"
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -out "$name.csr" -subj "/CN=$name"
    cat >"$name.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$sans
EXT
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out "$name.crt" -days 2 -extfile "$name.ext" 2>/dev/null
  }

  mkleaf cp "DNS:cp.routesight.local,DNS:routesight-cp,DNS:routesight-cp.routesight.svc.cluster.local,DNS:routesight-cp-0.routesight-cp.routesight.svc.cluster.local"
)
openssl rand 32 >"$WORK/master.key"

WORKER_NODES=()
while IFS= read -r node; do
  [[ -n "$node" ]] && WORKER_NODES+=("$node")
done < <(kubectl --context "$KCTX" get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
if [[ "${#WORKER_NODES[@]}" -lt 2 ]]; then
  echo "ERROR: expected at least 2 worker nodes, found ${#WORKER_NODES[@]}" >&2
  exit 1
fi

AGENT_SECRET_ARGS=(--from-file=ca.crt="$WORK/pki/ca.crt")
for node in "${WORKER_NODES[@]}"; do
  (
    cd "$WORK/pki"
    openssl ecparam -name prime256v1 -genkey -noout -out "$node.key"
    openssl req -new -key "$node.key" -out "$node.csr" -subj "/CN=$node"
    cat >"$node.ext" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=DNS:${node}.agents.routesight.local
EXT
    openssl x509 -req -in "$node.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
      -out "$node.crt" -days 7 -extfile "$node.ext" 2>/dev/null
  )
  AGENT_SECRET_ARGS+=(--from-file="${node}.crt=$WORK/pki/${node}.crt" --from-file="${node}.key=$WORK/pki/${node}.key")
done

kubectl --context "$KCTX" apply -f "$ROOT/deploy/k8s/namespace.yaml"
kubectl --context "$KCTX" -n routesight create secret generic routesight-cp-tls \
  --from-file=tls.crt="$WORK/pki/cp.crt" \
  --from-file=tls.key="$WORK/pki/cp.key" \
  --from-file=ca.crt="$WORK/pki/ca.crt"
kubectl --context "$KCTX" -n routesight create secret generic routesight-cp-master-key \
  --from-file=master.key="$WORK/master.key"
kubectl --context "$KCTX" -n routesight create secret generic routesight-agent-certs \
  "${AGENT_SECRET_ARGS[@]}"

echo "==> 4. Applying deploy/k8s Kustomize manifests & bootstrapping single-node CP"
kubectl --context "$KCTX" apply -k "$ROOT/deploy/k8s"
if ! kubectl --context "$KCTX" -n routesight wait --for=jsonpath='{.status.containerStatuses[0].started}'=true pod/routesight-cp-0 --timeout=120s; then
  kubectl --context "$KCTX" -n routesight get pods -o wide || true
  kubectl --context "$KCTX" -n routesight describe pod/routesight-cp-0 || true
  kubectl --context "$KCTX" -n routesight logs pod/routesight-cp-0 --all-containers --tail=80 || true
  exit 1
fi
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- \
  /usr/local/bin/routesight --endpoint unix:///run/routesight-cp/admin.sock cp cluster bootstrap --reason "k8s-smoke"
kubectl --context "$KCTX" -n routesight rollout status statefulset/routesight-cp --timeout=120s
if ! kubectl --context "$KCTX" -n routesight rollout status daemonset/routesight-agent --timeout=120s; then
  kubectl --context "$KCTX" -n routesight get pods -o wide || true
  kubectl --context "$KCTX" -n routesight describe pods -l app.kubernetes.io/name=routesight-agent || true
  kubectl --context "$KCTX" -n routesight logs -l app.kubernetes.io/name=routesight-agent --all-containers --tail=50 || true
  exit 1
fi

echo "==> 5. Applying Inventory + MeshConfig + PSK rotation via CP local admin socket"
{
  echo "kind: Inventory"
  echo "schema_version: 1"
  echo "agents:"
  for node in "${WORKER_NODES[@]}"; do
    ip="$(kubectl --context "$KCTX" get node "$node" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
    cat <<EOF
  ${node}:
    labels: {role: k8s-node}
    advertised_endpoints:
      default:  {address: "${ip}"}
      udp_hmac: {address: "${ip}", port: 19400}
      tcp_hmac: {address: "${ip}", port: 19401}
EOF
  done
} >"$WORK/inventory.yaml"

kubectl --context "$KCTX" -n routesight exec -i routesight-cp-0 -- sh -c 'cat > /tmp/inventory.yaml' <"$WORK/inventory.yaml"
kubectl --context "$KCTX" -n routesight exec -i routesight-cp-0 -- sh -c 'cat > /tmp/mesh.yaml' <"$ROOT/deploy/k8s/examples/mesh.yaml"
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- \
  /usr/local/bin/routesight --endpoint unix:///run/routesight-cp/admin.sock inventory apply -f /tmp/inventory.yaml
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- \
  /usr/local/bin/routesight --endpoint unix:///run/routesight-cp/admin.sock apply -f /tmp/mesh.yaml
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- \
  /usr/local/bin/routesight --endpoint unix:///run/routesight-cp/admin.sock psk rotate --yes --reason "k8s-smoke"

echo "==> 6. Waiting for agents to fetch bundle and execute cross-node probes"
sleep 8

echo "==> 7. Verifying Linux UID/capability isolation on CP and Agent pods"
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- sh -c '
  set -eu
  pid="$(pidof routesight)"
  grep -Eq "^Uid:[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532" "/proc/$pid/status"
  grep -Eq "^CapEff:[[:space:]]+0000000000000000" "/proc/$pid/status"
  grep -Eq "^NoNewPrivs:[[:space:]]+1" "/proc/$pid/status"
'

AGENT_PODS=()
while IFS= read -r pod; do
  [[ -n "$pod" ]] && AGENT_PODS+=("$pod")
done < <(kubectl --context "$KCTX" -n routesight get pods -l app.kubernetes.io/name=routesight-agent -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
for pod in "${AGENT_PODS[@]}"; do
  kubectl --context "$KCTX" -n routesight exec -c agent "$pod" -- sh -c '
    set -eu
    pid="$(pidof routesight)"
    grep -Eq "^Uid:[[:space:]]+65533[[:space:]]+65533[[:space:]]+65533[[:space:]]+65533" "/proc/$pid/status"
    grep -Eq "^CapEff:[[:space:]]+0000000000002400" "/proc/$pid/status"
    grep -Eq "^CapBnd:[[:space:]]+0000000000002400" "/proc/$pid/status"
    grep -Eq "^CapAmb:[[:space:]]+0000000000002400" "/proc/$pid/status"
    grep -Eq "^NoNewPrivs:[[:space:]]+1" "/proc/$pid/status"
  '
  status_json="$(kubectl --context "$KCTX" -n routesight exec -c agent "$pod" -- \
    /usr/bin/setpriv --reuid=65533 --regid=65533 --clear-groups --no-new-privs \
    /usr/local/bin/routesight agent status --agent-socket /run/routesight-agent/admin.sock --json)"
  echo "    $pod: $status_json"
  echo "$status_json" | grep -Eq '"cp_connected":[[:space:]]*true'
  sent="$(echo "$status_json" | sed -nE 's/.*"total_probes_sent":[[:space:]]*"?([0-9]+)"?.*/\1/p')"
  if [[ -z "$sent" || "$sent" -lt 1 ]]; then
    echo "ERROR: $pod did not record any sent probes ($status_json)" >&2
    exit 1
  fi
done

echo "==> 8. Verifying CP agent inventory & delivery state"
kubectl --context "$KCTX" -n routesight exec routesight-cp-0 -- \
  /usr/local/bin/routesight --endpoint unix:///run/routesight-cp/admin.sock inspect agents

echo "==> PASS: RouteSight Kubernetes smoke test succeeded across ${#AGENT_PODS[@]} agent nodes!"
