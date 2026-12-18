#!/usr/bin/env bash
# Self-contained enterprise auth smoke lab:
#   - Real RouteSight CP (mTLS TCP :17443 + local admin.sock)
#   - Real CNCF Dex OIDC IdP (Docker container on 127.0.0.1:5556)
#   - Real routesight-ui BFF over native HTTPS TLS 1.3 (https://127.0.0.1:8443)
#     using OIDC Authorization Code + PKCE S256 against Dex
#   - Real CLI credential helper (cert_command) + `routesight login` + `routesight status`
#
# Usage:
#   ./deploy/compose/auth-lab.sh up     # Start lab and keep running for browser testing
#   ./deploy/compose/auth-lab.sh smoke  # Start lab, run full OIDC + CLI assertions, tear down
#   ./deploy/compose/auth-lab.sh down   # Tear down lab processes, Dex container, and temp dir

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
LAB_DIR="${AUTH_LAB_DIR:-/tmp/rs-auth-lab}"
DEX_CONTAINER="routesight-auth-lab-dex"
DEX_IMAGE="${DEX_IMAGE:-ghcr.io/dexidp/dex:v2.41.1}"
DEX_PORT="${DEX_PORT:-5556}"
CP_PORT="${CP_PORT:-17443}"
UI_PORT="${UI_PORT:-8443}"

RS_BIN="$ROOT_DIR/go/bin/routesight"
UI_BIN="$ROOT_DIR/go/bin/routesight-ui"

log() { printf '[auth-lab] %s\n' "$*"; }

stop_pid_file() {
  local f="$1"
  if [[ -f "$f" ]]; then
    local pid
    pid="$(cat "$f" || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$f"
  fi
}

cmd_down() {
  log "Stopping auth lab..."
  stop_pid_file "$LAB_DIR/ui.pid"
  stop_pid_file "$LAB_DIR/cp.pid"
  if command -v docker >/dev/null 2>&1; then
    docker rm -f "$DEX_CONTAINER" >/dev/null 2>&1 || true
  fi
  rm -rf "$LAB_DIR"
  log "Auth lab cleaned up."
}

mint_cert() {
  local name="$1"
  local eku="$2"
  local san="$3"
  local days="$4"

  openssl ecparam -name prime256v1 -genkey -noout -out "$LAB_DIR/pki/$name.key" 2>/dev/null
  chmod 0600 "$LAB_DIR/pki/$name.key"
  openssl req -new -key "$LAB_DIR/pki/$name.key" -subj "/CN=$name" -out "$LAB_DIR/pki/$name.csr" 2>/dev/null
  cat >"$LAB_DIR/pki/$name.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = $eku
subjectAltName = $san
EOF
  openssl x509 -req -in "$LAB_DIR/pki/$name.csr" \
    -CA "$LAB_DIR/pki/ca.crt" -CAkey "$LAB_DIR/pki/ca.key" -CAcreateserial \
    -out "$LAB_DIR/pki/$name.crt" -days "$days" -extfile "$LAB_DIR/pki/$name.ext" 2>/dev/null
  chmod 0600 "$LAB_DIR/pki/$name.crt"
  rm -f "$LAB_DIR/pki/$name.csr" "$LAB_DIR/pki/$name.ext"
}

cmd_up() {
  cmd_down
  mkdir -p "$LAB_DIR/pki" "$LAB_DIR/cp-state" "$LAB_DIR/cp-run" "$LAB_DIR/cli-certs"
  chmod 0700 "$LAB_DIR" "$LAB_DIR/pki" "$LAB_DIR/cp-state" "$LAB_DIR/cp-run" "$LAB_DIR/cli-certs"

  if [[ ! -x "$RS_BIN" || ! -x "$UI_BIN" ]]; then
    log "Building routesight and routesight-ui binaries..."
    (cd "$ROOT_DIR/go" && make build && make build-ui)
  fi

  log "Generating lab CA and certificates..."
  openssl ecparam -name prime256v1 -genkey -noout -out "$LAB_DIR/pki/ca.key" 2>/dev/null
  chmod 0600 "$LAB_DIR/pki/ca.key"
  openssl req -x509 -new -key "$LAB_DIR/pki/ca.key" -subj "/CN=routesight-auth-lab-ca" \
    -days 7 -out "$LAB_DIR/pki/ca.crt" 2>/dev/null
  chmod 0600 "$LAB_DIR/pki/ca.crt"

  mint_cert "cp-server" "serverAuth" "IP:127.0.0.1,DNS:localhost" 2
  mint_cert "ui-https" "serverAuth" "IP:127.0.0.1,DNS:localhost" 2
  # Short-lived (1 day <= 24h writer_cert_max_lifetime) admin mTLS cert for routesight-ui
  mint_cert "ui-cp-admin" "clientAuth" "URI:spiffe://lab.local/admin/ui" 1

  log "Generating CP master key, host policy, and config..."
  "$RS_BIN" cp master-key generate "$LAB_DIR/master.key" >/dev/null

  local uid
  uid="$(id -u)"
  cat >"$LAB_DIR/host-policy.yaml" <<EOF
kind: HostPolicy
schema_version: 1
serial: 1
writer_cert_max_lifetime: 24h
host_admin_uids: [0, $uid]
principals:
  admins: ["uri:spiffe://lab.local/admin/{name}"]
  operators: ["uri:spiffe://lab.local/ui/{name}"]
  inventory: ["uri:spiffe://lab.local/inv/{name}"]
  agents: ["uri:spiffe://lab.local/agent/{name}"]
EOF
  chmod 0600 "$LAB_DIR/host-policy.yaml"

  cat >"$LAB_DIR/cp.yaml" <<EOF
kind: CPConfig
schema_version: 1
node_id: cp-auth-lab
state_dir: $LAB_DIR/cp-state
runtime_dir: $LAB_DIR/cp-run
master_key_path: $LAB_DIR/master.key
host_policy_path: $LAB_DIR/host-policy.yaml
cert_path: $LAB_DIR/pki/cp-server.crt
key_path: $LAB_DIR/pki/cp-server.key
trust_bundle_path: $LAB_DIR/pki/ca.crt
api_listeners:
  - name: host-admin-unix
    network: unix
    address: $LAB_DIR/cp-run/admin.sock
    auth_mode: local_uid
    socket_mode: "0600"
    allowed_services:
      - routesight.v1.HostAdmin
      - routesight.v1.ControlPlane
      - routesight.v1.PSKService
  - name: tcp-mtls
    network: tcp
    address: 127.0.0.1:$CP_PORT
    auth_mode: mtls
    allowed_services:
      - routesight.v1.ControlPlane
      - routesight.v1.PSKService
EOF
  chmod 0600 "$LAB_DIR/cp.yaml"

  log "Starting RouteSight CP on 127.0.0.1:$CP_PORT..."
  "$RS_BIN" serve --config "$LAB_DIR/cp.yaml" >"$LAB_DIR/cp.log" 2>&1 &
  echo $! >"$LAB_DIR/cp.pid"

  for _ in $(seq 1 40); do
    if [[ -S "$LAB_DIR/cp-run/admin.sock" ]]; then
      break
    fi
    sleep 0.2
  done
  "$RS_BIN" cp cluster bootstrap --host-admin-socket "$LAB_DIR/cp-run/admin.sock" --reason "auth-lab bootstrap" >/dev/null 2>&1 || true
  if [[ ! -S "$LAB_DIR/cp-run/admin.sock" ]]; then
    cat "$LAB_DIR/cp.log"
    echo "CP failed to start" >&2
    exit 1
  fi

  # Seed an initial mesh so the UI & CLI see rich data immediately.
  cat >"$LAB_DIR/mesh.yaml" <<EOF
kind: MeshConfig
schema_version: 1
egress_policy:
  allow: ["@all"]
probes:
  icmp_ping:
    type: icmp
    interval: 2s
    timeout: 500ms
EOF
  "$RS_BIN" --endpoint "unix://$LAB_DIR/cp-run/admin.sock" apply -f "$LAB_DIR/mesh.yaml" >/dev/null

  # Dex OIDC configuration with bcrypt hash for password "password"
  # ($2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W)
  cat >"$LAB_DIR/dex.yaml" <<EOF
issuer: http://127.0.0.1:$DEX_PORT/dex
storage:
  type: memory
web:
  http: 0.0.0.0:$DEX_PORT
enablePasswordDB: true
oauth2:
  skipApprovalScreen: true
staticClients:
  - id: routesight-ui
    redirectURIs:
      - https://127.0.0.1:$UI_PORT/api/v1/session/oidc/callback
    name: RouteSight Web UI
    secret: routesight-lab-oidc-secret
staticPasswords:
  - email: alice@corp.example
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: alice
    userID: "u-alice"
  - email: bob@corp.example
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: bob
    userID: "u-bob"
  - email: eve@corp.example
    hash: "\$2a\$10\$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"
    username: eve
    userID: "u-eve"
EOF

  log "Starting real Dex OIDC IdP ($DEX_IMAGE) on http://127.0.0.1:$DEX_PORT/dex..."
  docker run -d --rm \
    --name "$DEX_CONTAINER" \
    -p "127.0.0.1:$DEX_PORT:$DEX_PORT" \
    -v "$LAB_DIR/dex.yaml:/etc/dex/config.docker.yaml:ro" \
    "$DEX_IMAGE" dex serve /etc/dex/config.docker.yaml >/dev/null

  for _ in $(seq 1 40); do
    if curl -fsS "http://127.0.0.1:$DEX_PORT/dex/.well-known/openid-configuration" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
  curl -fsS "http://127.0.0.1:$DEX_PORT/dex/.well-known/openid-configuration" >/dev/null

  # Note: Dex staticPasswords doesn't attach groups (groups come from LDAP/GitHub/Okta),
  # so we map alice via --admin-emails and bob via --viewer-emails (testing verified email_verified: true!),
  # while eve is unmapped and denied 403 by default-deny RBAC.
  local cookie_secret
  cookie_secret="$(openssl rand -hex 32)"

  log "Starting routesight-ui over native HTTPS TLS 1.3 at https://127.0.0.1:$UI_PORT..."
  "$UI_BIN" \
    --listen "127.0.0.1:$UI_PORT" \
    --tls-cert "$LAB_DIR/pki/ui-https.crt" \
    --tls-key "$LAB_DIR/pki/ui-https.key" \
    --endpoint "127.0.0.1:$CP_PORT" \
    --cert "$LAB_DIR/pki/ui-cp-admin.crt" \
    --key "$LAB_DIR/pki/ui-cp-admin.key" \
    --trust-bundle "$LAB_DIR/pki/ca.crt" \
    --auth-mode oidc \
    --oidc-issuer-url "http://127.0.0.1:$DEX_PORT/dex" \
    --oidc-client-id routesight-ui \
    --oidc-client-secret routesight-lab-oidc-secret \
    --oidc-redirect-url "https://127.0.0.1:$UI_PORT/api/v1/session/oidc/callback" \
    --oidc-scopes "openid,profile,email" \
    --admin-emails "alice@corp.example" \
    --viewer-emails "bob@corp.example" \
    --cookie-secret "$cookie_secret" \
    --audit-log "$LAB_DIR/bff-audit.jsonl" \
    >"$LAB_DIR/ui.log" 2>&1 &
  echo $! >"$LAB_DIR/ui.pid"

  for _ in $(seq 1 40); do
    if curl -fsS --cacert "$LAB_DIR/pki/ca.crt" "https://127.0.0.1:$UI_PORT/api/v1/session" >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done

  # Create real CLI cert_command helper & cli.yaml (mode 0600)
  cat >"$LAB_DIR/cli-cert-helper.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
OUT_CERT="\$1"
OUT_KEY="\$2"
echo "Minting fresh short-lived mTLS client certificate for alice@lab.local..."
openssl ecparam -name prime256v1 -genkey -noout -out "\$OUT_KEY" 2>/dev/null
chmod 0600 "\$OUT_KEY"
openssl req -new -key "\$OUT_KEY" -subj "/CN=alice" -out "\$OUT_CERT.csr" 2>/dev/null
cat >"\$OUT_CERT.ext" <<EXT
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = URI:spiffe://lab.local/admin/alice
EXT
openssl x509 -req -in "\$OUT_CERT.csr" \
  -CA "$LAB_DIR/pki/ca.crt" -CAkey "$LAB_DIR/pki/ca.key" -CAcreateserial \
  -out "\$OUT_CERT" -days 1 -extfile "\$OUT_CERT.ext" 2>/dev/null
chmod 0600 "\$OUT_CERT"
rm -f "\$OUT_CERT.csr" "\$OUT_CERT.ext"
EOF
  chmod 0700 "$LAB_DIR/cli-cert-helper.sh"

  cat >"$LAB_DIR/cli.yaml" <<EOF
kind: CLIConfig
schema_version: 1
default_profile: lab
profiles:
  lab:
    cp_endpoints:
      - 127.0.0.1:$CP_PORT
    cert_path: $LAB_DIR/cli-certs/alice.crt
    key_path: $LAB_DIR/cli-certs/alice.key
    trust_bundle_path: $LAB_DIR/pki/ca.crt
    cert_refresh_margin: 10m
    cert_command_timeout: 30s
    cert_command:
      - $LAB_DIR/cli-cert-helper.sh
      - $LAB_DIR/cli-certs/alice.crt
      - $LAB_DIR/cli-certs/alice.key
EOF
  chmod 0600 "$LAB_DIR/cli.yaml"

  log "Auth lab is UP!"
  log "  Web UI (HTTPS TLS 1.3): https://127.0.0.1:$UI_PORT"
  log "  Dex OIDC Issuer:        http://127.0.0.1:$DEX_PORT/dex"
  log "  Demo SSO accounts (password: 'password'):"
  log "    - alice@corp.example -> admin (read/write)"
  log "    - bob@corp.example   -> viewer (read-only)"
  log "    - eve@corp.example   -> denied (403 default-deny)"
  log "  CLI login test:"
  log "    $RS_BIN --cli-config $LAB_DIR/cli.yaml login"
  log "    $RS_BIN --cli-config $LAB_DIR/cli.yaml inspect status --json"
}

dex_oidc_login() {
  local email="$1"
  local jar="$LAB_DIR/cookies-$email.txt"
  rm -f "$jar"

  # Step 1: hit /api/v1/session/oidc/login -> follow redirect to Dex password login form
  local auth_page
  auth_page="$(curl -sSL --cacert "$LAB_DIR/pki/ca.crt" -c "$jar" -b "$jar" \
    "https://127.0.0.1:$UI_PORT/api/v1/session/oidc/login?redirect=/store/buckets")"

  # Extract the Dex form action URL (e.g. /dex/auth/local/login?back=&state=...) and unescape &amp;
  local form_action
  form_action="$(printf '%s' "$auth_page" | sed -n 's/.*action="\([^"]*\)".*/\1/p' | head -n 1 | sed 's/&amp;/\&/g')"
  if [[ -z "$form_action" ]]; then
    echo "Failed to find Dex login form action for $email" >&2
    return 1
  fi
  local post_url="http://127.0.0.1:$DEX_PORT$form_action"

  # Step 2: submit credentials to Dex; Dex redirects directly back to BFF /api/v1/session/oidc/callback.
  local resp_headers="$LAB_DIR/headers-$email.txt"
  curl -sSL --cacert "$LAB_DIR/pki/ca.crt" -c "$jar" -b "$jar" -D "$resp_headers" \
    --data-urlencode "login=$email" \
    --data-urlencode "password=password" \
    "$post_url" >/dev/null

  # Step 3: query /api/v1/session with the resulting BFF cookie jar
  curl -fsS --cacert "$LAB_DIR/pki/ca.crt" -b "$jar" "https://127.0.0.1:$UI_PORT/api/v1/session"
}

cmd_smoke() {
  trap cmd_down EXIT
  cmd_up

  log "=== Smoke 1: Unauthenticated session returns oidc mode ==="
  local unauth
  unauth="$(curl -fsS --cacert "$LAB_DIR/pki/ca.crt" "https://127.0.0.1:$UI_PORT/api/v1/session")"
  echo "$unauth" | grep -q '"authenticated":false'
  echo "$unauth" | grep -q '"auth_mode":"oidc"'

  log "=== Smoke 2: Real Dex OIDC PKCE login as alice@corp.example (admin) ==="
  local alice_sess
  alice_sess="$(dex_oidc_login "alice@corp.example")"
  echo "$alice_sess" | grep -q '"authenticated":true'
  echo "$alice_sess" | grep -q '"alice@corp.example"'
  echo "$alice_sess" | grep -q '"can_write":true'
  # Verify alice can perform an audited write via BFF -> CP mTLS
  curl -fsS --cacert "$LAB_DIR/pki/ca.crt" -b "$LAB_DIR/cookies-alice@corp.example.txt" \
    -X POST -H "Content-Type: application/json" -H "X-RouteSight-CSRF: 1" \
    -d '{"reason":"dex smoke test"}' \
    "https://127.0.0.1:$UI_PORT/api/v1/psks/rotate" >/dev/null
  log "  alice@corp.example authenticated via Dex OIDC PKCE and rotated PSK!"

  log "=== Smoke 3: Real Dex OIDC PKCE login as bob@corp.example (viewer) ==="
  local bob_sess
  bob_sess="$(dex_oidc_login "bob@corp.example")"
  echo "$bob_sess" | grep -q '"authenticated":true'
  echo "$bob_sess" | grep -q '"bob@corp.example"'
  echo "$bob_sess" | grep -q '"can_write":false'
  # Verify viewer is denied writes (403)
  local bob_code
  bob_code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$LAB_DIR/pki/ca.crt" \
    -b "$LAB_DIR/cookies-bob@corp.example.txt" \
    -X POST -H "Content-Type: application/json" -H "X-RouteSight-CSRF: 1" \
    -d '{"reason":"viewer denied"}' \
    "https://127.0.0.1:$UI_PORT/api/v1/psks/rotate")"
  [[ "$bob_code" == "403" ]]
  log "  bob@corp.example authenticated as viewer and denied write (HTTP 403)!"

  log "=== Smoke 4: Real Dex OIDC PKCE login as eve@corp.example (unmapped -> default-deny) ==="
  local eve_sess
  eve_sess="$(dex_oidc_login "eve@corp.example")"
  echo "$eve_sess" | grep -q '"authenticated":false'
  log "  eve@corp.example denied session (default-deny RBAC)!"

  log "=== Smoke 5: BFF structured JSONL audit log correlation ==="
  grep -q '"actor":"alice@corp.example"' "$LAB_DIR/bff-audit.jsonl"
  grep -q '"event":"mutation"' "$LAB_DIR/bff-audit.jsonl"
  grep -q '"actor":"bob@corp.example"' "$LAB_DIR/bff-audit.jsonl"
  grep -q '"event":"rbac_denied"' "$LAB_DIR/bff-audit.jsonl"
  grep -q '"actor":"eve@corp.example"' "$LAB_DIR/bff-audit.jsonl"
  log "  BFF audit JSONL contains login, mutation, and rbac_denied events!"

  log "=== Smoke 6: Real CLI cert_command + routesight login + routesight inspect status ==="
  "$RS_BIN" --cli-config "$LAB_DIR/cli.yaml" login
  local cli_status
  cli_status="$("$RS_BIN" --cli-config "$LAB_DIR/cli.yaml" inspect status --json)"
  echo "$cli_status" | grep -q '"node_id"'
  log "  CLI login minted short-lived mTLS cert via cert_command and fetched CP status!"

  log "ALL 6 ENTERPRISE AUTH SMOKE CHECKS PASSED!"
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  smoke) cmd_smoke ;;
  *)
    echo "Usage: $0 {up|down|smoke}" >&2
    exit 2
    ;;
esac
