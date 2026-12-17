# RouteSight Web UI (`routesight-ui`)

Separate Go BFF (`go/cmd/routesight-ui`) + React/TypeScript/Vite SPA (`ui/`) kept on the `web-ui` branch without adding JS dependencies or HTTP listeners to the core `routesight` binary.

## Capabilities

- **Overview & Raft Health:** CP leadership, safe-mode banners, generation counters (`mesh`, `inventory`, `psk`, `applied_index`), fleet rollout progress, per-agent PPS budgets, active trigger chains, and PSK window.
- **Probe & Trigger Studio:** Visual Probe & Trigger DAG canvas, contextual builder for all 5 probe types (`icmp`, `udp_twoway`, `tcp`, `path`, `pmtud`), visual + raw Trigger Expression Builder with live CP sandboxed AST validation (`POST /api/v1/triggers/validate`), Test Set & Listener editors, live CP validation, unified YAML diff preview, and direct apply with optimistic `expected_generation` locking.
- **Fleet & Bundle Inspector:** Searchable/filterable agent table with 24-bit wire IDs, key epochs, rollout state, and compiled `AgentBundle` slide-over (keys strictly redacted).
- **Full `bbolt` Store Inspector:** Inspect all 8 `state.db` buckets (`meta`, `configs`, `inventory_sources`, `psks` [ciphertext redacted], `agent_registry`, `agent_runtime`, `local_revocations`, `local_meta`), HWM anti-rollback comparison (`local_meta` vs external `applied-index.high-water`), and live cert revocation.
- **YAML Editors:** Raw MeshConfig and named Inventory Source editors with live validation, unified diff, and direct apply/delete.
- **Keys, Egress & Host Policy:** Zero-downtime PSK rotation, emergency revoke, live 4-layer Egress Policy Explainer (IPv4, IPv6, IPv4-mapped, NAT64 + built-in default-deny sets), and HostPolicy viewer.
- **Audit & Telemetry:** Filterable CP audit log + optional read-only VictoriaMetrics & VictoriaLogs integration (`--vm-endpoint`, `--vl-endpoint`).

## Quickstart (Local Sandbox — Zero Setup)

Builds the embedded SPA + `routesight-ui` binary and boots an in-process real Control Plane (`bbolt` + Raft + 6 seeded agents + all 5 probes + 3 reactive triggers):

```sh
cd go && make build-ui
./bin/routesight-ui --demo
# Open http://127.0.0.1:8080
```

To persist `--demo` edits across restarts:

```sh
./go/bin/routesight-ui --demo --demo-state-dir /tmp/routesight-demo
```

## Hot-Reload Frontend Development

Terminal 1 (Go BFF + demo CP on `:8080`):
```sh
cd go && go run ./cmd/routesight-ui --demo
```

Terminal 2 (Vite dev server on `:5173`, proxying `/api/*` to `:8080`):
```sh
cd ui && npm install && npm run dev
# Open http://127.0.0.1:5173
```

## Connecting to a Real Control Plane

Local CP over Unix admin socket (full `HostAdmin` + all 8 `bbolt` buckets):
```sh
./go/bin/routesight-ui \
  --endpoint unix:///run/routesight-cp/admin.sock \
  --allow-insecure-loopback \
  --vm-endpoint http://127.0.0.1:8428 \
  --vl-endpoint http://127.0.0.1:9428
```

Remote / Multi-user hosting with token auth or reverse-proxy ForwardAuth:
```sh
# Token login -> AEAD-encrypted HttpOnly session cookie
./go/bin/routesight-ui \
  --listen 0.0.0.0:8080 \
  --auth-mode token \
  --admin-token "$ROUTESIGHT_UI_ADMIN_TOKEN" \
  --endpoint cp.routesight.local:7443 \
  --cert /etc/routesight-ui/admin.crt \
  --key /etc/routesight-ui/admin.key \
  --trust-bundle /etc/routesight-ui/ca.crt

# Behind Pomerium / Authelia / oauth2-proxy / Cloudflare Access (with JWKS JWT verification)
./go/bin/routesight-ui \
  --listen 0.0.0.0:8080 \
  --auth-mode forward_auth \
  --trusted-proxy-cidrs 10.0.0.0/8,127.0.0.1/32 \
  --forward-auth-jwt-header Cf-Access-Jwt-Assertion \
  --forward-auth-jwks-url https://<team>.cloudflareaccess.com/cdn-cgi/access/certs \
  --forward-auth-jwt-issuer https://<team>.cloudflareaccess.com \
  --forward-auth-jwt-audience <aud-tag> \
  --admin-groups routesight-admins \
  --viewer-groups routesight-viewers \
  --audit-log /var/lib/routesight-ui/audit.jsonl \
  ...

# Enterprise SSO via OIDC (Authorization Code + PKCE S256 — Okta, Entra ID, Google, Keycloak, Dex)
./go/bin/routesight-ui \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/routesight-ui/server.crt \
  --tls-key /etc/routesight-ui/server.key \
  --auth-mode oidc \
  --oidc-issuer-url https://corp.okta.com/oauth2/default \
  --oidc-client-id routesight-ui \
  --oidc-redirect-url https://routesight.corp.example/api/v1/session/oidc/callback \
  --admin-groups netops-admins \
  --viewer-groups sre-viewers \
  --endpoint cp-1.corp:9443,cp-2.corp:9443,cp-3.corp:9443 \
  --cert /etc/routesight-ui/admin.crt \
  --key /etc/routesight-ui/admin.key \
  --trust-bundle /etc/routesight-ui/ca.crt
```

## CLI Short-Lived Cert Login (`cert_command`)

In `~/.config/routesight/cli.yaml` (must be mode `0600` / not group- or world-writable), configure a direct-argv `cert_command` helper (e.g. `step-ca`, Vault PKI, or Teleport):

```yaml
kind: CLIConfig
schema_version: 1
default_profile: prod
profiles:
  prod:
    cp_endpoints: ["cp-1.corp:9443", "cp-2.corp:9443", "cp-3.corp:9443"]
    cert_path: ~/.config/routesight/certs/prod.crt
    key_path: ~/.config/routesight/certs/prod.key
    trust_bundle_path: ~/.config/routesight/certs/ca.pem
    server_name: cp.routesight.local
    cert_command: ["step", "ca", "certificate", "--provisioner", "okta", "--force", "alice", "~/.config/routesight/certs/prod.crt", "~/.config/routesight/certs/prod.key"]
    cert_refresh_margin: 15m
```

Run `routesight login --profile prod` explicitly, or run any CLI command and `routesight` automatically refreshes the certificate whenever it is missing or within `cert_refresh_margin` of expiry.
