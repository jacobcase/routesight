# RouteSight Web UI on Kubernetes (`deploy/k8s/ui/`)

Hardened Kustomize starter manifests for deploying `routesight-ui` alongside the RouteSight Control Plane:

- **`restricted` Pod Security:** UID/GID `65534`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`.
- **Short-lived mTLS CP credentials (`routesight-ui-cp-tls`):** Mount as a directory (`defaultMode: 0440`, never `subPath`) so `routesight-ui`'s 30 s cert hot-reloader picks up rotated `<24h` `cert-manager` certificates automatically without pod restarts.
  - For read-only UI deployments, issue an `operator` SAN cert (`uri:cli:routesight-ui`) and add `--read-only`.
  - For write-capable UI deployments, issue a `cert-manager` Certificate with `duration: 12h` / `renewBefore: 4h` and SAN `uri:cli:routesight-ui:admin`.
- **HA Session Cookies (`routesight-ui-oidc`):** Share one 64-hex-char `cookie_secret` across replicas so AEAD AES-256-GCM session cookies verify on every replica without Redis.
- **TLS Ingress:** Terminate WebPKI HTTPS at your Ingress / Gateway API (or mount a server cert and pass `--tls-cert` / `--tls-key`).
