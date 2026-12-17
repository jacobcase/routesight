# RouteSight CLI `--json` Output Schemas

Every `routesight` CLI command supports `--json` for deterministic machine-readable scripting and CI integration.

## Exit Codes (Closed v1 Table)

| Code | Name | Meaning |
|---:|---|---|
| `0` | `OK` | Success |
| `1` | `GeneralError` | Unclassified error |
| `2` | `DiffFound` | `diff` / `inventory diff` detected pending changes |
| `3` | `PartialFailure` | Partial multi-target failure |
| `4` | `AmbiguousRetry` | RPC deadline exceeded / ambiguous mutation outcome |
| `64` | `Usage` | Invalid CLI flags or arguments (`EX_USAGE`) |
| `65` | `DataErr` | Invalid YAML, validation error, or generation conflict (`EX_DATAERR`) |
| `66` | `NoInput` | Missing file or resource not found (`EX_NOINPUT`) |
| `67` | `NoUser` | Authentication or RBAC authorization denied (`EX_NOUSER`) |
| `69` | `Unavailable` | Control plane unreachable, not leader, or in safe mode (`EX_UNAVAILABLE`) |
| `70` | `Software` | Internal error (`EX_SOFTWARE`) |
| `73` | `CantCreat` | Cannot create/write output or state file (`EX_CANTCREAT`) |
| `76` | `Protocol` | API schema or feature-level mismatch (`EX_PROTOCOL`) |
| `78` | `Config` | Invalid local daemon/CLI configuration (`EX_CONFIG`) |
| `130` | `SigInt` | Interrupted by SIGINT |
| `141` | `SigPipe` | Broken pipe |
| `143` | `SigTerm` | Terminated by SIGTERM |

## Key `--json` Payloads

### `routesight version --json`
```json
{
  "version": "1.0.0",
  "git_commit": "dev",
  "go_version": "go1.27.3",
  "api_schema_version": 1,
  "max_feature_level": 1
}
```

### `routesight validate -f mesh.yaml --json`
```json
{
  "valid": true,
  "agents": 2,
  "total_instances": 2,
  "probes": 1,
  "listeners": 1,
  "triggers": 0
}
```

### `routesight egress explain <ip> --json`
```json
{
  "allowed": false,
  "layer": 1,
  "rule": "@link-local",
  "matched_prefix": "169.254.0.0/16",
  "embedded_ipv4": "169.254.169.254",
  "reason": "embedded IPv4 169.254.169.254 matched default-deny set @link-local"
}
```

### `routesight trigger test --expr <expr> --json`
```json
{
  "valid": true,
  "matched": true,
  "max_window": "1m0s"
}
```

### gRPC-backed commands (`inspect`, `apply`, `diff`, `psk`, `cp`, `agent status`)
All gRPC-backed commands serialize the canonical `routesight.v1` protobuf response message directly as JSON (with raw `pair_key` bytes always redacted on operator inspect).
