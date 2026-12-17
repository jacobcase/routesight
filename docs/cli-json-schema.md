# RouteSight CLI `--json` Output Schemas

Every `routesight` CLI command supports `--json` emitting compact, single-line, newline-terminated JSON (NDJSON, `\n`-delimited) for deterministic scripting and CI integration.

## Exit Codes (Closed v1 Table — Matches `docs/design.md`)

| Code | Name | Meaning |
|---:|---|---|
| `0` | `OK` | Success (including `diff` without `--detailed-exitcode`) |
| `1` | `GeneralError` | Unclassified error |
| `2` | `Usage` | Invalid CLI flags, missing arguments, or usage error |
| `3` | `DiffFound` | `--detailed-exitcode`: `diff` / `inventory diff` detected pending changes |
| `4` | `AmbiguousRetry` / `SerialNotRaised` | Mutating RPC deadline exceeded (outcome unknown) or host-policy serial not raised |
| `64` | `ValidationErr` | Invalid YAML, schema/config validation error (`InvalidArgument`) |
| `65` | `AuthzDenied` | Authorization denied (`PermissionDenied`, `SOURCE_NOT_OWNED`) |
| `66` | `PreconditionFailed` | Precondition failed (`FailedPrecondition`, `NotFound`, `SAFE_MODE`, existing `master.key`) |
| `67` | `GenerationConflict` | Optimistic-concurrency `--expected-generation` conflict |
| `69` | `Unavailable` | Control plane unreachable, `NOT_LEADER`, audit sink failure, or missing socket |
| `70` | `Internal` | Internal server error / unmapped error |
| `73` | `CapExceeded` | Capacity ceiling violation (`CAPACITY_EXCEEDED`, `ResourceExhausted`) |
| `76` | `RolloutNotClean` | Committed, rollout not clean |
| `78` | `AuthFailed` | Authentication failed (`Unauthenticated`, `EACCES`, expired/revoked/long-lived writer cert) |
| `130` | `SigInt` | Interrupted by SIGINT |
| `141` | `SigPipe` | Broken pipe |
| `143` | `SigTerm` | Terminated by SIGTERM |

## Key `--json` Payloads

### `routesight version --json`
```json
{"api_schema_version":1,"git_commit":"dev","go_version":"go1.27.3","max_feature_level":1,"version":"1.0.0"}
```

### `routesight validate -f mesh.yaml --json`
```json
{"agents":2,"listeners":1,"probes":1,"total_instances":2,"triggers":0,"valid":true}
```

### `routesight egress explain <ip> --json`
```json
{"allowed":false,"layer":1,"rule":"@link-local","matched_prefix":"169.254.0.0/16","embedded_ipv4":"169.254.169.254","reason":"embedded IPv4 169.254.169.254 matched default-deny set @link-local"}
```

### `routesight trigger test --expr <expr> --json`
```json
{"matched":true,"max_window":"1m0s","valid":true}
```

### gRPC-backed commands (`inspect`, `apply`, `diff`, `psk`, `cp`, `agent status`)
All gRPC-backed commands serialize the canonical `routesight.v1` protobuf response message via `protojson` (`UseProtoNames: true`, `EmitUnpopulated: true`, single-line NDJSON), with raw `pair_key` and `reply_pair_key` bytes always redacted on operator inspect.
