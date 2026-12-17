# routesight User Guide

## Quickstart: 1 CP + 2 Agents (Day-0 local or LAN lab)

To evaluate routesight end-to-end without waiting on a full production PKI:

1. **Start the local monitoring stack (optional).** Either leave `metrics_push.endpoint` unset in daemon configs (daemons log a startup `WARN` and run normally) or bring up VictoriaMetrics, VictoriaLogs, and Grafana on loopback (`docker compose -f deploy/compose/monitoring-stack.yml up -d`) and set `metrics_push: {endpoint: http://127.0.0.1:8428/api/v1/write, allow_insecure_loopback: true}`.
2. **Mint a dev CA and certs** (with `step-ca` or `openssl`):
   - One CA (`ca.pem` / `ca.key`), one CP server cert (`server.crt` / `server.key` with DNS/IP SAN for your CP address), one `admin` cert (URI SAN `cli:admin:admin`, validity `<= 24h`), and two `agent` certs (`uri:agent:agent-a`, `uri:agent:agent-b`).
3. **Bootstrap the CP on host `cp1`:**
   ```sh
   sudo routesight cp master-key generate --owner routesight-cp
   sudo systemctl start routesight-cp
   sudo -u routesight-cp routesight cp cluster bootstrap --reason "initial install"
   sudo -u routesight-cp routesight cp host apply -f host-policy.yaml --reason "initial host policy"
   ```
   (For a LAN lab using RFC 1918 addresses, include `egress_relaxable: ["@private"]` in `host-policy.yaml` and `egress_denylist_exclude: ["@private"]` in `mesh.yaml` so exit `66` egress checks admit your private subnet; run `routesight egress explain 10.0.0.5 -f mesh.yaml --host-policy host-policy.yaml` to verify.)
4. **Apply `mesh.yaml` (over the CP local socket or TCP mTLS) and start both agents:**
   ```sh
   routesight apply -f mesh.yaml --wait 1m
   routesight inspect agents
   sudo -u routesight-agent routesight agent status   # live local agent status
   ```

## Ad-hoc CLI probes (incident response)

The `routesight` binary doubles as a standalone CLI for one-off probes — copy it
to any host and run, no agent install, no config rollout. The CLI process does
not connect to a local agent and does not push metrics to VictoriaMetrics; output
goes to stdout (or `--json` for scripting), and an optional event log can be
written to a file via `--event-log-file`.

A probe runs standalone unless it targets an agent explicitly (`agent:<name>` or
`--agent <name>`) or names a Named TLS Option (`--tls-option <name>`); then it
is CP-attached. Requiring `agent:<name>` or `--agent <name>` ensures dotted
agent names (such as `edge.iad1.example.com`) never collide with standalone
FQDN targets. Both `icmp`/`icmp_echo` and `udp-twoway`/`udp_twoway` subcommand
aliases are accepted.

| Probe shape                                                     | CP contact | Operator cert | Notes                                                                  |
|-----------------------------------------------------------------|------------|---------------|------------------------------------------------------------------------|
| ICMP echo to any literal target                                 | no         | no            | Standalone.                                                            |
| Path analysis (traceroute) to any literal target                | no         | no            | Standalone.                                                            |
| TCP connect to external `host:port` (`bare: true`)              | no         | no            | Standalone. Plain TCP, no TLS; app-ping disabled in bare mode.         |
| TCP connect with TLS (`probe tcp ... --tls-option <name>`)      | yes        | yes           | CP-attached: fetches the Option's stored CA bundle PEM and `server_name`; pass local `--tls-cert` and `--tls-key` for mTLS (agent-host paths on the Option are ignored). |
| UDP two-way to an `auth: none` listener whose ACL admits you    | no         | no            | Standalone. RTT and loss, and one-way delay if both clocks are synced. |
| `probe listen udp` or `tcp`: a responder for another host       | no         | no            | Standalone. Needs `--bind` and either `--acl` or `--no-acl` (loopback binds default to `--acl @loopback`). |
| UDP two-way or TCP app-ping against an `auth: hmac` listener    | -          | -             | Not possible from the CLI in v1 (`probe relay` is v1.1); see below.    |
| Mesh-peer target (`agent:<name>` or `--agent <name>`)           | yes        | yes           | CP-attached: listener catalog lookup at the CP.                        |

A CP-attached run registers the probe with the CP, which writes the audit event
`probe.adhoc_run` before acknowledging; the probe fires only after the
acknowledgement. Standalone runs have no CP contact and no audit, and never
read your CP endpoints or client cert, so they work on a host where neither is
set up. Every run writes `routesight probe (mode=<cp-attached|standalone>,
cp=<endpoint>|none, principal=<principal>|none)` to stderr before any probe
work (only `--json` suppresses it on `probe`; other subcommands also suppress
their transport/principal banner under `--quiet`). The line also carries your
`--reason` if you gave one and, for a listener the run binds outside loopback,
its address and the ACL it admits. `--reason` is optional; a CP-attached run
also records it in `probe.adhoc_run`.

### Probing an `auth: hmac` listener

The CLI holds no wire keys, so in v1 it can't probe an `auth: hmac` listener. A
CP-attached probe whose target is one stops before sending, with `error:
auth: hmac listener cannot be probed from the CLI in v1; listener=<name>` and
exit `66`; a standalone probe at one just gets no replies. To measure one, use
an agent:

1. Add a probe instance or Test Set entry to the mesh config, from an agent to
   the target.
2. Check it with `routesight diff`, then run `routesight apply`; agents get it
   within a round trip.
3. Read the results in VictoriaMetrics.
4. Remove the entry and `apply` again.

`routesight probe tcp <host>:<port>` still shows whether a TCP listener's port
accepts connections.

### Testing between two hosts that have the binary

Run a responder on one host and probe it from the other. On the far host:

```
routesight probe listen udp --bind 203.0.113.10:7001 --acl 198.51.100.7
```

On the near host (198.51.100.7):

```
routesight probe udp-twoway 203.0.113.10:7001
```

Both runs are standalone. `probe listen` prints how many requests each source
sent and how many it answered, every 10 seconds while traffic arrives and again
when it stops, and it stops after an hour unless you pass `--duration`.
`--no-acl` is the same as `--acl @all` and answers anyone who can reach the
port, so prefer an ACL that names the prober (on loopback `127.0.0.1` / `::1`,
`probe listen` defaults to `--acl @loopback`). `probe listen tcp` does the same
for TCP connect tests.

### When to use which

- **Incident response from any host**: standalone shapes are designed for
  this. ICMP / traceroute / bare TCP / UDP two-way to an `auth: none` listener
  run with no PKI bootstrap, no CP reachability, and no operator cert. `scp
  routesight host: && ssh host ./routesight probe icmp <target>` is the
  intended flow.

- **Mesh-internal debugging**: probes that target an agent via `agent:<name>`
  (or `--agent <name>`) are CP-attached: you need your operator cert (by default
  one with the URI SAN `cli:<your name>`, at `~/.config/routesight/client.crt`)
  and CP reachability. The CLI fails with a clear error if either is missing.

A run that needs the CP (catalog lookup) never falls back to standalone: with no
CP endpoint configured it aborts at flag parse with exit `2`, and an unreachable
CP fails it with exit `69`.

### Egress controls do not apply to the CLI

The mesh-wide `egress_allowlist` / `egress_denylist` and per-probe
`allow_egress`, enforced on Test Set and trigger distribution, at trigger fire time and
before each send, and
the CP's host-policy egress bounds are **not** enforced for `routesight probe <proto>` runs, standalone or
CP-attached. The CLI is bounded by the operator's host, not by mesh policy. Use
discretion when probing third-party targets — your provider's abuse policy
applies the same way it would for any other tool you'd run from that host.

### Checking reachability from a host without routesight

Standard tools tell you less than they seem to:

- **`ping`, `traceroute`, `tracepath`, `mtr`.** The far host's kernel answers,
  so success proves the host is reachable, not that routesight runs there.
  They can also fail on a reachable host: firewalls and cloud security groups
  that drop ICMP, `net.ipv4.icmp_echo_ignore_all`, and ICMP rate limits on
  routers and in FreeBSD and macOS (`icmplim`).
- **`nc -vz host port`, `curl -v telnet://host:port`, bash's
  `/dev/tcp/host/port`**, against a TCP listener's port. The kernel completes
  the handshake before routesight accepts the connection, so success shows the
  port is reachable and something listens on it. It doesn't show that the
  listener's ACL admits you, or that full-size packets get through.
- **UDP can't be checked from a host without routesight.** `nc -vzu` reports
  success unless an ICMP port-unreachable comes back, so a firewall that drops
  the packet silently looks like success.

When one side has the binary, use `routesight probe listen` (above).

## Address-set entries (ACLs and egress lists)

An agent's `agent_allowlist` accepts four entry shapes:

- **CIDR** — `10.0.0.0/8`, `2001:db8::/32`. IPv4 and IPv6 both supported.
- **Literal IP** — `10.0.0.5`, `2001:db8::1`.
- **Bare hostname** — `home.dyndns.org`. Resolved by the CP through a TTL-aware
  DNS cache (positive record TTLs clamped to `[5 s, 1 h]` with proactive refresh
  at 85 % of TTL; `NXDOMAIN`/`NODATA` negatively cached per RFC 2308 SOA clamped
  to `[5 s, 5 m]`, defaulting to `30 s`; transient errors retry on 1 s–30 s
  backoff). The resolved A + AAAA set becomes the entry's membership. A hostname
  with no current resolution (none yet, negatively cached, or expired after a
  failed refresh) matches nothing.
- **Named-set reference** — `@private`, `@cloud_metadata`, etc. Built-in only in
  v1; operator-defined sets are deferred.

Listener `acl.source_cidrs`, `egress_denylist`, `egress_denylist_exclude`,
`egress_allowlist` and per-probe `allow_egress` take CIDRs, literal IPs and
named-set references, but no hostnames: `apply` rejects a hostname entry with
`InvalidArgument` naming it, and an agent doesn't start a listener whose ACL
holds one. To admit or deny a host by name, list its addresses. For a listener
that must admit a dynamic address, such as your home connection, use your ISP's
range, `[@all]`, or an `auth: hmac` listener. Note that `agent_allowlist`
rejects `@all`, overly broad prefixes (`</16` IPv4, `</48` IPv6), `.local`,
and >16 entries per agent.

### Trust implications of hostname entries

A hostname entry in an `agent_allowlist` transitively trusts the DNS chain —
your CP's recursive resolver, the zone's authoritative servers, and anyone who
can MITM port 53 if you are not on a secured DNS transport. Whoever controls
the DNS for a name in an agent's allowlist decides which addresses may fetch
that agent's config and keys with its cert.

Recommendations:

- **Agents with fixed addresses**: use literal IPs or CIDRs.
- **Agents on dynamic addresses**: use a DDNS hostname under DNS you control.

### Resolution failures fail closed

A hostname that stops resolving matches nothing, which admits less, never
more. A configured `agent_allowlist` whose entries all resolve to nothing is
not treated as empty: it denies every request from that agent's cert. The
`agent_allowlist_denied` event lists the hostnames with no current resolution
in `unresolved_entries`, so a deny caused by DNS is distinguishable from one
from an unlisted address.

`egress_denylist` takes no hostnames, so a DNS outage can never make it stop
blocking.

### Inspecting current resolution

`routesight inspect address-sets` (alias: `routesight inspect allowlists`;
`operator`/`admin` only) renders each agent's `agent_allowlist` entries and what
the CP resolves them to right now, which is what the CP admits. Agents resolve
hostname probe targets themselves, through their own TTL-aware DNS cache — run
`routesight agent status` on an agent host to see its live DNS cache and last
lookup errors.

For "why was my probe rejected?", run `routesight egress explain <ip> -f mesh.yaml --host-policy host-policy.yaml`
to trace egress rule precedence offline, or read the agent's event log: each
address the agent's egress policy denies (whether a `host:` entry or an agent
target's `advertised_endpoints`, literal or resolved) is an `egress:denied`
event carrying the denied address and the rule that denied it. Run
`routesight agent inspect events` on the agent host as the agent's user (or
root), or query VictoriaLogs. Literal-IP targets are checked at `apply` and
`inventory apply` as well: a listener's literal `advertised_endpoints` are
checked against host-policy egress bounds at `apply` or `inventory apply` (exit
`66`, naming the listener and endpoint), and a Test Set's literal targets
(`host:` entries and selected literal `advertised_endpoints` of agent targets)
are checked against that probe's full egress policy at `apply` (exit `66`,
naming the probe and entry or endpoint). When a later host-policy or `mesh`
change denies a literal target already applied, the agent sends nothing to it,
logs `egress:denied` and counts
`routesight_probe_tick_skipped_total{reason="egress_denied"}`.

### IPv6 addresses that carry an IPv4 address

Egress policy evaluates an IPv6 destination carrying an IPv4 address against
**both** the raw IPv6 address and the extracted IPv4 address (denying if either
denies): IPv4-mapped addresses (`::ffff:10.0.0.5`) and NAT64 prefixes
`64:ff9b::/96` and `64:ff9b:1::/48` (across RFC 6052 `/48`, `/56`, `/64`, and
`/96` prefix lengths). IPv6 zone IDs (`%eth0`, `%lo`) are rejected everywhere.
On an IPv6-only agent behind DNS64 and NAT64, a target that resolves to
`64:ff9b::cb00:710a` is checked as `203.0.113.10`, and
`64:ff9b:1:a9fe:a9:fe00::` is checked as `169.254.169.254`, which
`@cloud_metadata` denies. If your network uses a NAT64 prefix of its own,
routesight doesn't recognize it: list the prefix in `egress_denylist`, or keep
it outside the host-policy `egress_ceiling`, so agents can't reach your IPv4
ranges through it.

## CP host policy

The settings that bound what a stolen writer cert could do (the trust anchors
for client certs, how a cert maps to an operator, inventory syncer, admin or
agent, how long a cert that writes config or inventory may live, revocations,
limit ceilings and egress bounds) are the CP's host policy. It covers the whole
mesh; nothing in it belongs to one CP node. Only a CP node changes it: each
node can read a host-policy file you put on it ("Host policy from a file"
below), and root or the CP's user can apply one through the node's local admin
socket. Any operator or admin cert can read it (`routesight cp host get`,
`cp host diff`) but not change it; `inventory` and `agent` certs cannot read
host policy. On a multi-node CP, run the host commands on any node: a follower
passes them to the leader. Keep the host-policy file in git beside the mesh
config. In a container, run the host commands below with `docker exec` or
`kubectl exec` into a CP container instead of `sudo`.

**The CP's own metrics, event log and audit log.** Each CP node's metrics
push, event-log forwarder and audit forwarder take their endpoints, client
certs, CA bundles and audit-log retention from the node's local config
(`/etc/routesight-cp/config.yaml`), not from host policy, so a node reports a
failed start and ships its audit log even before it has a store. Set them
before the first start. Like every local-config setting, a change takes
effect when the CP restarts:

```yaml
metrics_push:
  endpoint: https://vm.example.net:8428/api/v1/write
  cert_path: /etc/routesight-cp/push.crt
  key_path: /etc/routesight-cp/push.key
  trust_bundle: /etc/routesight-cp/vm-ca.pem
event_log_forwarder:
  endpoint: https://vl.example.net:9428
  cert_path: /etc/routesight-cp/events.crt
  key_path: /etc/routesight-cp/events.key
  trust_bundle: /etc/routesight-cp/vl-ca.pem
audit_log_forwarder:
  endpoint: https://vl.example.net:9428
  cert_path: /etc/routesight-cp/audit.crt
  key_path: /etc/routesight-cp/audit.key
  trust_bundle: /etc/routesight-cp/vl-ca.pem
  expected_client_cert_san: audit-cp1.example.net   # optional
```

`audit_log_rotate_size` and `audit_log_retain_count` (64 MiB and 8 rotated files
by default) set the audit log's rotation in the same file. On production CPs,
place `audit_log_path` on a dedicated volume (or provision ≥10 GiB on
`${StateDirectory}`) so audit retention can never exhaust space for `state.db`,
`raft.db`, or the high-water mark; use `routesight cp audit archive` to offload
rotated files when recovering from `audit_mutations_blocked{reason="retention"}`.

Each client pins only the CAs in its own `trust_bundle`; two clients may name
the same file. Where VictoriaMetrics or VictoriaLogs sits behind a proxy that
takes a token instead of a client cert, give the client an
`authorization_file` (see "Metrics and logs backends"). Startup or reload
credential/cert/bundle load failures on `metrics_push`, `event_log_forwarder`,
or `audit_log_forwarder` degrade gracefully (logging `error`, incrementing
`*_failures_total{reason="config_load"}`, and retrying every 30 s) so a transient
secret-agent glitch never crashes Raft or agent probing.

**Which certs are operators, inventory syncers, admins and agents.** The CP
maps each client cert to a principal by its SANs, through four flat templates
under `principals:` in `host-policy.yaml` (no `mesh:` wrapper). The defaults are
URI SANs:

```yaml
kind: HostPolicy
principals:
  operator: "uri:cli:{name}"          # read-only + ad-hoc probes + cluster:read
  inventory: "uri:inventory:{name}"   # reads + inventory apply/delete ONLY on inventory/{name}
  admin: "uri:cli:{name}:admin"       # applies mesh & all inventory, rotates PSK
  agent: "uri:agent:{name}"           # {name} is the agent's name in mesh or inventory
```

Note that `inventory` certs (`uri:inventory:{name}`) are strictly scoped to
write/delete only their own named source `inventory/{name}` (attempting any
other source fails with exit `65`). If you opt into exposing `HostAdmin` over a
TCP listener via `api_listeners` in CP local config, that listener uses its own
separate `trust_bundle` and `host_admin_principal` (`principal_type = host_admin`)
— never regular `admin` certs.

If your CA can't issue those, write templates it can: `email:{name}@corp.example`
for operators from Active Directory, say, or `dns:{name}.agents.corp.example`
for agents. `{name}` stands for 1 to 64 letters, digits, `.`, `_` or `-`; DNS
SANs compare without case. A cert must match exactly one principal: one that
matches none, or matches two (an operator and an admin, say), is refused, and
the CLI exits `78`. Give admins and inventory syncers templates no ordinary
cert matches, such as separate domains or URIs, never one every employee's cert
carries. And pin the CA that issues your operator, inventory and agent certs as
`trust_anchors.inbound`, not your enterprise root: with
`email:{name}@corp.example` and a forest root as the anchor, every employee's
cert would be a read-only operator. Agent names in `mesh.yaml` and inventory
files must fit `{name}` too, or `apply` / `inventory apply` rejects them. The
CLI can't see the templates, so its `principal=` banner prints the cert's SANs.

**How long a cert that writes config or inventory lasts.** The CP refuses an
`admin` cert or an `inventory` cert whose validity period is longer than
`writer_cert_max_lifetime` (24 hours by default), on every request, and the CLI
says so and exits `78`. Configure `cp_client.exec` (and named `profiles:` for
`--profile <name>`) in `~/.config/routesight/config.yaml` so the CLI
automatically mints/caches short-lived certs from `step ca certificate …` or
`vault write pki/issue/…` whenever your cert is missing or near expiry. If your
CA can't issue certs that short, raise `writer_cert_max_lifetime` in
`host-policy.yaml` and apply it. Root or the CP's user on a CP node always has
every admin action without a cert, so the cap can't lock you out. `agent` certs
and `operator` certs have no lifetime cap. Every cert's dates are checked on
every request, not only when it connects, so an expired cert stops working on
connections it already holds; an agent that loads a renewed cert reconnects
with it.

**First install** (and rebuild), on the first CP node:

1. `sudo routesight cp master-key generate --owner routesight-cp`. It writes
   the 32-byte raw master key to `master_key_path` (`/etc/routesight-cp/master.key`
   by default), owned by the CP's user at mode `0600`, and never overwrites an
   existing key: if the file is there, it exits `66` and changes nothing. Run it
   as root because systemd creates `/etc/routesight-cp` owned by root. On macOS,
   where the CP runs as root, leave out `--owner`; in a container, run it as
   the CP's UID.
2. *(Rebuild only)* Stop the CP. On a single-node install (`cluster.join` empty),
   run `sudo -u routesight-cp routesight cp store move-aside --reason "rebuild"`
   to move `state.db`, `raft.db`, and `snapshots/` aside (keeping any existing
   `applied-index.high-water` file in place). On a multi-node rebuild from
   scratch (`cluster.join` non-empty), start the seed node with a fresh empty
   `StateDirectory` (no stale `applied-index.high-water`, because `cp hwm-reset`
   rejects an empty store when `cluster.join` is set).
3. Put the host-policy file on the node, owned by root and writable by no one
   else (mode `0644` is fine; it holds no secret), with its CA inline under
   `trust_anchors.inbound_pem` (`routesight cp host render -f host-policy.yaml`
   inlines `trust_anchors.inbound` PEM files for you), and name it in the CP's
   local config: `host_policy_path: /etc/routesight-cp/host-policy.yaml`.
4. Start the CP. *(Single-node rebuild only)* If an old
   `applied-index.high-water` file remains, the node starts held in safe mode;
   release it first with
   `sudo -u routesight-cp routesight cp hwm-reset --yes --reason "rebuild"`.
   Then explicitly initialize the new Raft cluster on the seed node:
   ```sh
   sudo -u routesight-cp routesight cp cluster bootstrap --reason "initial install"
   ```
   A node with an empty store never auto-bootstraps silently, so all 3 nodes of
   an HA cluster can share the exact same `cluster.join` list from Day 0. With
   `host_policy_path` set, the node applies the host-policy file at once and
   opens TCP `:7443`.
5. Apply `mesh.yaml` (and any inventory sources, or atomically with
   `routesight apply -f mesh.yaml --inventory k8s.yaml`), which creates the mesh
   PSK declared under `psks:`.
6. For a multi-node CP, add the other nodes (see "CP high availability"),
   each with the same file at its `host_policy_path`.

To apply host policy by hand instead, leave `host_policy_path` out. The CP
then serves only its local socket, with TCP `ControlPlane`/`PSKService` closed,
until you run
`sudo -u routesight-cp routesight cp host apply -f host-policy.yaml --reason "install"`
(after `cp cluster bootstrap`); a file applied this way may name its CA as a
PEM file beside it (`trust_anchors.inbound: ca.pem`), which the command reads.

**Host policy from a file.** A CP node with `host_policy_path` set reads that
file when it starts and about every 30 seconds after. The file is a flat
host-policy YAML document with a top-level `serial`, a whole number above 0 that
you raise with every change:

```yaml
kind: HostPolicy
serial: 42
reason: "trust the site-b CA"     # optional; audit reason (and cp host apply fallback)
unrevoke: []                      # deny_list entries this change drops
trust_anchors:
  inbound_pem: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
# principals, deny_list, ceilings, egress_relaxable, egress_ceiling
```

When a node's file carries a higher serial than the CP has stored, the node
applies it through the leader, with every check `cp host apply` makes, and
the audit log records it under the principal `local_file` with the file's
path and SHA-256; git says who changed it. A file with a lower serial is stale
(ignored, setting `routesight_cp_host_policy_file_stale = 1` and firing
`cp_host_policy_file_stale` after 30 min so stale Ansible/ConfigMap nodes are
noticed). A file with the stored serial and different content is refused: the
node logs both hashes and raises `cp_host_policy_file_refused`; give it a new
serial. Use `routesight cp host export` to dump the live stored policy back to a
clean YAML file.
The node refuses, with the same alert, a file that is missing, doesn't parse,
fails validation, names a PEM file instead of carrying its CA inline (each
node could read a different one), or that anyone but root or the CP's user
can write, and one that would drop a revocation without naming the entry in
its `unrevoke` list, as `cp host apply` needs `--unrevoke` (`local_file`
`unrevoke` is also forbidden while `host_policy_required` holds and
`stored_serial > 0`).

Stamp the serial in your pipeline rather than by hand, from something scoped to
the host-policy file itself so unrelated repo commits don't churn the serial:
the pipeline's host-policy run number, or
`git rev-list --count HEAD -- host-policy.yaml` on a branch you never rewrite. A
homelab can leave `serial` out: a file without one is applied on first install.
After that, change host policy by editing the file and running
`cp host apply -f` on it. A node whose file has no serial and differs from
what the CP last applied refuses it and raises `cp_host_policy_file_refused`,
so an edit you forgot to apply doesn't go unnoticed; once `cp host apply`
has applied it, the alert clears.
`cp host apply` needs no serial; given a file that has one, it stores that
serial whatever its value, which is how you bring down a serial set too high.
`cp host diff -f <file>` says whether a file's serial is behind, current or
in conflict with the CP's.

**With Ansible or other configuration management**, template the host-policy
file onto every CP node at `host_policy_path` (owned by root, mode `0644`)
and let each node pick it up, rather than running `cp host apply` from a
task: every node gets the same file, the serial keeps a host the play missed
from rolling the others back, and the play needs no `sudo -u routesight-cp`.
Template the serial from git (`git rev-list --count HEAD -- host-policy.yaml`)
or the pipeline as above. A node that reads a half-written file refuses it as
invalid and applies it at its next poll, once the file is whole.

**Egress on a LAN mesh.** Agents on private addresses probe destinations in
`@private` (or another of the 7 default-deny sets: `@cloud_metadata`, `@private`,
`@cgnat`, `@link_local`, `@loopback`, `@ula`, `@special`), which the default
`egress_denylist` blocks — including literal private IPs in listeners'
`advertised_endpoints`. First list the ranges your mesh probes in
`host-policy.yaml`'s `egress_relaxable` and apply it on a CP node; then relax
the mesh config inside those ranges using `egress_denylist_exclude: ["@private"]`
(so you never have to copy-paste the other 6 default-deny sets) or a per-probe
`allow_egress`. `apply` rejects a relaxation outside `egress_relaxable`, a
listener advertising a literal IP outside host-policy egress bounds, or a probe
targeting a literal endpoint that its egress policy denies (exit `66`). Test
rules offline with `routesight egress explain <ip> -f mesh.yaml --host-policy host-policy.yaml`.

**Revoking a cert or quarantining an agent.** `sudo -u routesight-cp routesight cp revoke sha256:<fingerprint> --reason "<why>"`
(or `cp revoke --agent <name> --reason "<why>"` to quarantine an agent principal
across cert renewals) takes effect at the cert's next request, and its
`--reason` becomes the entry's reason. Add the entry to `host-policy.yaml`'s
`deny_list` as well, with the same reason, and a new serial if the CP reads the
file: a later apply of a file without it is refused unless you pass `--unrevoke`
or list the entry under `unrevoke` (editing only the `reason` text is neutral
for tightening). `cp revoke` leaves the serial as it is. Every operator cert can
read the deny-list, reasons included, so keep a reason terse: a ticket number,
not the story.

A `sha256:` or `spki-sha256:` deny-list entry revokes one cert or one key, not a
person or an agent. cert-manager (1.18 and later, by default) and SPIRE issue a
new key at every renewal, so the next cert gets past an entry for the old one.
To cut off an agent immediately across renewals, use `cp revoke --agent <name>`
and remove it from `mesh.yaml` / its inventory source. To cut off a person, have
your CA or identity provider stop issuing to them and revoke what they hold.

**A compromised agent.** Quarantine/revoke it with `cp revoke --agent <name>`
(or its active `cert_fingerprint` from `routesight inspect agents`), so it can't
fetch new keys, then remove the agent from the mesh config or inventory source
and `apply`. Each peer drops that agent's keys the next time it fetches config,
within a round trip for connected agents, and from then on its keys work
nowhere. Every pair of agents has its own keys, derived from the mesh PSK on the
CP (bound to each agent's monotonic `key_epoch`), so the agent never held the
PSK or any other pair's keys: it could forge or replay traffic only on its own
pairs, there's nothing to rotate, and `auth: hmac` traffic between the other
agents carries on undisturbed.

**The mesh PSK.** The mesh config's `psks:` names one PSK, which every
`auth: hmac` listener needs, a TCP listener that uses TLS included: TLS on the
TCP probe carries the frames and is part of what the probe measures, and each
frame still carries its MAC. A config whose listeners are all `auth: none` can
leave it out.
Rotate it with `routesight psk rotate <name> --reason ...`. To replace it under
a new name, declare the new name in `psks:` and run
`routesight apply -f mesh.yaml --remove-psk <old name>`. That cuts over at once,
as `psk rotate --emergency` does: `auth: hmac` traffic between two agents fails
until both have fetched the new keys, up to two reconcile intervals.
`routesight diff` shows the PSK it will create.

**Rotating a CA.** For the CA that issues client certs, add the new CA to
`host-policy.yaml`'s anchors and apply it, by raising the file's serial or with
`cp host apply`; the CP uses it at once. Every other CA sits in a `trust_bundle`
file named in a daemon's local config (`cp_client`, `metrics_push`,
`event_log_forwarder`, `audit_log_forwarder`, and the CP's `cluster`): all
`trust_bundle` files, leaf certs and keys, and authorization files hot-reload
automatically on the 30-second poll loop with **no daemon restart required** (an
invalid file keeps the last good bundle in place and increments the load-failure
metric).

**PKI tools that write bundle files** (cert-manager trust-manager, SPIRE
spiffe-helper, Vault Agent templates): point the host-policy file at the
bundle the tool writes, and have the tool's on-change hook run
`routesight cp host apply -f <host-policy file> --reason "<tool> bundle update"`
as the CP's user. A file the CP reads by itself must carry its CA inline, so
with `host_policy_path` set, put the new bundle into that file and raise its
serial where you build the file, not from a hook on each node, whose serials
could disagree.

## Certificates and PKI

routesight works with the certs your PKI already issues: step-ca, Vault,
cert-manager, SPIRE, Active Directory Certificate Services, AWS Private CA or
Google CAS. What it needs of them:

- **Names in SANs, not the CN.** Go ignores the CN. A server cert (the CP's,
  VictoriaMetrics' and VictoriaLogs', a TCP listener's) needs a DNS or IP
  SAN for every name clients dial; a URI SAN doesn't count for a server. On
  SPIRE, add DNS names to the registration entries of the CP and of TCP
  listeners.
- **The right key usages.** A client cert needs the `clientAuth` extended key
  usage; cert-manager leaves it out by default, so add `client auth` to the
  Certificate's `usages`. A CP node's cluster cert serves as both client and
  server, so it needs `serverAuth` and `clientAuth`.
- **PEM files.** Every cert, key and CA bundle is a PEM file. AD CS exports
  PKCS#12 (`.pfx`) by default; convert it with
  `openssl pkcs12 -in cp1.pfx -clcerts -nokeys -out cp1.crt` and
  `openssl pkcs12 -in cp1.pfx -nocerts -noenc -out cp1.key` (`-nodes` before
  OpenSSL 3).
- **Full CRLs.** If you point `revocation_crl_paths` at CRL files, use full,
  unpartitioned CRLs: the AD CS base CRL, Vault's `/pki/crl`, AWS Private
  CA's complete CRL. The CP rejects a delta or partitioned CRL and counts it
  in `routesight_cp_revocation_load_failures_total{reason="unsupported"}`.
- **Key files a daemon can read, and nobody else.** A private key, the master
  key and an authorization file must be owned by the daemon's user or root and
  give other users no access; the group may read it. That admits a systemd
  credential and a Kubernetes Secret mounted with `fsGroup` as they are. Anyone
  in the file's group can read it, so keep the group to the daemon's user: on
  Kubernetes, `fsGroup` puts every container in the pod in it.

**SPIRE.** A SPIRE server with no upstream authority signs with its own CA,
which it rotates every 24 hours by default. Although `trust_bundle` files now
hot-reload on the 30-second poll loop, `tls_trust_bundle_expiry_warn` (< 30 d)
and `tls_trust_bundle_expiry_critical` (< 7 d) will fire continuously against a
24-hour root. Run SPIRE with an `UpstreamAuthority` plugin (`disk`, `vault`,
`aws_pca` or `cert-manager`) instead: the trust bundle then holds your
long-lived upstream root, and SPIRE's own intermediate rotates underneath it
without alerting. SVIDs carry one `spiffe://` URI SAN, so map them with URI
templates such as `uri:spiffe://corp.example/routesight/agent/{name}`.

## Metrics and logs backends

**Metrics** go out with Prometheus remote write 1.0, to the full URL in
`metrics_push.endpoint`. VictoriaMetrics (single-node and cluster) is what routesight is tested
against (`https://<host>:8428/api/v1/write`);
Prometheus with its remote-write receiver turned on, Mimir, Cortex, Thanos
Receive, vmagent and hosted Prometheus services should work too. Each daemon sends a
series' samples in time order, so the receiver doesn't need out-of-order
ingestion, except for the last push of a graceful stop, which sends its final
snapshot before any buffered samples; a receiver without out-of-order
ingestion drops those. The shipped alert and recording rules use only
functions PromQL and MetricsQL share, so they run on vmalert and on a
Prometheus or Mimir ruler.

**Events and audit** go to VictoriaLogs' `/insert/jsonline` API under the
forwarder's `endpoint`. To use another log store (Loki, Elasticsearch,
Splunk, a SIEM), leave `event_log_forwarder.endpoint` (and on CP nodes
`audit_log_forwarder.endpoint`) unset and point your log shipper (Vector,
Fluent Bit, Grafana Alloy, Elastic Agent, Splunk's forwarder) at the local
files: `events.jsonl` in each daemon's state directory and `audit.jsonl` on
each CP node. Each line is one JSON object: take `time` (RFC 3339 with
nanoseconds) as the timestamp and `msg` as the message, and `service`
(`events` or `audit`), `agent` or `node` as stream labels. The daemon
rotates each file by renaming it to `<file>.<n>` and starting a new one, so
use a shipper input that follows renamed files. `events.jsonl` rotates at
`event_log_rotate_size` (64 MiB) and keeps `event_log_retain_count` (4)
rotated files, shipped or not. Without the built-in audit forwarder, the CP
can't see how far your shipper has read, so it deletes rotated audit files by
count alone: a shipper more than `audit_log_retain_count` files behind loses
the files deleted before it got to them.

**Receivers that take a token.** Open-source VictoriaMetrics and VictoriaLogs
don't check client certs, and hosted services usually authenticate with a
token. Give `metrics_push`, `event_log_forwarder` or `audit_log_forwarder` an
`authorization_file` holding the whole header value, `Bearer <token>` or
`Basic <base64 of user:password>`, held to the same rules as a key file
(above). With it set, the client cert is optional. The daemon re-reads
the file about every 30 seconds, so a rotated token needs no restart.

**Keep the audit stream apart.** routesight can't control what a credential
may do at VictoriaLogs, so set that up there. Each forwarder should have its
own cert or token, allowed to write and not to read, and a stolen audit
forwarder credential must not be able to write other streams. VictoriaLogs
Enterprise can check client certs; with the open-source build, put an
authenticating proxy such as `vmauth` in front and route each credential to
the ingestion API only:

```yaml
# vmauth: the cp1 audit forwarder's token may only insert
users:
  - bearer_token: "<cp1 audit token>"
    url_map:
      - src_paths: ["/insert/jsonline"]
        url_prefix: "http://victorialogs:9428"
```

To keep one credential from writing another's streams as well, the proxy has
to fix the `service` and `node` fields each credential writes. With open-source
VictoriaLogs, the cleanest isolation is running a dedicated lightweight
VictoriaLogs instance exclusively for CP `audit_log_forwarder` (separate port,
storage volume, retention policy, and `vmauth` bearer tokens), keeping agent
event logs on your primary VictoriaLogs instance.

## Large internal networks

There is no "trusted network" mode. On a large LAN or private WAN, what you run
into is a set of capacity defaults sized for small meshes. Each one can be
raised the same way. First raise its ceiling: put a value for the knob under
`ceilings:` in `host-policy.yaml` and `cp host apply` it on a CP node.
Then set the knob, up to that ceiling, in the mesh config and `apply` it. Set
it mesh-wide, or for a few hub agents under `agents.<name>`. Until you raise a
knob's ceiling, `apply` rejects any value above its default with exit `73`,
naming the ceiling to raise (and the top contributing Test Sets for instance/pps
breaches). `routesight diff` and `apply` mark every value above its default with
the ceiling it sits under and print estimated active series per agent, so a
raise shows up in review.

- **Probe load per agent.** `probe_instances_per_agent` (100) and
  `expected_pps_per_agent` (200) cap what one agent runs, and Test Set fan-out
  grows with the number of agents. `apply` rejects a config that puts an agent
  over either, with exit `73` naming the agent, the cap, and the top
  contributing Test Sets; `routesight diff` shows each agent's counts before
  you apply. Trigger fires count against the same `expected_pps_per_agent`, but
  only in the headroom the scheduled probes leave, which `diff` also shows: an
  agent whose scheduled probes use its whole cap sends no fire packets, and
  counts each one it skips in
  `routesight_probe_tick_skipped_total{reason="fire_headroom"}`. Leave room
  under the cap for the fires you expect.
- **Hubs and anchors.** An agent runs one probe instance per probe, target
  and address family, so one that runs all five probe types on both families
  uses 10 instances per target and reaches the default
  `probe_instances_per_agent` (100) at 10 targets. Size each hub or anchor
  from what `routesight diff` shows for it (instances and packets a second),
  and raise its caps under `agents.<name>` rather than mesh-wide.
- **Replay state.** Each `auth: hmac` listener keeps a replay window for each
  probe instance that probes it (including CP-provisioned unscheduled
  trigger-only UDP two-way and non-bare TCP instances), whatever the size of
  the mesh. The default `replay_state_max_total` (65,536) covers about 64,000
  such instances at one listener; a hub probed by more needs it raised, under
  `agents.<name>`, to at least that count + 1,024. Agents behind one NAT
  address share `replay_state_max_per_source` (16) at each listener;
  `listener_replay_state_cap_rejecting` fires when that is too low.
- **New TCP connections to an agent.** A TCP listener accepts 5 new connections
  a second (burst 10) from each /24 or IPv6 /48, capped at
  `tcp_listener_max_connections` (4,096) total and
  `tcp_listener_max_connections_per_source` (32) per /24 or /48. When many
  agents in one /24 probe the same hub, raise `tcp_listener_post_accept_rate`
  and `tcp_listener_max_connections_per_source` for the hub agents.
- **New connections to the CP.** The CP accepts 50 new connections a second
  (burst 100) from each /24 or IPv6 /64 by default (configurable in
  `host-policy.yaml` via `grpc_conn_rate_limit` and
  `grpc_conn_rate_limit_exempt_cidrs`). Addresses inside any agent's
  `agent_allowlist` or `grpc_conn_rate_limit_exempt_cidrs` receive a higher
  10× bounded bucket (500/s, burst 1,000 at defaults). Clusters managing >1,000 agents
  with active inventory syncers should run CP persistence (`state.db`,
  `raft.db`) on local SSD/NVMe storage.
- **Tiered 10,000-agent metrics sizing envelope.** Each latency histogram a
  probe instance emits is 18 series per pair under `histograms: full` vs. 2
  under `histograms: mean`. At 10,000 agents, keep a small tier of hub anchors
  (e.g. 20–50 anchors meshing full-mesh with `histograms: full` for P99/P999
  quantiles) and have the 10,000 leaf hosts probe 2–4 local anchors with
  `histograms: mean` (~100–250 series/leaf → ~1.5–2.5M total active series,
  comfortably served by a single VictoriaMetrics node or small cluster). Never
  full-mesh the leaf tier. Dashboards fall back to the mean automatically for
  pairs without buckets.
- **Egress to private ranges.** See "Egress on a LAN mesh" above.

Keep `auth: hmac`. Turning it off (`auth: none`) saves little: the MAC costs
about a microsecond per packet with SHA extensions, under 0.1 % of a core at
the default 200 packets a second, and the PSK costs one `psks:` line, since the
CP creates it and distributes the keys derived from it. It costs per-direction
loss: an `auth: none` listener can't tell which agent sent a probe, so its
counts can't be matched with the sender's. You still get RTT, round-trip loss
and one-way delay, but not upstream and downstream loss: the asymmetric-fault
panel can't cover that pair, and the destination-side panel marks it with a
note saying why and shows its destination only through ICMP or TCP app-ping
round-trip loss. An `auth: none` listener also needs an ACL, and answers
anything its ACL admits.

## Listeners behind NAT

A listener behind a home router binds a local address, advertises the
address peers should send to, and relies on a port forward on the router:

```yaml
bind_address: ":7000"
advertised_endpoints:
  - {address: home.example.net, port: 7000}   # public IP or DDNS name
```

Peers on the same LAN would then reach it through the router's public
address. That works only if the router does NAT loopback (hairpinning), and
then they measure the router, not the LAN. Add a LAN entry scoped to the
listener's own site with `sites` (split horizon):

```yaml
# on an agent with labels.site: home
advertised_endpoints:
  - {address: 192.168.1.20, port: 7000, sites: [home]}
  - {address: home.example.net, port: 7000}
```

Agents whose `labels.site` is `home` probe 192.168.1.20; every other agent
probes `home.example.net`. For each address family a prober takes the entry
that lists its site, or else the first entry without `sites`; a hostname
entry counts for both IPv4 and IPv6. A probe keeps the endpoint it chose and
never switches to another when it stops answering, so loss on that path
shows as loss. `apply` rejects a site listed on two entries of the same
family, and a family whose entries all carry `sites`, since some agent would
then have no endpoint.

## Probes and measurements

### Probe rates and bandwidth

`icmp_echo`'s send interval, `udp_twoway`'s `burst_interval` and `tcp`'s
`app_ping_interval` go down to 1 ms, 1,000 packets a second, for fast
failover and reroute checks; `udp_twoway`'s `intra_burst_spacing` has no floor.
The limit that matters is `expected_pps_per_agent` (200 by default): an
instance sending more often than every 5 ms needs that cap's ceiling and
value raised first ("Large internal networks" above).

Bandwidth is rate × size, in each direction: at 1,000 packets a second,
64-byte ICMP is about 0.7 Mbit/s and a 1,400-byte `udp_twoway` probe about 11 Mbit/s.
Aim high rates at agents or hosts you own. Routers police the ICMP sent to
their own control plane, so a fast `icmp_echo` probe at a router shows loss that isn't
on the path, and intrusion detection on someone else's network may flag it as
a ping flood.

At high rates, a socket's receive buffer can fill and the kernel drops packets
before routesight reads them. On Linux those drops count in
`routesight_socket_receive_overflow_total` for the socket, so they don't pass
for loss on the path; macOS has no per-socket count, so check
`netstat -s -p udp` for datagrams dropped on full socket buffers.

### Traffic class (DSCP)

ICMP, UDP two-way, TCP, and path probes take `dscp` (0–63, default 0), to
measure a QoS class. Host policy decides which classes the mesh config may set:
list them under `ceilings.dscp` in `host-policy.yaml` (default `[0]`) and
`cp host apply` it. Until then `apply` rejects any other value with exit `73`,
naming `dscp` as the ceiling to raise. A probe marked EF or CS6/CS7 rides in
queues meant for voice or routing traffic, so allow only the classes you mean
to measure.

The prober's per-pair series carry the class as `dscp`, so a pair probed in
two classes keeps them apart. Agents answering UDP two-way and TCP app-ping
reply in the class the request arrived with if host policy lists that class,
and in class 0 otherwise, so no listener marks replies in a class you haven't
allowed. The prober counts each reply that comes back in another class in
`routesight_dscp_mismatch_total`: something on the path re-marked or bleached
it, on one leg or the other. Path traces record the class each hop saw. Two
things are unverified: whether hosts without routesight copy the class onto
their ICMP Echo Replies, and whether TCP replies carry it reliably. A mismatch
on ICMP to a host without routesight, or on TCP, may come from the far host
rather than the network.

### TCP probe (`tcp`)

The `tcp` probe shows what a TCP application sees, not fast loss. TCP retransmits a
lost segment, so loss shows as an RTT spike and a stall behind it rather
than a lost ping, and a connection that carries a ping every few seconds
stays application-limited at any rate, so the kernel's congestion and loss
fields say little about the path. For fast loss and outage detection, use
`icmp_echo` or `udp_twoway`. TCP probe metrics:

- `routesight_tcp_connect_duration_seconds`: the TCP handshake alone. With a
  Named TLS Option, `routesight_tcp_tls_handshake_duration_seconds` times the
  TLS handshake that follows, so a slow TLS terminator doesn't look like a
  slow path.
- `routesight_tcp_connect_failures_total{reason}`: `refused` (a reset:
  nothing listens, or a firewall rejects) apart from `timeout` (no answer: a
  firewall drops), plus `unreachable`, `tls` and `other`.
- `routesight_tcp_retransmits_total` and
  `routesight_tcp_connections_closed_total{reason}`.
- With app-ping on, `routesight_rtt_seconds{probe="tcp"}` and the sent and
  received counters, as for `icmp_echo` and `udp_twoway`.

### Targets that don't resolve

Each agent resolves FQDN targets itself — both `host:` entries and DDNS names
in a target agent's `advertised_endpoints`. While a name has no current
address, the probe sends nothing to it and counts nothing as lost; each tick
it skips counts in `routesight_probe_tick_skipped_total{reason="unresolved"}`
(which also drives the `unreachable_pair_dns_stale_persistent` alert and
`pair_classification`), so a gap in that pair's series has a visible cause. A
target whose every address egress policy denies is skipped the same way and
counted as `reason="egress_denied"`.

### Path changes

The `path` probe traces only the path out. Two cheaper signals help with the path
back and with path length:

- `routesight_reply_hop_limit_changes_total` counts, on `icmp_echo` and `udp_twoway`, each
  change in the TTL (IPv6 hop limit) of the replies: the path back got longer
  or shorter. It works toward hosts without routesight too. Whether reply TTL
  stays steady across ECMP paths of unequal length is unverified, so a steady
  trickle of changes on an otherwise healthy pair may be that.
- `routesight_path_hops` holds the hop count of the `path` probe's latest trace that
  reached the target.

### Comparing numbers with other tools

Other tools use the same words for different things. Compare like with like:

| Another tool reports | What it is | The routesight figure |
|---|---|---|
| Jitter, RFC 3550 interarrival (Cisco IP SLA, Juniper RPM, RTP receivers) | a moving average, over about 16 packets, of the change in delay between consecutive packets | Mean absolute IPDV per direction: `increase(routesight_udp_twoway_ipdv_abs_seconds_total[5m])` over `increase(routesight_udp_twoway_ipdv_pairs_total[5m])`. The same quantity averaged over the window, so close on a steady path but not equal |
| Jitter as mean \|IPDV\| (irtt, Datadog, Obkio) | the mean change in delay between consecutive packets | Mean absolute IPDV, as above |
| One-way jitter (owping) | P95 − P50 of one-way delay | P95 − P50 of `routesight_udp_twoway_queueing_delay_seconds` for that direction; the base cancels |
| Frame delay range (MEF), delay variation against the minimum (Y.1540) | a delay quantile above the minimum delay | A quantile of `routesight_udp_twoway_queueing_delay_seconds`. routesight's minimum is over the last 10 minutes; theirs is usually the current measurement interval |
| Jitter as the standard deviation of RTT (network_exporter, Telegraf, ping_exporter) | the spread of RTT | Not published. Mean absolute IPDV and a quantile spread of RTT describe the same variation, in different numbers |
| Loss, round trip | packets with no reply within the timeout, over packets sent | `1 − increase(routesight_replies_received_total[…]) / increase(routesight_packets_sent_total[…])`, summed over `triggered_by` |
| Source-to-destination and destination-to-source loss (Cisco SD and DS, TWAMP far-end and near-end, irtt upstream and downstream) | loss on each leg | `udp_twoway` to an `auth: hmac` listener: sent less the far listener's `routesight_requests_received_total` upstream, and that less replies received downstream, over a minute or more |
| Late packets | irtt: reordered packets; Cisco, cloudprober: replies after the timeout | irtt's are `routesight_replies_reordered_total`; the others are `routesight_replies_late_total`, which routesight has already counted as lost |
| Loss periods, successive loss, burst ratio (Cisco, Juniper, ITU-T G.107 BurstR) | how loss clusters into runs | Mean run length: lost packets over `increase(routesight_loss_episodes_total[…])` |
| Unavailability (Y.1540 PIU: a minute counts as unavailable when more than 20 % of its packets are lost) | the share of minutes above a loss threshold | The share of one-minute windows whose round-trip loss ratio is above 0.2, from a recording rule over the loss ratio |
| Up or down (blackbox_exporter `probe_success`, network_exporter `ping_status`) | whether one probe, or any probe, got a reply | No direct equivalent: `increase(routesight_replies_received_total[…]) > 0` says any reply arrived, but a loss ratio says more |

## CP high availability

### One node or three

The CP always runs as a cluster. One node is the default and suits a homelab,
or any mesh that can ride out a CP restart: agents keep measuring on their
cached config, and only an agent that restarts while the CP is down loses its
`auth: hmac` probes until the CP is back. Run three nodes when that matters:
agents restart often (Kubernetes rollouts, cloud vantage points), new agents
must be able to join at any time, or `psk rotate --emergency` must work in the
middle of an incident. Three nodes survive the loss of one; two survive
nothing, so never run two. The third node can be small (a small VM, a
Raspberry Pi), since the CP's state is megabytes; put the three in different
failure domains where you can. Three-node clusters ship once they pass the
release's failover qualification; until then every release supports one node.
If you'd rather not run three, one node on replicated storage that your
platform restarts (VM HA, a Kubernetes Deployment with a network volume) is a
middle ground.

Only the leader serves agents and the CLI. When it fails, the others elect a
new leader within a few seconds, and agents move to it on their own.

### Pointing agents and the CLI at the cluster

Give every agent's local config (`/etc/routesight-agent/config.yaml`), and
every CLI user's config file (`~/.config/routesight/config.yaml`, or under
`$XDG_CONFIG_HOME` when you set it), a `cp_endpoints` list, and the cert and
key it presents to the CP and the CA bundle it trusts for the CP's server
cert, if they aren't at the defaults (`client.crt`, `client.key` and
`cp-ca.pem` in those same directories):

```yaml
cp_endpoints: [cp1.example.net:7443, cp2.example.net:7443, cp3.example.net:7443]
cp_client:
  cert_path: /etc/routesight-agent/agent-a.crt
  key_path: /etc/routesight-agent/agent-a.key
  trust_bundle: /etc/routesight-agent/cp-ca.pem
```

`cp_client.trust_bundle` holds the CAs that may vouch for the CP and nothing
else. An agent's `metrics_push` and `event_log_forwarder` take their own
`trust_bundle`, as on a CP node, so a public CA you add for a hosted metrics
service can never vouch for your CP.

An agent's local config needs no name. Once an agent has its config from
the CP, it labels its metrics and events with its name in the mesh config,
the one its cert maps to. Before that, as when its host isn't in the mesh
config yet, it uses `agent_name` from its local config, by default the short
hostname, so an agent whose hostname differs from its mesh name leaves a
short-lived series under the hostname when it first joins. It remembers its
mesh name in its state directory, so later restarts use it from the start.

The CP listens on port 7443 unless its `server.bind_address` says otherwise.

Agents and the CLI honour `HTTPS_PROXY` and `NO_PROXY` for every connection
they open, to the CP and to VictoriaMetrics and VictoriaLogs. The proxy only
tunnels: routesight still checks the server's cert against its own CA
bundle, so a proxy that intercepts TLS fails every connection. A proxy
between agents and the CP hides their addresses, so `agent_allowlist` and the
audit log's `source_ip` see the proxy.

Clients try the entries in order and move on as soon as one refuses; standbys
keep the agent port closed. An entry can also be a VIP, a load balancer or,
on Kubernetes, a pod's own name (see "Recipes"). Each node's server cert
must name whatever clients dial: its own hostname for a list like the one
above, the shared name for a VIP or load balancer, or both. If the certs name something else, set
`tls_server_name` on agents and CLI hosts. Expect agents back on the new
leader within a few seconds of a leader crash, and within up to about 30 seconds
when the leader's host dies or is cut off.

### Recipes

- **Endpoint list only.** Nothing else to run; remote firewalls must allow
  every node.
- **keepalived (a VIP on one L2 segment).** Give keepalived a `track_script`
  that runs `routesight cp cluster status --leader` as the CP's user, which
  exits `0` only on the serving leader, so only the leader holds the VIP. Put
  the VIP first in `cp_endpoints`.
- **BGP (bird, GoBGP, kube-vip, MetalLB).** Announce the service address only
  from the node where `cp cluster status --leader` succeeds, with BFD or a
  short hold timer so a crashed leader's route goes quickly.
- **Cloud load balancer or HAProxy.** Pass TLS through at layer 4 (a TCP or
  network load balancer, HAProxy in `mode tcp`): one that terminates TLS
  strips the client cert, and the CP refuses every call. Health-check the
  agent port with a plain TCP check; only the leader has it open, and a check
  that connects and closes without sending anything doesn't count as a failed
  handshake. The load balancer must keep the client's source address
  (client-IP preservation, no SNAT). Otherwise `agent_allowlist`, the CP's
  per-source connection limit and the audit log's `source_ip` all see the
  load balancer instead of your agents, and an allowlist entry for it admits
  everyone behind it.
- **Kubernetes.** Run the CP as a StatefulSet of three with a
  PodDisruptionBudget of `maxUnavailable: 1`, each pod with its own volume
  (`ReadWriteOncePod`, block-backed, never NFS) and the master-key Secret
  mounted, with `defaultMode: 0440` on the Secret volume (the default, `0644`,
  lets other users read it, and the CP refuses that). Match the container
  hardening in the pod and container security contexts — the CP runs at the
  `restricted` Pod Security level:
  - pod `securityContext`: `runAsUser: 65532`, `runAsGroup: 65532`,
    `runAsNonRoot: true`, `fsGroup: 65532`,
    `fsGroupChangePolicy: OnRootMismatch`, and
    `seccompProfile: {type: RuntimeDefault}`;
  - container `securityContext`: `allowPrivilegeEscalation: false`,
    `readOnlyRootFilesystem: true`, and `capabilities: {drop: [ALL]}`;
  - two in-memory `emptyDir: {medium: Memory}` volumes mounted at `/tmp` and
    `/run/routesight-cp` (for the local admin socket). Per-pod PID limits
    (`podPidsLimit`) are a kubelet setting rather than a pod-spec field.

  Give each pod three `exec` probes:
  - `startupProbe` and `livenessProbe`: plain `routesight cp cluster status`,
    which succeeds whenever the node answers on its local socket — including
    while waiting for `cp cluster bootstrap`, host policy, or `recovery_hold`
    — so Kubernetes never crash-loops a pod during Day-0 bootstrap or DR;
  - `readinessProbe`: `routesight cp cluster status --ready`, which succeeds
    only on the serving leader or a caught-up voter with `safe_mode == 0` and
    `audit_mutations_blocked == 0`, gating rolling updates and the disruption
    budget.

  Readiness doesn't pick the leader, so list every pod in `cp_endpoints` by
  its own name: through a headless Service with `publishNotReadyAddresses:
  true` (`cp-0.cp.routesight.svc:7443`, `cp-1…`), or a Service per pod. Give
  each node a server cert that covers those names, such as a wildcard over
  the headless domain. For agents *outside* the cluster, expose **one L4
  LoadBalancer Service per CP pod** (targeting `statefulset.kubernetes.io/pod-name: cp-0`, `cp-1`, `cp-2` with `externalTrafficPolicy: Local` so source IPs survive and each pod is reachable in `cp_endpoints`) — or run a small leader-label controller that labels the active leader pod for a single LoadBalancer Service; do **not** put all 3 CP pods behind one `externalTrafficPolicy: Local` LoadBalancer, because kube-proxy health checks against pod readiness will route traffic to non-leader pods whose port 7443 is closed. Each pod needs its own `cluster.identity`, cluster cert and `cluster.advertise_address` (its per-pod name; nodes look a name up again each time they connect), so render each pod's local config from its ordinal with an init container. For rotating certificates, mount Secrets or a CSI driver (e.g. `cert-manager` CSI driver / SPIRE CSI) as directories — **never** mount rotating cert or config files with `subPath` or `subPathExpr`, because Kubernetes never updates `subPath` bind mounts after rotation. Mount the host-policy file from a ConfigMap as a directory and point every pod's `host_policy_path` at it: once bootstrapped, every pod picks up a change with a higher serial once kubelet updates the volume, within a minute or two. The ConfigMap's files are root-owned at mode `0644` by default, which the CP accepts. Whoever can edit that ConfigMap can change host policy, so grant that right as you grant `pods/exec` on the CP pods. To apply by hand instead, `kubectl exec` into a pod and run `cp host apply`, never from a `postStart` hook: Kubernetes kills the container when the hook fails, and a failed apply would then crash-loop the CP.

  Because empty nodes never auto-bootstrap silently, **all three pods share the
  exact same `cluster.join` list** from Day 0 (`[cp-0.cp.routesight.svc:7444,
  cp-1..., cp-2...]`). Once the StatefulSet starts:
  1. Bootstrap `cp-0`: `kubectl exec cp-0 -- routesight cp cluster bootstrap --reason "initial cluster"`.
  2. Register `cp-1` and `cp-2`: `kubectl exec cp-0 -- routesight cp cluster join cp-1 --identity <cp-1's cluster.identity> --reason "add cp-1"` (and `cp-2`). Each waiting pod polls `cluster.join`, joins as a non-voter, proves it holds the same master key, and is promoted automatically.

  **Offline Kubernetes recovery Job.** Because `cp store restore` and `cp cluster
  recover` run offline against a stopped pod's PVC, scale the StatefulSet to 0
  and run a one-shot Job mounting the survivor's PVC at `/var/lib/routesight-cp`
  as `runAsUser: 65532` with `command: [routesight, cp, cluster, recover, --voter, cp-0, --yes, --reason, "quorum loss"]`
  (or `cp store restore -i /backup/cp.snap --yes --reason "restore"`), then scale
  the StatefulSet back up and complete `cp host apply` / `apply` / `psk rotate --emergency` / `cp recovery-complete`.

### Building a three-node cluster

On every node, set in the CP's local config `cluster.node_name`,
`cluster.identity` (a SAN that the node's cluster cert carries),
`cluster.bind_address`, `cluster.advertise_address` (an address or a DNS
name, which the other nodes look up again each time they connect),
`cluster.cert_path`,
`cluster.key_path` and `cluster.trust_bundle`, the same `cluster.join` list
naming all three nodes, the same `host_policy_path` file if it reads one, and
its own `metrics_push`, `event_log_forwarder` and `audit_log_forwarder`
settings ("The CP's own metrics, event log and audit log" above), so a node that
fails to join reports why. Issue cluster certs from a CA that issues nothing
else, never your agent or operator CA. If you can't (one SPIFFE trust domain
for everything, say), know that while a node is joining, until it has the
cluster's membership, any cert from that CA can connect to it on the cluster
port; the firewall below is then what keeps other workloads out.

Firewall the cluster port so that only the other CP nodes' addresses can reach
it (pinned Raft members' resolved `advertise_address`es are exempt from the
cluster-port `/24` pre-TLS rate limiter, while unknown sources are limited).

1. Start all three nodes with empty state directories and identical
   `cluster.join` lists, after copying the single generated master key to all
   three nodes over your secret channel (systemd `LoadCredentialEncrypted=`,
   Kubernetes Secret, config management — never run `cp master-key generate` on
   a joining node).
2. On the seed node (`cp1`), bootstrap the cluster:
   `sudo -u routesight-cp routesight cp cluster bootstrap --reason "initial cluster"`.
3. On `cp1`, register each joining node:
   `sudo -u routesight-cp routesight cp cluster join cp2 --identity cp2.cluster.example.net --reason "add cp2"` (and `cp3`).
4. Each joining node joins as a non-voter, proves it holds the same master key,
   and is promoted. If a node started with the wrong master key, it fails the
   key check and exits without being promoted: fix its key file, wipe its
   partial `StateDirectory` (`cp store move-aside`), `cp cluster remove` it if
   needed, and join it again.
5. Check with `routesight cp cluster status` (or remotely with
   `routesight inspect cluster`).

### Day-2 operations

- **Upgrades.** Upgrade one node at a time, followers first, and after each
  wait until `routesight cp cluster status --ready` succeeds on it, which
  means it's back as a voter and caught up. Restarting the leader hands
  leadership to a healthy follower before it stops, so agents move over
  within a second or two. The replicated cluster feature level does **not**
  auto-promote when the last node comes up, giving you a bake and downgrade
  window; once satisfied, run
  `sudo -u routesight-cp routesight cp cluster upgrade-feature-level --reason "promote vX.Y"`
  to enable any new Raft command versions.
- **Replacing a node.** `cp cluster remove <node> --yes --reason ...`, then join
  the replacement as above. Agents notice nothing.
- **A node's store rolled back** (its `state.db` / `raft.db` replaced by an
  older copy, say). The node notices, because its high-water mark records the
  last change it applied, moves its old state aside and rejoins by itself; the
  audit log records it.
- **A node's VM, volume or whole state directory restored** (a VM snapshot
  reverted, a volume snapshot or backup restored). The mark comes back with
  the store, so the node doesn't notice. On a cluster whose other nodes kept
  running, stop the restored node, run
  `sudo -u routesight-cp routesight cp store move-aside --reason "rejoin after snapshot"`,
  and start it: the mark then holds it, and it rejoins by itself. On a
  single-node CP, or when you restored every node, finish as a whole-cluster
  restore does: `cp hwm-reset --yes --reason ...` (enters `recovery_hold`),
  host policy (`cp host apply`, or let `host_policy_path` apply),
  `routesight apply -f mesh.yaml` from git (plus `routesight inventory apply`
  for git-managed inventory sources; live syncers re-apply on their own),
  `psk rotate <name> --emergency --yes --reason ...`, and finally
  `cp recovery-complete --reason ...` to open TCP `:7443`.
  Off the host, `cp_applied_index_regressed` fires when a node's applied Raft
  index drops within the same `cluster_epoch` (deliberate restores and rebuilds
  bump `cluster_epoch`, avoiding 30-day false-positive silences).
- **A node lost its state directory** (a deleted volume claim, a re-imaged
  disk). Start it again with an empty state directory, its identity and its
  `cluster.join`: once its old self has been out of touch with the leader
  for a minute, the leader lets it rejoin under a new server ID. While a
  node with that identity is still in touch, the leader refuses it, so a
  cloned VM never pushes out a live node.
- **A node's store is corrupted.** The node stops serving, raises
  `bbolt_corruption_detected`, moves its store (`state.db`, `raft.db`,
  `snapshots/`) aside and exits; when it restarts it rejoins by itself, as a
  rolled-back node does. The alert fires every time, and corruption that comes
  back means a failing disk: replace it. A single-node CP can't rejoin
  anything, so it stays held with its store moved aside until you rebuild or
  restore it. A node keeps only its latest moved-aside store (`state.db.aside`,
  `raft.db.aside`); the next move replaces it.
- **Backups.** Replication isn't a backup: a bad `apply` replicates.
  `cp cluster snapshot -o <file> --reason ...` writes a consistent snapshot
  archive of the leader's replicated state (mode `0600`). It holds the
  encrypted PSK, so protect it like `state.db`. In a container with no shell
  tools, `-o -` writes it to stdout
  (`kubectl exec cp-0 -- routesight cp cluster snapshot -o - --reason backup > cp.snap`),
  and the file's mode is then yours to set (`chmod 0600 cp.snap`). Git (mesh
  config and host policy) plus a rebuild remains the main recovery.

### Losing quorum

If two of three nodes are gone for good, the survivor cannot elect itself.
Stop the CP on each surviving node and run, on each, with the same list (add
`--replace-self --new-identity <id> --new-advertise <addr>` if recovering a
backed-up store onto replacement hardware):

```sh
sudo -u routesight-cp routesight cp cluster recover --voter cp1 --yes --reason "cp2 and cp3 lost"
```

`recover` refuses, changing nothing, if a `--voter` isn't a member or the list
leaves out the node you run it on. Start the survivors; `recover` sets
`recovery_hold` and `host_policy_required` safe mode so TCP `:7443` stays
closed while you reconcile any changes the lost nodes may have committed:

1. `cp host apply -f host-policy.yaml --reason ...` (if `host_policy_path` is
   set, the node applies it automatically when valid).
2. `routesight apply -f mesh.yaml` from git (over the local admin socket), plus
   `routesight inventory apply -f <file> --source <name>` for any git-managed
   inventory sources (or trigger live inventory syncers once TCP opens). A
   document that lost nothing commits nothing.
3. `routesight psk rotate <name> --emergency --yes --reason ...` for the mesh
   PSK, the name in `psks:`. `auth: hmac` traffic fails for up to two reconcile
   intervals while agents pick up the new keys.
4. `sudo -u routesight-cp routesight cp recovery-complete --reason "quorum recovered"`
   to clear `recovery_hold` and open TCP `:7443` to agents and CLI clients.

Then join replacement nodes. Never run `recover` while the other nodes might
come back: a partition looks like a loss, and two halves forced apart become
two clusters.

### Restoring the whole cluster from a backup

Stop every node. On one node, place the snapshot archive with proper ownership
and mode (`install -o routesight-cp -g routesight-cp -m 0600 cp.snap /tmp/cp.snap`)
and restore it offline:

```sh
sudo -u routesight-cp routesight cp store restore -i /tmp/cp.snap --yes --reason "disaster restore"
sudo -u routesight-cp routesight cp cluster recover --voter cp1 --yes --reason "single survivor restore"
```

Start the node. Its high-water mark may be ahead of the backup (or missing on a
new host), so run `sudo -u routesight-cp routesight cp hwm-reset --yes --reason "restore"`,
then complete steps 1–4 from "Losing quorum" above (apply host policy, apply
`mesh.yaml` and inventory sources from git, run
`psk rotate <name> --emergency --yes --reason ...`, and run
`cp recovery-complete --reason "restore complete"`), then join the other nodes
with empty state directories.

### Scripts

Every CP command takes its input as flags. Destructive commands (`psk rotate`,
`apply --remove-psk`, `inventory delete`, `cp cluster remove`,
`cp cluster recover`, `cp store restore`, `cp hwm-reset`) prompt only on a
terminal; anywhere else they fail with exit `2` unless you pass `--yes`. A
local admin socket that isn't there yet, because the CP hasn't started, exits
`69`, so a script can wait for it. `cp hwm-reset` on a node the high-water mark
doesn't hold does nothing and exits `0`, so a rebuild script can run it
unconditionally. Optimistic-concurrency conflicts (`--if-generation`) exit `67`
so scripts can cleanly re-fetch and retry; `psk rotate` carries an automatic
`idempotency_token` so ambiguous network retries never double-rotate.

## Rolling out config changes

`routesight apply` commits a change, and every agent whose config it changes
gets it within about a round trip; there are no stages. An agent that isn't
connected gets it when it reconnects. To test a change on a subset of the fleet
first, target a label subset in `mesh.yaml` (e.g. `{labels: {site: canary}}`)
or update one site's inventory source first ("Mesh config and named inventory
sources" below).

### Watching a rollout

Each agent reports the config it applied, and the CP exports
`routesight_cp_agent_config_current{agent}`: 1 while the agent runs the config
the CP would send it now, 0 otherwise, whatever changed (`mesh`, an
inventory source, host policy, a PSK rotation). The
`agents_not_current` panel on `mesh-overview` counts the agents still at 0,
and `routesight inspect agents` lists each agent's state. An agent that is
connected, has no rejection pending and is still
not current 5 minutes after a change raises `agent_config_not_current`; one
that rejected its config raises `agent_config_rejected` instead.

In a pipeline, let `apply` wait for the rollout:

```
routesight apply -f mesh.yaml --wait 2m
```

It exits `0` once every agent the change reached runs its current config (use
`--wait-connected-only` to skip offline agents or `--wait-min-ready <n>` for a
threshold), and `76` when the wait ends first (failing fast on new load errors),
listing each agent that isn't current (and whether it's connected), reported a
load error it didn't report before, or rejected its config. Exit `76` means the
change is committed: stop the pipeline, look at the agents it lists, and fix
forward with another `apply`. `--json` prints the list as JSON.

### A listener change that fails on a host

Some failures show only on the agent's host: a bind address it doesn't have, a
port another process holds, a missing capability, TCP listener TLS files that aren't
there. When a changed listener fails like that, the agent keeps running the
listener's previous definition, as long as the change leaves its `auth` and ACL
alone; a change to either stops the listener instead, so a failed tightening
never leaves the looser listener open. Either way the agent reports a load
error (`inspect agents` names the listener, and `agent_config_load_errors`
raises a ticket after 15 minutes) and tries again every 30 seconds, so a port
that frees up or a cert that arrives late fixes itself.

An agent that starts with a cached config in which no listener works asks the
CP for its config before it gives up. If the fresh config has the same problem,
it reports the load errors and exits, and systemd or Kubernetes restarts it
with backoff (up to 5 minutes); three tries in an hour raise
`daemon_crash_loop`. Fix the config with `apply`, and the agent picks it up at
its next start. An agent that crashed while loading its cached config skips
that config at its next start and waits for the CP's.

### Trying a risky listener change on a few agents first

Each listener belongs to one agent, so you can stage a listener change by
hand: apply it to two or three agents' listeners with `apply --wait`, check
their load errors and the `pair_classification` panel, then apply it to the
rest.

### What a new pair looks like

An agent starts a new probe as soon as its config arrives, which can be a
moment before the target has the new pair's keys or has bound a new or moved
listener. A new pair can lose a packet or two in its first second, and
`pair_classification` shows that as stale config, not network loss; a listener
whose change failed on its host shows as config error. Right after an `apply`
that adds probers to a listener, that listener's `listener:auth_fail` events
may show `missing_psk` from `<unregistered>` senders for about a second: the
same gap, not a scan.

### Limits `apply` enforces

- **Config size per agent.** `apply` refuses a change that would make any
  agent's config response larger than 32 MiB, leaving room for a PSK rotation,
  with exit `73` naming the agent. Only a hub that tens of thousands of agents
  probe gets near it.

## Mesh config and named inventory sources

A small or static mesh can skip named inventory sources completely: put
everything — mesh-wide settings, `psks:`, Named TLS Options, egress lists,
Host Pools, Probes, Test Sets and `agents:` — in one `mesh.yaml` and manage it
with `routesight apply -f mesh.yaml`.

When part of your fleet is dynamic — Kubernetes nodes managed by a DaemonSet
controller, routers synced from NetBox/Nautobot, or cloud autoscaling groups —
keep probes, Test Sets, egress lists, Named TLS Options and `psks:` (plus any
static PoPs) in `mesh.yaml`, and push dynamic agents into named inventory
sources (`inventory/<source>`) with `routesight inventory apply`.

### How `mesh` and `inventory/<source>` fit together

- **`mesh`** (`routesight apply -f mesh.yaml`) is the primary mesh config
  document. It holds mesh-wide settings, `psks:`, Named TLS Options, egress
  lists, Host Pools, Probes (including `triggers` and `allow_egress`), Test
  Sets, and optional static `agents:`. Only `admin` certs (and `local_uid`)
  may apply it.
- **`inventory/<source>`** (`routesight inventory apply -f <file> [--source <name>]`)
  holds **only** `agents:` (each agent's listeners in either `auth` mode,
  `labels`, `agent_allowlist`, optional pinned `agent_id` — `admin`/`local_uid`
  only — and per-agent overrides), plus an optional top-level `source:` key matching `--source`.
  Source names are 1 to 32 characters of `[A-Za-z0-9._-]`, defaulting to
  `"default"`, with up to 64 inventory sources per mesh. No declaration in
  `mesh.yaml` is needed before applying a source. `inventory` certs (as well
  as `admin` certs and `local_uid`) may apply and delete inventory sources.

```yaml
# mesh.yaml (managed in git, applied with an admin cert)
kind: MeshConfig
psks: [{name: mesh}]
agents:
  # Optional static PoPs live right in mesh.yaml alongside dynamic inventory
  edge-iad-1:
    labels: {site: iad, role: vantage}
    listeners:
      udp-mesh:
        protocol: udp
        bind_address: "0.0.0.0:7001"
        advertised_endpoints: [{address: "203.0.113.10", port: 7001}]
        auth: hmac
host_pools:
  k8s-targets: [{agents: {labels: {role: k8s-node}}}]
probes:
  ping: {type: icmp_echo}
  udp-mesh: {type: udp_twoway}
test_sets:
  edge-to-k8s:
    probes: [ping, udp-mesh]
    sources: {labels: {role: vantage}}
    targets: k8s-targets
```

```yaml
# k8s-east.yaml (applied by the cluster syncer with an inventory cert)
kind: Inventory
source: k8s-east
agents:
  k8s-east-node-01:
    labels: {site: us-east, role: k8s-node}
    listeners:
      udp-mesh:
        protocol: udp
        bind_address: "0.0.0.0:7001"
        advertised_endpoints: [{address: "198.51.100.21", port: 7001}]
        auth: hmac
  k8s-east-node-02:
    labels: {site: us-east, role: k8s-node}
    listeners:
      udp-mesh:
        protocol: udp
        bind_address: "0.0.0.0:7001"
        advertised_endpoints: [{address: "198.51.100.22", port: 7001}]
        auth: hmac
```

Apply `mesh.yaml` first (or atomically with
`routesight apply -f mesh.yaml --inventory k8s-east.yaml`) so `psks:` (and any
Named TLS Options that inventory listeners reference) exist before `auth: hmac`
inventory agents are added. A Test Set whose `sources` or `targets` uses a
`{labels: …}` selector is allowed to match zero agents when `mesh.yaml` is
first applied — `diff` and `apply` note the zero-pair Test Set and
`inspect config` lists it — and its pairs populate automatically as soon as
`inventory apply` registers matching agents.

Each document (`mesh` and each `inventory/<source>`) has its own generation
for `--if-generation`, while one mesh-wide generation
(`routesight_cp_config_generation`) rises on every committed change.
`routesight diff -f mesh.yaml` prints `mesh`'s generation;
`routesight inventory diff -f k8s-east.yaml --source k8s-east` prints
`inventory/k8s-east`'s generation.

Agent names are unique across `mesh` and every inventory source, and
`inventory apply` cannot modify or delete static agents declared in `mesh`;
colliding with an agent in another document (or a `host:` target in `mesh`)
fails with exit `64` naming the holding document. An agent's listeners in an
inventory source can reference Named TLS Options declared in `mesh`.

To empty an inventory source while keeping its record, apply an empty
`agents: {}` map. To remove a source completely, run
`routesight inventory delete --source <name> [--if-generation <n>] [--reason <text>] [--wait <d>]`.
`routesight inspect inventory [--source <name>]` lists each inventory source's
generation, agent count and agents, and `routesight inspect agents` shows which
document (`mesh` or `inventory/<source>`) owns each agent.

Probe instances always have unqualified names `<probe>/<target>/<family>` (up
to 134 bytes), and inventory source names never appear in metric labels. If two
probes of the same type, `dscp` and `packet_size` measure the same `(src, dst)`
pair on one agent, their counters add up and their latencies merge into one
histogram.

### Picking agents by label

A selector picks agents by label, `{labels: {role: vantage}}`, or by name,
`{names: [edge-1, edge-2]}`. A Host Pool takes a selector as an `{agents: …}`
entry, and a Test Set's `sources` and `targets` take a selector or the name of
a Host Pool. When `apply`, `inventory apply` or `inventory delete` adds,
removes or relabels an agent, every selector in `mesh` is re-evaluated, so a
new node starts being probed as soon as its inventory syncer registers it with
the right labels.

Any label works in a selector; only `site` and `role` reach metrics, so
selecting on extra labels (such as `cluster`, `rack` or `tier`) costs no
series.

### Merged capacity checks

Every changing `apply` and `inventory apply` checks the merged mesh (`mesh`
plus every inventory source) against each agent's effective
`probe_instances_per_agent`, `expected_pps_per_agent`,
`replay_state_max_total` less 1,024, `agent_reconcile_interval <= overlap_window / 3`,
and the 32 MiB `FetchConfig` response-size limit. If a fleet growth or probe
change would breach any cap, the CP fails the call loudly with exit `73`
naming the agent and cap — nothing is silently truncated. Raise the agent's
override (and host-policy ceiling if needed) or narrow the Test Set selector.

### When an agent goes away

Removing an agent via `inventory apply` or `inventory delete` always succeeds,
even when `mesh` references that agent by name (`{agent: …}` or
`{names: […]}`), so automated node churn or retiring a compromised host never
blocks on a Git edit to `mesh.yaml`. The broken by-name reference is dropped
from rendering: the rest of `mesh` keeps running, `routesight inspect config`
lists the dangling entry with reason `unknown_agent` and the mesh generation
of the removal, and
`routesight_cp_unreachable_pair_count{cause="dangling_reference"}` counts the
pairs it cost. Re-applying `mesh.yaml` unchanged still succeeds; the next
changing `apply` of `mesh.yaml` must fix or drop the dangling entry, or `apply`
refuses it with exit `64`.

## Config from git pipelines and inventory syncers

Keep `mesh.yaml` and `host-policy.yaml` in git, and let CI pipelines and
automated inventory syncers talk to the CP API. Every pipeline and syncer is a
client of the CP with its own cert: agents still take their config only from
the CP, so there is no second delivery path to keep in step.

### Ownership boundaries

- **Git pipeline (`admin` cert):** owns `mesh.yaml` (probes, triggers, Test
  Sets, egress lists, Named TLS Options, `psks:`, and static PoP agents) and
  runs `routesight apply -f mesh.yaml`.
- **Inventory syncers (`inventory` certs):** each automation source (one
  controller per Kubernetes cluster, a NetBox syncer, a cloud autoscaler) gets
  its own `inventory` cert (`uri:inventory:<name>`) and writes its own named
  source (`--source k8s-east`, `--source netbox`, etc.). Never let two
  controllers write the same `--source`: each `inventory apply` replaces that
  source's `agents:` map.
- **CP nodes (`host_policy_path` or `cp host apply`):** own `host-policy.yaml`
  (trust anchors, principal templates, writer-cert lifetime cap, revocations,
  limit ceilings and egress bounds).

### On a pull request

Check the change offline first, then against the CP:

```sh
routesight validate -f mesh.yaml --inventory k8s-east.yaml --host-policy host-policy.yaml
routesight diff -f mesh.yaml
```

`validate` needs no CP, no cert and no network. It runs the checks `apply` and
`inventory apply` run, on the files you give it: `-f mesh.yaml` checks `mesh`,
repeatable `--inventory <file>` flags add inventory documents (or pass
`--inventory-snapshot <file>` exported via `inspect inventory --export-snapshot`,
or `--allow-external-agents`) so merged caps and references are checked
together, and `--host-policy` checks ceilings, egress bounds and the
host-policy file itself as `cp host apply` would. It exits as `apply` would:
`64` for a validation failure, `73` for a cap breach, `66` for a precondition.
What only the CP knows (assigned agent IDs, stored PSKs, agent-reported bundle
features, and live inventory sources you didn't pass to `validate`) is left to
`diff`.

`diff` (for `mesh`) and `inventory diff -f <file> --source <name>` (for an
inventory source) show what the change would do against the CP's live state —
including instances added/removed, estimated active series, shared-series or
trigger-window warnings, any dangling references or zero-pair Test Sets
created, and the document's current generation (keep that for
`--if-generation`). `diff` accepts `--remove-psk` identically to `apply`. Both
exit with `apply`'s error code (`64`, `66`, `67` or `73`) whenever the
corresponding apply would fail — never `0` — so pull-request checks catch
CP-state failures too. On a valid diff they exit `0` by default (pass
`--detailed-exitcode` for exit `3` when the file differs). Any `operator`,
`inventory` or `admin` cert can run `diff` and `inventory diff`.

### On merge

```sh
routesight apply -f mesh.yaml --if-generation 14 --reason "$CI_COMMIT_SHA" --wait 5m
```

`--if-generation` commits only on the generation the review saw: if something
else changed `mesh` since, `apply` exits `67` (`generation_conflict`) and
changes nothing, and the pipeline should re-fetch and re-run the review (for
merge queues, compare `HEAD~1` against the CP first or use `--if-generation`).
`--wait` holds the job until every agent whose bundle changed runs the new
config, and exits `76` if one doesn't (see "Watching a rollout"). The audit log
records the principal, `attrs.document` (`"mesh"` or `"inventory/<source>"`),
the document generations and the reason.

### Drift

Run `diff --detailed-exitcode` on a schedule against `mesh.yaml` on your main
branch (and `inventory diff --detailed-exitcode` for any git-managed inventory
file):

```sh
routesight diff -f mesh.yaml --detailed-exitcode > /dev/null
case $? in
  0) ;;                                    # the CP holds what git says
  3) echo "mesh: the CP differs from git" ;;
  *) echo "mesh: diff failed" ;;
esac
```

Exit `3` means the CP holds something git doesn't: a manual `apply`, or a
merge whose `apply` failed. `routesight cp host diff -f host-policy.yaml --detailed-exitcode`
does the same for host policy, exiting `3` or `4` on a difference, with any
`operator` or `admin` cert.

### Certs for pipelines and inventory syncers

Both `admin` certs and `inventory` certs may live at most
`writer_cert_max_lifetime`, 24 hours by default (see "How long a cert that
writes config or inventory lasts"), so mint short-lived certs from your CA
(step-ca, Vault, cert-manager or SPIRE — using `cp_client.exec` for interactive
CLI operators) rather than storing long-lived writer certs as static secrets.
Steps that only read (`diff`, `inventory diff`, `cp host diff`, `inspect`) can
use a longer-lived `operator` cert; `validate` needs none.

### Host policy from git

Keep `host-policy.yaml` in git, stamp its serial in the pipeline from
`git rev-list --count HEAD -- host-policy.yaml`, and let each CP node read the
file (see "Host policy from a file"). On a pull request, run
`cp host diff -f host-policy.yaml --detailed-exitcode` on the file as the
pipeline stamps it, with a read-only `operator` cert. It exits with
`cp host apply`'s error code (`64` or `66`, e.g. `66` if the file omits a
`cp revoke` entry not listed in `unrevoke`) whenever the apply would be
refused; otherwise it exits `4` when the document's hash differs from the
stored document hash without a higher serial (which CP nodes reading
`host_policy_path` would ignore or refuse — fail the check on `4`), `3` when
applying the file would commit a change (such as a higher serial or `unrevoke`)
and `4` does not apply, and `0` when applying would commit nothing.

### Example: static PoPs plus dynamic clusters

One network engineering team operates a mesh with:

- **static edge PoPs** (`edge-1`, `edge-2`) and all probes/Test Sets in
  `mesh.yaml` in git, applied by CI with a short-lived `admin` cert
  (`uri:cli:neteng-ci:admin`);
- **Kubernetes cluster `k8s-east`**, synced by a cluster controller holding a
  short-lived `inventory` cert (`uri:inventory:k8s-east`) that writes
  `inventory/k8s-east`;
- **bare-metal PoPs in NetBox**, synced by a cron/webhook syncer holding a
  short-lived `inventory` cert (`uri:inventory:netbox`) that writes
  `inventory/netbox`.

`mesh.yaml` in git:

```yaml
psks: [{name: mesh}]
agents:
  edge-1: {labels: {site: iad, role: vantage}, listeners: {...}}
  edge-2: {labels: {site: fra, role: vantage}, listeners: {...}}
host_pools:
  cluster-nodes: [{agents: {labels: {role: k8s-node}}}]
  netbox-core: [{agents: {labels: {role: core}}}, {agent: core-gw-1}]
probes:
  ping: {type: icmp_echo}
  udp-mesh: {type: udp_twoway}
test_sets:
  edge-to-k8s:
    probes: [ping, udp-mesh]
    sources: {labels: {role: vantage}}
    targets: cluster-nodes
  edge-to-core:
    probes: [ping]
    sources: {labels: {role: vantage}}
    targets: netbox-core
```

**Fresh bootstrap:** CI applies `mesh.yaml` first. `edge-to-k8s` uses a label
selector and matches 0 targets so far — `apply` commits and notes the
zero-pair Test Set. Seconds later, the `k8s-east` controller runs
`routesight inventory apply -f - --source k8s-east` and the NetBox syncer
applies `inventory/netbox`. Neither touches `mesh`'s generation, and `edge-1`
and `edge-2` start probing the new nodes within a round trip.

**A cluster node scales up (`k8s-east-node-12`):** the `k8s-east` controller
re-applies `inventory/k8s-east`.

- The CP evaluates `edge-to-k8s`, checks merged `probe_instances_per_agent`,
  `expected_pps_per_agent`, `replay_state_max_total - 1024` and the 32 MiB
  bundle bound across `edge-1`, `edge-2` and the cluster nodes, and commits.
- If `k8s-east` scaled past `edge-1`'s `probe_instances_per_agent` cap,
  `inventory apply` fails loudly with exit `73` naming `edge-1` and the cap so
  the team raises the cap or tightens the selector instead of silently dropping
  targets.
- Neither `mesh`'s generation nor `inventory/netbox`'s generation changes, so
  concurrent applies to `mesh` or `inventory/netbox` do not conflict.

**`core-gw-1` is decommissioned in NetBox:** the NetBox syncer removes
`core-gw-1` from `inventory/netbox` and calls `inventory apply`.

- The removal commits immediately — the by-name reference `{agent: core-gw-1}`
  in `mesh.yaml` never blocks retiring a host.
- `core-gw-1`'s pairs leave every bundle and former peers drop its pair keys at
  their next reconcile. `routesight inspect config` lists
  `host_pools.netbox-core[1]` as `unknown_agent` and
  `routesight_cp_unreachable_pair_count{cause="dangling_reference"}` counts the
  2 dropped pairs until the next PR removes `{agent: core-gw-1}` from
  `mesh.yaml`.
- If the NetBox syncer's cert (`uri:inventory:netbox`) is compromised, the
  attacker can touch only `inventory/netbox` — never `inventory/k8s-east`,
  `mesh.yaml`, `psks:`, egress lists, probes, triggers or host policy (each
  returns `PermissionDenied`, exit `65`) — and the cert expires within
  `writer_cert_max_lifetime` (24 hours) even before revocation.

## Restarts and maintenance

### What a restart looks like

A daemon stopped with `systemctl stop` or `restart` (or `docker stop`) stops
gracefully: it finishes what it was doing, pushes its metrics one last time
with `routesight_shutting_down` set to 1, and exits. The shipped alert rules
treat that daemon as being in *restart grace* for up to 15 minutes until it
comes back, and for 5 minutes after it starts. While it is in grace, the
shipped alerts ignore it, its peers' alerts and the fault-localization panels
ignore every pair it is part of, and the cluster-wide CP alerts wait (but
not for a CP node stuck in a crash loop, which raises `daemon_crash_loop`
instead). So a planned restart or upgrade needs no silence: it raises
nothing.

A daemon that crashed, was killed, or failed a startup check comes back with
`previous_exit="unclean"` on `routesight_start_time_seconds`, which raises one
`daemon_unclean_restart` ticket; three in an hour raise `daemon_crash_loop`, a
page, in its place. A CP that can't start for a reason it can name (a missing
or wrong master key, a server cert it can't load, a corrupted store) raises
only the alert for that reason. A daemon that fails before it can push
anything (a local config that doesn't parse, or a failed startup check while
`metrics_push` is unreachable or unconfigured)
raises no routesight alert; watch the host's restart count for that:
node_exporter's `node_systemd_service_restart_total` (run it with
`--collector.systemd` and `--collector.systemd.enable-restarts-metrics`) or,
on Kubernetes, kube-state-metrics' `kube_pod_container_status_restarts_total`.

The shipped units keep restarting a failed daemon forever, backing off to one
attempt every 5 minutes, so it recovers by itself once whatever stopped it is
fixed. A daemon that then runs for 10 minutes resets the backoff (systemd 258
and later), so a crash weeks later restarts within seconds again. To change
how fast it retries, set `RestartSec`, `RestartSteps` or
`RestartMaxDelaySec` in a drop-in (`systemctl edit routesight-agent`); leave
`Restart=`, `StartLimitIntervalSec=` and `SuccessExitStatus=` as shipped. If
you move `store_path`, `audit_log_path` or `event_log_path` out of the state
directory, add its directory to `ReadWritePaths=` in a drop-in too: the unit
makes everything else read-only.

A daemon that announced its stop and is not back after 15 minutes raises
`agent_metrics_silent` (or `cp_metrics_silent`); one that went silent without
announcing it raises them after 3 minutes. `cp_metrics_silent` is
cluster-wide: it fires only when every CP node is silent. On a cluster, one
node that stays down raises the `cp_quorum_degraded` ticket instead, after 5
minutes outside its restart grace.

routesight can't tell a host reboot or power cut from a process crash. To
check, compare node_exporter's `node_boot_time_seconds` for the host with
the daemon's `routesight_start_time_seconds`.

Every reference dashboard marks each daemon start and each announced stop.

### Routing the shipped alerts

Each shipped alert rule carries a `severity` label, `page` or `ticket`. Pages
are for a CP that isn't serving or has gone silent, a CP node in safe mode, a
daemon stuck in a crash loop (or the CP startup failure behind one), a wedged
CP with no node to take over, a cert or trust bundle about to expire, and a
destination that every source has lost. Everything else is a ticket. Route on
the label, and group notifications by `[alertname, dst_site]` in Alertmanager,
so an event that touches many agents collapses cleanly while keeping regional
outages distinct.

The shipped rules already keep one cause from raising a pile of alerts: an
alert that another one explains stays quiet while that one fires.

### Your own alert rules

routesight ships one loss alert, `destination_unreachable`, which pages only
when every source probing a destination has lost everything to it for 5
minutes. Thresholds for partial loss and for latency depend on the path, so
they're yours to write. The shipped recording rule `routesight:loss_ratio_5m`
holds the round-trip loss ratio by `src_site`, `dst`, `probe` and `family`,
with restarting agents already left out.

Add restart grace to rules you write, so they stay quiet through restarts:

```
# a rule about one agent's own series
... unless on(agent) routesight:restart_grace

# a per-pair rule: leave out pairs with either end restarting
... unless on(src) routesight:restart_grace
    unless on(dst) routesight:restart_grace
```

Write trigger `when` expressions that need loss to last longer than a
restart (say, more than 2 minutes, such as `loss_ratio("3m") > 0.5`), so a
peer's restart doesn't spend your fire budget on traceroutes. Both the
per-probe-type fire budget and per-instance cooldowns survive restarts.

Run vmalert with `-remoteRead.url` pointing at VictoriaMetrics, so its `for:`
timers survive its own restart.

### Upgrades

- **Agents.** In a small mesh, upgrade every agent at once: one blip, all of
  it in grace. In a large one, upgrade in batches spaced at least two
  reconcile intervals apart (2 minutes at the default), so the CP isn't
  answering every agent's first request at once.
- **CP.** Follow the rolling upgrade in "Day-2 operations". When a release
  raises a gRPC service version (its notes say so), upgrade the agents first:
  an older agent refuses a newer CP, keeps measuring on its cached config,
  and raises `grpc_version_mismatch`; `agent_cp_unreachable` stays quiet for
  it, since the version mismatch already says why.

### Silences for bulk work

Restart grace covers only routesight's own restarts. For anything else you
plan, such as network maintenance on a site, a VictoriaMetrics upgrade, or
a batch of host reboots that may outlast 15 minutes, create an Alertmanager
silence first:

```
amtool silence add 'agent=~"site-b-.*"' --duration=2h --comment="site B switch replacement"
```

Per-pair alerts carry `src` and `dst` rather than `agent`, and
`destination_unreachable` carries only `dst`, so silence those by `src` and
`dst` as well.

### After a power cut

Everything comes back by itself, but it comes back faster in this order:
DNS and NTP, then VictoriaMetrics and VictoriaLogs, then the CP, then the
agents. Agents and the CP retry forever, so a dependency that comes up late
only delays them. Expect:

- one `daemon_unclean_restart` per daemon, since nothing stopped cleanly,
  which arrives as one notification if you group by alert name;
- no CP node held by its high-water mark: a node records a change in the
  mark only once the change is on disk, so a crash can leave the mark behind
  the store but never ahead of it;
- if VictoriaMetrics came up more than 2 minutes after the agents,
  `metrics_push_dropping_blobs` fires once pushes resume and the
  `push_dropped_blobs` panel on `mesh-overview` shows what each daemon dropped;
- `auth: hmac` probes idle until the CP serves again (agents keep no keys on
  disk); they resume within seconds of it. Meanwhile each agent reports
  `routesight_psk_keys_in_window{role="sender"}` as 0, which the
  fault-localization panels mark as "no keys". No alert fires for it: if the
  CP is late, `cp_metrics_silent` or `cp_health_not_serving` says so;
- agents with hostnames in `agent_allowlist` refused until the CP's resolver
  answers.

### Containers

The container recipe restarts the daemon unless you stopped it, and gives it
30 seconds to stop, more than Docker's default of 10, which can cut the CP's
stop short. On Kubernetes, keep `terminationGracePeriodSeconds` at 30 or
more.

One image runs both roles. The CP runs as UID 65532 with no capabilities, so
give it ports at 1024 or above (the default, 7443, is). The agent needs raw
sockets, and a container that starts as a non-root user gets no capability
from `--cap-add`, so the agent's container starts as root with five
capabilities and its command, `setpriv`, drops it to UID 65533 with only
the two it keeps. `deploy/docker/` has the `docker run` recipe for each
role; on Kubernetes, run the agent as a DaemonSet like this, in a
namespace at the `privileged` Pod Security level
(`pod-security.kubernetes.io/enforce: privileged`; on OpenShift, an SCC that
allows the same), since it uses the host network and starts as root:

```yaml
hostNetwork: true
dnsPolicy: ClusterFirstWithHostNet
terminationGracePeriodSeconds: 30
initContainers:
  - name: init-state-dir
    image: <routesight image>
    command: [routesight, agent, init-state-dir, --owner, "65533"]
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      seccompProfile:
        type: RuntimeDefault
      capabilities:
        drop: [ALL]
        add: [CHOWN, FOWNER]
    volumeMounts:
      - {name: state, mountPath: /var/lib/routesight-agent}
containers:
  - name: agent
    image: <routesight image>
    command: [setpriv, --reuid=65533, --regid=65533, --clear-groups,
      "--inh-caps=-all,+net_raw,+net_bind_service",
      "--ambient-caps=-all,+net_raw,+net_bind_service",
      "--bounding-set=-all,+net_raw,+net_bind_service",
      --, routesight, agent]
    livenessProbe:
      exec:
        command: [routesight, agent, status]
      initialDelaySeconds: 10
      periodSeconds: 30
    securityContext:
      runAsUser: 0
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      seccompProfile:
        type: RuntimeDefault
      capabilities:
        drop: [ALL]
        add: [NET_RAW, NET_BIND_SERVICE, SETUID, SETGID, SETPCAP]
    volumeMounts:
      - {name: state, mountPath: /var/lib/routesight-agent}
      - {name: run, mountPath: /run/routesight-agent}
      - {name: tmp, mountPath: /tmp}
      # plus its local config, cert, key and CA bundles (mount as directories
      # or via CSI driver, never subPath/subPathExpr); for a Secret,
      # set fsGroup: 65533 in the pod's security context and
      # defaultMode: 0440 on the Secret volume
volumes:
  - name: state
    hostPath: {path: /var/lib/routesight-agent, type: DirectoryOrCreate}
  - name: run
    emptyDir: {medium: Memory}
  - name: tmp
    emptyDir: {medium: Memory}
```

Per-pod PID limits (`podPidsLimit`) are a kubelet setting rather than a
pod-spec field; configure `podPidsLimit` on the kubelet to match the container
recipe's `--pids-limit 256` (and set `--ulimit nofile=65536:65536` in Docker).

Keep the agent's state on a volume that outlives the container: a named
volume with Docker, a `hostPath` on Kubernetes (initialized via the
`agent init-state-dir` initContainer above), never an `emptyDir`. Without it,
every new container starts from nothing: no cached config to measure with while
the CP is down, new wire IDs that its peers' replay windows don't know, and a
fresh trigger budget, and the only trace is `previous_exit="none"`.

Nothing in a container plays the systemd watchdog's part. Both roles now expose
a read-only local admin Unix socket for Kubernetes `exec` liveness probes:
`routesight cp cluster status` on the CP and `routesight agent status` on the
agent. A liveness restart is a graceful stop, so it reads as clean, and
`kube_pod_container_status_restarts_total` counts it.

## Deployment prerequisites

| Component | Required for | Notes |
|---|---|---|
| NTP (`chrony` / `systemd-timesyncd`) + wait service | Every CP & agent | Needed for OWD accuracy, TLS validity, and CP clock agreement |
| `node_exporter` (with `--collector.systemd.enable-restarts-metrics`) | Production alerting | Supplies `node_boot_time_seconds`, `node_timex_*`, disk-free, and pre-push restart counts; relabel `instance` → `agent` / `node` to join with routesight metrics |
| VictoriaMetrics (or Prometheus remote-write 1.0) + `vmalert` / Alertmanager | Metrics & alerting | Run `vmalert -remoteRead.url=...` so `for:` state survives restarts |
| VictoriaLogs (or external log shipper) | Events & audit | Use a dedicated lightweight VL instance for CP audit isolation on OSS builds |
| Local SSD/NVMe | CP clusters >1,000 agents | Required for `state.db` + `raft.db` + audit `fsync()` headroom under active inventory syncers |

## OS configuration

### sysctl

Set the following kernel sysctls on every Linux host that runs an agent:

| Sysctl | Recommended value | Applies to |
|--------|----------------|------------|
| `net.ipv4.conf.all.accept_redirects` | `0` | IPv4, every interface |
| `net.ipv4.conf.default.accept_redirects` | `0` | IPv4 interfaces created later |
| `net.ipv4.conf.<iface>.accept_redirects` | `0` | each IPv4 interface that is up, probe interfaces and `lo` included |
| `net.ipv6.conf.all.accept_redirects` | `0` | IPv6, every interface |
| `net.ipv6.conf.default.accept_redirects` | `0` | IPv6 interfaces created later |
| `net.ipv6.conf.<iface>.accept_redirects` | `0` | each IPv6 interface that is up, probe interfaces and `lo` included |

Set these via your normal config-management tooling (e.g. a drop-in under
`/etc/sysctl.d/`). The agent never modifies host sysctls. At startup it reads
`accept_redirects`, IPv4 and IPv6, for `all` and for each interface that is
up, and, if any of them is enabled, logs one warning naming those
interfaces; it still starts.

#### Why `accept_redirects` should be `0`

ICMP Redirects (IPv4 Type 5, IPv6 ND Type 137) ask the kernel to install a new
next-hop for a destination. routesight recommends disabling them for two reasons:

a. **Measurement integrity.** A Redirect mutates the host's routing table
   mid-experiment. Subsequent probes traverse a different first hop, producing
   step changes in latency and path metrics that reflect the host's own
   reaction rather than the network being measured. The route exception also
   expires after ~10 minutes, producing a phantom "recovery" later.

b. **Anomaly-event decoupling.** routesight never honours a Redirect; it
   counts each one in `routesight_icmp_redirects_received_total` and, with
   `log_icmp_anomaly_events` set, logs it as an anomaly event. If the kernel
   also acts on them, the recorded Redirect and the observed path change are
   causally linked through the host, polluting the signal the tool exists to
   provide.

On hosts where `net.ipv4.ip_forward=1` (routers, IPVS directors, network
appliances) the kernel already defaults `accept_redirects` to `0`, so this
recommendation aligns with how those hosts are normally configured.

### Clocks and time sync

Run an NTP client (chrony, systemd-timesyncd, ntpd) on every agent and CP
host. Clocks matter for:

- **One-way delay.** `udp_twoway` publishes each direction as a base, the smallest
  one-way delay over the last 10 minutes, and the queueing delay above it.
  The queueing delay doesn't depend on the clocks; the bases do, since they
  carry the offset between the two agents' clocks. Half the difference of
  the two bases is that offset, plus half of any difference between the two
  directions' minimum delays. `owd_clock_offset_high` fires once for an agent
  whose clock is more than 100 ms off from most of its `udp_twoway` partners (at
  least two), naming that agent rather than every pair it is part of. A host
  that probes only one partner, such as its anchor, can't be told apart from
  it, so its alert names the pair, and stays quiet while the partner's own
  alert fires. When either clock steps or drifts, the bases no longer add up
  to the minimum round trip; the prober then restarts its 10-minute windows
  and counts it in `routesight_udp_twoway_owd_rebase_total`.
  The offset is seen only modulo about 7 minutes (429.5 s), so a clock off by
  close to a multiple of that reads as in sync. Delays corrected with it are
  still right then, but the clock isn't: the node_exporter alerts below are
  what catch it.
- **Certificates.** Every TLS handshake checks validity against the local
  clock, so a host that boots with a stale clock (a board with no
  battery-backed clock, say) can't reach the CP, VictoriaMetrics or
  VictoriaLogs until its clock is set.
- **Timestamps** on metrics, events and audit lines, which you correlate across
  hosts.
- **CP nodes agreeing with each other.** Keep them within a second; a node
  more than 5 s from the leader's clock hands leadership to another node
  instead of serving, and `cp_node_clock_skew_high` fires.

Agents' keys don't depend on their clocks: the CP sends each key's lifetime as
a duration (anchored on the agent's monotonic boot clock `CLOCK_BOOTTIME` /
`mach_continuous_time`), so a wrong agent clock never stops `auth: hmac`
traffic, and an agent never refuses to start or to fetch config over its clock.

Nor does replay protection, as long as the agent keeps its state directory.
Each agent saves a floor for its packet sequence numbers in `sender.state`, so
a restart with the clock set back still continues where its peers last saw
it. Two things can undo that. Restoring an agent's state directory from a
backup or a VM snapshot while its clock is behind makes its peers drop its
`auth: hmac` probes for a while; set the clock before it starts. And a VM cloned
with its agent's cert and state directory sends as the same agent as the
original. Both raise `listener_replay_drop_below_window` on its peers.

**Wait for sync at boot.** The shipped units start after `time-sync.target`,
but systemd reaches that target without waiting for anything unless your NTP
client's wait service holds it back. Enable the one that matches your client:

```
systemctl enable systemd-time-wait-sync.service   # systemd-timesyncd
systemctl enable chrony-wait.service              # chrony
```

Other NTP clients have their own equivalent. In containers the host's clock
and NTP client apply.

**Watch NTP health on the host.** routesight exports no clock-sync metrics.
node_exporter's `timex` collector, on by default, exports what the kernel
knows, and which of its series mean something depends on the NTP client:

- **chrony.** Alert on `node_timex_maxerror_seconds`, which chrony keeps at a
  true bound on the clock's error (half the root delay plus the root
  dispersion). `node_timex_sync_status` reads `1` only when chrony's
  `rtcsync` directive is set; without it, it reads `0` even while chrony is
  synchronized. `node_timex_offset_seconds` likely stays near 0 under chrony
  whatever the clock's error, so don't rely on it.
- **systemd-timesyncd.** `node_timex_maxerror_seconds` is not a bound here:
  timesyncd sets it to 0 at each update, and the kernel then adds 500 µs a
  second. Alert on `node_timex_sync_status` and `node_timex_offset_seconds`.

Alert on them alongside routesight's alerts.

### macOS deployment

macOS is supported as a development and lightweight-deployment platform only,
not for production agent fleets. Both roles, the CP and the agent, run as root
on macOS (no service-user or capabilities model, no equivalent of the Linux
systemd hardening bundle). Deploy macOS hosts only on a trusted network
segment — do not bind listeners to a public interface. A remote exploit through
a listener parser on macOS yields full local root, rather than the unprivileged
service-user blast radius a Linux deployment gets under the systemd hardening.
Production deployments should run Linux agents.

At startup on macOS, each role logs a one-shot WARN, the macOS root advisory, to
make this posture visible in logs. The advisory is informational; it does not
block startup, and there is no flag to silence it. If you see it in a fleet view
from a host you did not intend to be macOS-based, that is the signal to
investigate.

**Keep the agent off the CP host.** Because both roles run as root, an agent on
a macOS CP host could read the CP's master key and PSK store. The agent's
role-separation check refuses this layout: at startup it tries to open
`/etc/routesight-cp/master.key` and `/var/lib/routesight-cp/state.db` read-only,
and to connect to the CP's local admin socket,
`/var/run/routesight-cp/admin.sock`. If an open succeeds it logs
`cp_secrets_readable`, and if the connect succeeds it logs
`cp_socket_reachable`; either way it exits non-zero before binding any
listener or contacting the CP. The key and store probes use only those
default paths, so they miss a CP configured with other paths on the same
host; the socket's path is fixed, so a running CP is caught whatever its
other paths.

**Default directories.** Without systemd, each role (`<role>` is `cp` or
`agent`) uses these directories unless its local config names an explicit path:

| Directory | macOS default |
|-----------|---------------|
| Configuration (`config.yaml`; e.g. the CP's `master.key`) | `/etc/routesight-<role>` |
| State (e.g. `events.jsonl`, the CP's `state.db`, `raft.db` and `audit.jsonl`) | `/var/lib/routesight-<role>` |
| Runtime (`admin.sock` on CP and agent) | `/var/run/routesight-<role>` |

**SYN floods.** TCP listeners (agent `tcp` listeners and the CP gRPC port) have no
application-layer SYN-flood mitigation in v1. On Linux they rely on the kernel's
`tcp_syncookies`, and SYN-queue overflow shows host-wide in node_exporter's
`node_netstat_TcpExt_ListenOverflows` and `node_netstat_TcpExt_ListenDrops`;
routesight counts none. macOS has no equivalent counter: a macOS host falls
back to the OS's default SYN handling, and a SYN flood against one of its
listeners does not show in metrics. This
is one more reason to keep macOS listeners on trusted network segments.

## CLI login and credential helpers (`cert_command`)

Control-plane writer roles (`admin`, `inventory`) enforce `writer_cert_max_lifetime` (24 hours by default), so operators should mint short-lived mTLS client certificates from their corporate IdP + CA (`step-ca`, HashiCorp Vault PKI, Teleport, or an internal wrapper) rather than carrying long-lived static private keys.

Configure `cert_command` on a profile in `~/.config/routesight/cli.yaml` (mode `0600`; the CLI refuses to execute `cert_command` if `cli.yaml` is writable by group or others):

```yaml
# ~/.config/routesight/cli.yaml (chmod 0600)
kind: CLIConfig
schema_version: 1
default_profile: prod
profiles:
  prod:
    cp_endpoints:
      - cp1.corp.example:7443
      - cp2.corp.example:7443
      - cp3.corp.example:7443
    cert_path: ~/.config/routesight/certs/prod.crt
    key_path: ~/.config/routesight/certs/prod.key
    trust_bundle_path: ~/.config/routesight/certs/cp-ca.pem
    cert_refresh_margin: 10m
    cert_command_timeout: 120s
    # Direct argv slice — executed with no shell (/bin/sh -c is never invoked).
    cert_command:
      - step
      - ca
      - certificate
      - alice@corp.example
      - ~/.config/routesight/certs/prod.crt
      - ~/.config/routesight/certs/prod.key
      - --provisioner=corp-oidc
      - --not-after=8h
      - --force
```

**HashiCorp Vault PKI example:** wrap `vault login -method=oidc` + `vault write -format=json pki_int/issue/routesight-admin ...` in a small executable script (mode `0700`) and reference it directly in `cert_command: ["/usr/local/bin/rs-vault-cert", "prod"]`.

**Day-to-day usage:**
- **Automatic refresh:** Running any TCP mTLS command (`routesight inspect status`, `routesight apply -f mesh.yaml`) checks `cert_path` and `key_path`. If the cert is missing, invalid, expired, or within `cert_refresh_margin` of `NotAfter`, the CLI automatically runs `cert_command`, verifies the new key's permissions (`mode & 0o007 == 0`) and validity, and then dials the CP.
- **Explicit login:** Run `routesight login` (or `routesight login --force` to rotate before expiry) to refresh credentials ahead of time. Helper output is always routed to stderr so `--json` stdout pipelines stay intact.

## Web UI (`routesight-ui`)

`routesight-ui` is a separate Backend-for-Frontend binary (`go/cmd/routesight-ui`) that embeds the React SPA and speaks to the Control Plane over mTLS (or the local admin socket in local dev). The core `routesight` binary never embeds JavaScript assets or binds an HTTP listener.

### Choosing an authentication mode

`routesight-ui` enforces four closed browser authentication modes (`--auth-mode`):

| Mode | Best for | Key flags |
|---|---|---|
| `loopback` | Local dev / `--demo` | `--listen 127.0.0.1:8080 --allow-insecure-loopback` (refuses non-loopback binds) |
| `token` | Homelabs & small teams | `--admin-token` / `--viewer-token` (or `ROUTESIGHT_UI_ADMIN_TOKEN`), `--cookie-secret` |
| `forward_auth` | OAuth2-Proxy, Authelia, Cloudflare Access, Google IAP | `--trusted-proxy-cidrs` (required), plus `--forward-auth-jwks-url`, `--forward-auth-jwt-header`, `--forward-auth-jwt-issuer`, `--forward-auth-jwt-audience` for cryptographic proxy JWT verification |
| `oidc` | Enterprise SSO (Okta, Entra ID, Google Workspace, Keycloak, Dex, Authentik) | `--oidc-issuer-url`, `--oidc-client-id`, `--oidc-client-secret`, `--oidc-redirect-url`, `--oidc-ca` (for private IdPs), `--cookie-secret` |

### OIDC example (native TLS 1.3 + group RBAC + audit log)

```sh
routesight-ui \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/routesight-ui/tls.crt \
  --tls-key /etc/routesight-ui/tls.key \
  --endpoint cp1.corp.example:7443,cp2.corp.example:7443,cp3.corp.example:7443 \
  --cert /etc/routesight-ui/cp-client.crt \
  --key /etc/routesight-ui/cp-client.key \
  --trust-bundle /etc/routesight-ui/cp-ca.pem \
  --auth-mode oidc \
  --oidc-issuer-url https://idp.corp.example/dex \
  --oidc-client-id routesight-ui \
  --oidc-client-secret "$ROUTESIGHT_UI_OIDC_CLIENT_SECRET" \
  --oidc-redirect-url https://routesight.corp.example/api/v1/session/oidc/callback \
  --admin-groups netops-admins \
  --viewer-groups sre-viewers \
  --cookie-secret "$ROUTESIGHT_UI_COOKIE_SECRET" \
  --audit-log /var/log/routesight-ui/audit.jsonl
```

### RBAC and CP defense-in-depth

- **Default-deny mapping:** In `oidc` and `forward_auth`, users must match `--admin-groups`, `--admin-emails`, `--viewer-groups`, or `--viewer-emails`; unmatched users receive `403`. Email allowlists in `oidc` and JWKS-verified `forward_auth` require `email_verified: true` on the verified claims. Pass `--allow-authenticated-viewers` only if every authenticated user in your IdP should receive read-only viewer access.
- **Read-only UI defense-in-depth:** For read-only dashboards, pass `--read-only` AND issue `routesight-ui` an mTLS client certificate matching `host_policy.principals.operators` (the CP's read-only `operator` role) rather than `principals.admins`. The CP then rejects any mutating RPC (`PermissionDenied`) even if the UI container is compromised, and `operator` certs are not subject to `writer_cert_max_lifetime`.
- **Short-lived writer certs:** For read-write UIs using an `admin` CP cert (`<= 24h` lifetime), rotate `--cert`/`--key` in place via `cert-manager` CSI, SPIRE, or a systemd timer; `routesight-ui` reloads its CP mTLS cert and trust bundle automatically every 30 seconds across all configured CP peers.
- **Audit correlation:** Every BFF login, denial, and write emits a structured JSONL event to `--audit-log` containing the human actor (`email`/username), role, source IP, and the CP's `cp_mutation_seq` + `audit_request_hash` for 1:1 correlation with the CP's tamper-resistant `audit.jsonl`.

See `deploy/k8s/ui/`, `deploy/systemd/routesight-ui.service`, `deploy/docker/Dockerfile.ui`, and `deploy/compose/auth-lab.sh` for ready-to-run deployment manifests and a local Dex OIDC + CLI login lab.
