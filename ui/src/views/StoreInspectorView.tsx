import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Database,
  HardDrive,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  ShieldBan,
  ShieldCheck,
  Table2,
} from 'lucide-react'
import { api } from '../api/client'
import type { StoreBucketEntry, StoreBucketView } from '../api/types'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CodeBlock,
  CopyButton,
  HelpTip,
  Input,
  Label,
  StatTile,
  Tooltip,
  formatBytes,
  formatRelativeUnix,
} from '../components/ui'

const BUCKET_HELP: Record<string, string> = {
  meta: 'Replicated cluster counters: applied_index, mesh/inventory/psk generations, mutation_seq, next_agent_num_id, next_psk_id, and cluster_epoch.',
  mesh_yaml: 'Replicated active MeshConfig YAML document (probes, listeners, triggers, test sets, egress policy, and limits).',
  inventory: 'Replicated named inventory/<source> YAML documents defining fleet agents, labels, and advertised endpoints.',
  psks: 'Replicated wire-HMAC root PSK records. AES-256-GCM ciphertexts are strictly redacted as [REDACTED] on the CP before leaving memory.',
  agent_registry: 'Replicated immutable 24-bit wire sender_agent_id and key_epoch assignments per agent.',
  agent_runtime: 'Host-local ephemeral FetchConfig check-in state (last_seen_unix, version token). Excluded from Raft snapshots.',
  local_meta: 'Host-local anti-rollback HWM state, joining marker, and recovery flags stored outside Raft replication.',
  local_revocations: 'Host-local certificate serial deny-list enforced immediately on every gRPC call and held long-poll.',
}

export function StoreInspectorView({
  canWrite,
  onToast,
}: {
  canWrite: boolean
  onToast?: (msg: string, tone?: 'emerald' | 'rose' | 'cyan') => void
}) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { subTab: rawSubTab, bucket: urlBucket } = useParams<{
    subTab?: string
    bucket?: string
  }>()
  const [searchParams, setSearchParams] = useSearchParams()

  const subTab: 'buckets' | 'agents' | 'revocations' =
    rawSubTab === 'agents' || rawSubTab === 'revocations' ? rawSubTab : 'buckets'
  const selectedBucket = urlBucket || 'meta'
  const selectedEntryKey = searchParams.get('key')
  const [search, setSearch] = useState('')
  const [globalSearch, setGlobalSearch] = useState('')

  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ['store'],
    queryFn: api.getStore,
  })

  // Revoke cert form
  const [revSerial, setRevSerial] = useState('')
  const [revReason, setRevReason] = useState('')
  const revokeMut = useMutation({
    mutationFn: () => api.revokeCert(revSerial, revReason),
    onSuccess: (res) => {
      setRevSerial('')
      setRevReason('')
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast?.(`Revoked certificate serial ${res.cert_serial_hex}`, 'emerald')
    },
    onError: (e) => onToast?.((e as Error).message, 'rose'),
  })

  const buckets = data?.buckets ?? []
  const agentRegistry = data?.agent_registry ?? []
  const agentRuntime = data?.agent_runtime ?? []
  const localRevocations = data?.local_revocations ?? []

  const globalMatches = useMemo(() => {
    const q = globalSearch.trim().toLowerCase()
    if (!q) return []
    const hits: Array<{ bucket: string; replicated: boolean; entry: StoreBucketEntry }> = []
    for (const b of buckets) {
      for (const e of b.entries ?? []) {
        if (
          b.name.toLowerCase().includes(q) ||
          (e.key || '').toLowerCase().includes(q) ||
          (e.value_text || '').toLowerCase().includes(q)
        ) {
          hits.push({ bucket: b.name, replicated: !!b.replicated, entry: e })
          if (hits.length >= 40) return hits
        }
      }
    }
    return hits
  }, [buckets, globalSearch])

  const activeBucket: StoreBucketView | undefined = useMemo(() => {
    if (!buckets.length) return undefined
    return buckets.find((b) => b.name === selectedBucket) || buckets[0]
  }, [buckets, selectedBucket])

  const filteredEntries: StoreBucketEntry[] = useMemo(() => {
    const entries = activeBucket?.entries ?? []
    if (!search.trim()) return entries
    const q = search.toLowerCase()
    return entries.filter(
      (e) =>
        (e.key || '').toLowerCase().includes(q) ||
        (e.value_text || '').toLowerCase().includes(q)
    )
  }, [activeBucket, search])

  const activeEntry = useMemo(() => {
    if (!filteredEntries.length) return undefined
    if (selectedEntryKey) {
      const match = filteredEntries.find((e) => e.key === selectedEntryKey)
      if (match) return match
    }
    return filteredEntries[0]
  }, [filteredEntries, selectedEntryKey])

  if (isLoading) {
    return <div className="h-72 animate-pulse rounded-xl border border-slate-800 bg-[#0d1320]" />
  }
  if (error || !data) {
    return (
      <Card className="p-6 text-xs text-rose-300">
        Failed to inspect bbolt store: {(error as Error)?.message}
      </Card>
    )
  }

  const m = data.meta
  const lm = data.local_meta
  const totalGen =
    (m?.mesh_generation ?? 0) + (m?.inventory_generation ?? 0) + (m?.psk_generation ?? 0)
  const hwmMatches =
    lm != null &&
    (lm.hwm_generation ?? 0) === totalGen &&
    (lm.external_hwm_generation ?? 0) === totalGen

  const totalKeys = buckets.reduce((acc, b) => acc + (b.key_count ?? b.entries?.length ?? 0), 0)

  return (
    <div className="space-y-6">
      {data.source !== 'host_admin_direct' && (
        <div className="flex items-center gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            Connected without <code className="font-mono">HostAdmin</code> access — showing all
            replicated buckets synthesized from ControlPlane &amp; PSKService RPCs. Connect via{' '}
            <code className="font-mono">admin.sock</code> for verbatim host-local buckets (
            <code className="font-mono">local_meta</code>,{' '}
            <code className="font-mono">local_revocations</code>,{' '}
            <code className="font-mono">agent_runtime</code>).
          </span>
        </div>
      )}

      {/* Store Metadata Summary Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="state.db Size"
          help="On-disk size of this CP node’s bbolt database (FreelistMapType). Snapshots are read inside a single read-only bbolt transaction with zero write-lock contention."
          value={lm?.state_db_size_bytes ? formatBytes(lm.state_db_size_bytes) : `${totalKeys} keys`}
          tone="cyan"
          icon={<HardDrive className="h-4 w-4" />}
          sub={
            <span className="block truncate font-mono" title={lm?.state_db_path}>
              {lm?.state_db_path || `${buckets.length} buckets`}
            </span>
          }
        />
        <StatTile
          label="Replicated Counters"
          help="Monotonic Raft-replicated counters stored in the meta bucket: mutation_seq correlates with audit.jsonl; nextAgent and nextPSK allocate unique IDs."
          value={`seq #${m?.mutation_seq ?? 0}`}
          tone="indigo"
          icon={<Database className="h-4 w-4" />}
          sub={
            <span className="font-mono">
              applied={m?.applied_index ?? 0} · nextAgent={m?.next_agent_num_id ?? 1} · nextPSK=
              {m?.next_psk_id ?? 1}
            </span>
          }
        />
        <StatTile
          label="HWM Anti-Rollback"
          help="Compares state.db’s applied generation against the external applied-index.high-water file. A rollback below the high-water mark triggers safe mode (hwm_violation)."
          value={
            lm ? (
              <span className="flex items-center gap-2">
                {hwmMatches ? (
                  <ShieldCheck className="h-5 w-5 text-emerald-400" />
                ) : (
                  <AlertTriangle className="h-5 w-5 text-amber-400" />
                )}
                gen {lm.hwm_generation ?? 0}
              </span>
            ) : (
              '—'
            )
          }
          tone={hwmMatches ? 'emerald' : 'amber'}
          sub={
            lm ? (
              <span className="font-mono">
                ext_file: gen={lm.external_hwm_generation ?? 0} idx=
                {lm.external_hwm_applied_index ?? 0}
              </span>
            ) : (
              'HostAdmin required'
            )
          }
        />
        <StatTile
          label="Cluster Epoch & Flags"
          help="Unique cluster UUID plus host-local crash-safe flags: joining=true during fresh snapshot install; recovery=true while recovery_hold keeps TCP closed."
          value={m?.cluster_epoch ? m.cluster_epoch.slice(0, 12) : 'unbootstrapped'}
          tone="slate"
          icon={<Lock className="h-4 w-4" />}
          sub={
            <span className="flex items-center gap-1.5">
              <Badge tone={lm?.joining ? 'amber' : 'slate'}>
                joining={String(!!lm?.joining)}
              </Badge>
              <Badge tone={lm?.recovery_pending ? 'rose' : 'slate'}>
                recovery={String(!!lm?.recovery_pending)}
              </Badge>
            </span>
          }
        />
      </div>

      {/* URL-driven Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
          {(
            [
              ['buckets', `/store/buckets/${encodeURIComponent(selectedBucket)}`, `All ${buckets.length} bbolt Buckets`, Database],
              ['agents', '/store/agents', 'Registry & Runtime', Table2],
              ['revocations', '/store/revocations', `Local Revocations (${localRevocations.length})`, ShieldBan],
            ] as const
          ).map(([id, to, label, Icon]) => (
            <Link
              key={id}
              to={to}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                subTab === id
                  ? 'bg-cyan-500/15 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </Link>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-64">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <Input
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              placeholder={`Search across all ${buckets.length} buckets...`}
              className="pl-8"
            />
          </div>
          <Button size="sm" onClick={() => refetch()} disabled={isFetching}>
            <RefreshCw className={`h-3.5 w-3.5 ${isFetching ? 'animate-spin' : ''}`} />
            Snapshot Now
          </Button>
        </div>
      </div>

      {/* Cross-bucket global search results */}
      {globalSearch.trim() !== '' && (
        <Card className="border-cyan-500/35">
          <CardHeader
            title={`Global bbolt Search (${globalMatches.length}${globalMatches.length === 40 ? '+' : ''} matches)`}
            subtitle={`Matching keys & values across all ${buckets.length} buckets for "${globalSearch.trim()}"`}
            action={
              <Button size="sm" variant="ghost" onClick={() => setGlobalSearch('')}>
                Clear
              </Button>
            }
          />
          <div className="max-h-72 divide-y divide-slate-800/60 overflow-y-auto p-2">
            {globalMatches.length === 0 ? (
              <div className="py-6 text-center text-xs text-slate-500">
                No matching keys or values across any bucket.
              </div>
            ) : (
              globalMatches.map((m) => (
                <button
                  key={`${m.bucket}:${m.entry.key}`}
                  type="button"
                  onClick={() => {
                    setGlobalSearch('')
                    setSearch('')
                    navigate(
                      `/store/buckets/${encodeURIComponent(m.bucket)}?key=${encodeURIComponent(m.entry.key)}`
                    )
                  }}
                  className="flex w-full cursor-pointer items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs transition-colors hover:bg-slate-800/50"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-mono">
                      <Badge tone={m.replicated ? 'cyan' : 'amber'}>{m.bucket}</Badge>
                      <span className="truncate font-semibold text-slate-100">{m.entry.key}</span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">
                      {(m.entry.value_text || '').replace(/\s+/g, ' ').slice(0, 100)}
                    </div>
                  </div>
                  <Badge tone="slate">{m.entry.value_kind}</Badge>
                </button>
              ))
            )}
          </div>
        </Card>
      )}

      {/* Subtab 1: Full 8-Bucket Explorer */}
      {subTab === 'buckets' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Bucket list */}
          <Card className="lg:col-span-3">
            <CardHeader
              title="Buckets"
              subtitle="state.db FreelistMap"
              help="Replicated buckets sync across all Raft voters; host-local buckets stay private to this CP node."
            />
            <div className="divide-y divide-slate-800/70 p-2">
              {buckets.map((b) => {
                const isSel = activeBucket?.name === b.name
                return (
                  <Tooltip
                    key={b.name}
                    content={BUCKET_HELP[b.name] || (b.replicated ? 'Replicated bbolt bucket.' : 'Host-local bbolt bucket.')}
                    side="right"
                    className="w-full"
                  >
                    <Link
                      to={`/store/buckets/${encodeURIComponent(b.name)}`}
                      onClick={() => setSearch('')}
                      className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left transition-colors ${
                        isSel
                          ? 'bg-cyan-500/15 text-cyan-200'
                          : 'text-slate-300 hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-mono text-xs font-semibold">
                          <span className="truncate">{b.name}</span>
                          {b.name === 'psks' && <KeyRound className="h-3 w-3 text-amber-400" />}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[10px]">
                          <span className={b.replicated ? 'text-emerald-400' : 'text-amber-400'}>
                            {b.replicated ? 'replicated' : 'host-local'}
                          </span>
                          <span className="text-slate-600">·</span>
                          <span className="font-mono text-slate-500">
                            {formatBytes(b.total_bytes ?? 0)}
                          </span>
                        </div>
                      </div>
                      <Badge tone={isSel ? 'cyan' : 'slate'}>
                        {b.key_count ?? b.entries?.length ?? 0}
                      </Badge>
                    </Link>
                  </Tooltip>
                )
              })}
            </div>
          </Card>

          {/* Keys inside selected bucket */}
          <Card className="lg:col-span-4">
            <CardHeader
              title={`Bucket: ${activeBucket?.name || ''}`}
              subtitle={
                activeBucket?.replicated
                  ? 'Replicated via Raft FSM snapshots'
                  : 'Host-local only (excluded from Raft snapshots)'
              }
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter keys or values..."
                  className="pl-8"
                />
              </div>
            </div>
            <div className="max-h-[460px] divide-y divide-slate-800/60 overflow-y-auto p-1.5">
              {filteredEntries.length === 0 ? (
                <div className="py-10 text-center text-xs text-slate-500">
                  Bucket has no matching keys.
                </div>
              ) : (
                filteredEntries.map((ent) => {
                  const isSel = activeEntry?.key === ent.key
                  return (
                    <button
                      key={ent.key}
                      type="button"
                      onClick={() => {
                        if (!urlBucket && activeBucket) {
                          navigate(
                            `/store/buckets/${encodeURIComponent(activeBucket.name)}?key=${encodeURIComponent(ent.key)}`
                          )
                        } else {
                          setSearchParams({ key: ent.key })
                        }
                      }}
                      className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-left transition-colors ${
                        isSel ? 'bg-slate-800/90 text-slate-100' : 'text-slate-300 hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-medium">{ent.key}</div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">
                          {(ent.value_text || '').replace(/\s+/g, ' ').slice(0, 52)}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-col items-end gap-1">
                        <Badge
                          tone={
                            ent.redacted
                              ? 'amber'
                              : ent.value_kind === 'yaml'
                              ? 'cyan'
                              : ent.value_kind === 'json'
                              ? 'indigo'
                              : 'slate'
                          }
                        >
                          {ent.value_kind}
                        </Badge>
                        <span className="font-mono text-[10px] text-slate-500">
                          {formatBytes(ent.size_bytes ?? 0)}
                        </span>
                      </div>
                    </button>
                  )
                })
              )}
            </div>
          </Card>

          {/* Value Inspector */}
          <Card className="lg:col-span-5">
            <CardHeader
              title={activeEntry ? activeEntry.key : 'Value Inspector'}
              subtitle={
                activeEntry
                  ? `type=${activeEntry.value_kind} · ${formatBytes(activeEntry.size_bytes ?? 0)}`
                  : 'Select a key to inspect its decoded value'
              }
              action={activeEntry && <CopyButton text={activeEntry.value_text || ''} />}
            />
            <div className="p-4">
              {activeEntry ? (
                <div className="space-y-3">
                  {activeEntry.redacted && (
                    <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                      <Lock className="h-3.5 w-3.5 text-amber-400" />
                      AES-256-GCM PSK ciphertext is strictly redacted on the Control Plane and never
                      leaves CP memory.
                    </div>
                  )}
                  <CodeBlock code={formatEntryValue(activeEntry)} maxHeight="440px" />
                </div>
              ) : (
                <div className="py-12 text-center text-xs text-slate-500">
                  No key selected in this bucket.
                </div>
              )}
            </div>
          </Card>
        </div>
      )}

      {/* Subtab 2: Structured Agent Registry + Runtime */}
      {subTab === 'agents' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader
              title="agent_registry (Replicated)"
              subtitle="Immutable 24-bit wire sender_agent_id and monotonic key_epoch"
            />
            <div className="overflow-x-auto p-4">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2 pr-3">Agent ID</th>
                    <th className="pb-2 pr-3">Wire ID (dec / hex)</th>
                    <th className="pb-2">Key Epoch</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {agentRegistry.map((r) => (
                    <tr key={r.agent_id} className="hover:bg-slate-800/30">
                      <td className="py-2 pr-3">
                        <Link
                          to={`/fleet/${encodeURIComponent(r.agent_id)}`}
                          className="text-slate-100 hover:text-cyan-300 hover:underline"
                        >
                          {r.agent_id}
                        </Link>
                      </td>
                      <td className="py-2 pr-3 text-cyan-300">
                        {r.sender_agent_id}{' '}
                        <span className="text-slate-500">
                          (0x{r.sender_agent_id.toString(16).padStart(6, '0')})
                        </span>
                      </td>
                      <td className="py-2 text-emerald-300">epoch {r.key_epoch}</td>
                    </tr>
                  ))}
                  {agentRegistry.length === 0 && (
                    <tr>
                      <td colSpan={3} className="py-6 text-center font-sans text-slate-500">
                        No registered agents in bbolt.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          <Card>
            <CardHeader
              title="agent_runtime (Host-Local)"
              subtitle="Ephemeral FetchConfig observations persisted on this CP node"
            />
            <div className="overflow-x-auto p-4">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2 pr-3">Agent ID</th>
                    <th className="pb-2 pr-3">Last Seen Version Token</th>
                    <th className="pb-2">Last Poll</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {agentRuntime.map((r) => (
                    <tr key={r.agent_id} className="hover:bg-slate-800/30">
                      <td className="py-2 pr-3 text-slate-100">{r.agent_id}</td>
                      <td className="py-2 pr-3 text-slate-300">
                        {r.last_seen_version_token ? r.last_seen_version_token.slice(0, 18) : '—'}
                      </td>
                      <td className="py-2 text-cyan-300">{formatRelativeUnix(r.last_seen_unix)}</td>
                    </tr>
                  ))}
                  {agentRuntime.length === 0 && (
                    <tr>
                      <td colSpan={3} className="py-6 text-center font-sans text-slate-500">
                        No persisted agent_runtime entries in bbolt yet (live polls are also visible in Fleet).
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      {/* Subtab 3: Local Revocations */}
      {subTab === 'revocations' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader
              title="local_revocations (Host-Local Deny List)"
              subtitle="Certificates immediately refused on every gRPC request and held long-poll"
            />
            <div className="overflow-x-auto p-4">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="pb-2 pr-4">Cert Serial (Hex)</th>
                    <th className="pb-2">Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {localRevocations.map((rev) => (
                    <tr key={rev.cert_serial_hex}>
                      <td className="py-2.5 pr-4 font-mono text-rose-300">{rev.cert_serial_hex}</td>
                      <td className="py-2.5 text-slate-300">{rev.reason}</td>
                    </tr>
                  ))}
                  {localRevocations.length === 0 && (
                    <tr>
                      <td colSpan={2} className="py-8 text-center text-slate-500">
                        No local certificate revocations recorded.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Revoke Client Certificate"
              subtitle="Writes to local_revocations & sweeps active calls"
              icon={<ShieldBan className="h-4 w-4 text-rose-400" />}
            />
            <div className="space-y-3 p-4">
              <div>
                <Label
                  hint="hex"
                  help="Hexadecimal X.509 serial number of the client certificate to deny immediately across all RPCs and held FetchConfig streams."
                >
                  Certificate Serial
                </Label>
                <Input
                  value={revSerial}
                  onChange={(e) => setRevSerial(e.target.value)}
                  placeholder="e.g. 2a9f4b10c8e1"
                  className="font-mono"
                />
              </div>
              <div>
                <Label
                  hint="audited"
                  help="Mandatory operator justification recorded verbatim in both the CP and BFF audit logs."
                >
                  Revocation Reason
                </Label>
                <Input
                  value={revReason}
                  onChange={(e) => setRevReason(e.target.value)}
                  placeholder="e.g. compromised workstation key"
                />
              </div>
              {revokeMut.error && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
                  {(revokeMut.error as Error).message}
                </div>
              )}
              <Button
                variant="danger"
                className="w-full"
                disabled={!canWrite || !revSerial.trim() || !revReason.trim() || revokeMut.isPending}
                onClick={() => revokeMut.mutate()}
              >
                <ShieldBan className="h-3.5 w-3.5" />
                {revokeMut.isPending ? 'Revoking...' : 'Revoke Certificate Now'}
              </Button>
            </div>
          </Card>
        </div>
      )}
    </div>
  )
}

function formatEntryValue(ent: StoreBucketEntry): string {
  const txt = ent.value_text || ''
  if (ent.value_kind === 'json') {
    try {
      return JSON.stringify(JSON.parse(txt), null, 2)
    } catch {
      return txt
    }
  }
  return txt
}
