import { useMemo } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Box,
  GitBranch,
  KeyRound,
  Network,
  Radio,
  Search,
  Shield,
  Tag,
} from 'lucide-react'
import { api } from '../api/client'
import type { EnrichedAgent } from '../api/types'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CopyButton,
  HelpTip,
  Input,
  PROBE_TYPE_META,
  SlideOver,
  Tooltip,
  formatRelativeUnix,
} from '../components/ui'

const PROTO_PROBE_TYPE: Record<number, string> = {
  1: 'icmp',
  2: 'udp_twoway',
  3: 'tcp',
  4: 'path',
  5: 'pmtud',
}

const PROTO_AUTH_MODE: Record<number, string> = {
  1: 'hmac',
  2: 'none',
}

export function FleetView() {
  const navigate = useNavigate()
  const { agentId: urlAgentId } = useParams<{ agentId?: string }>()
  const [searchParams, setSearchParams] = useSearchParams()

  const search = searchParams.get('q') || ''
  const stateFilter = searchParams.get('state') || 'all'

  const { data, isLoading, error } = useQuery({
    queryKey: ['agents'],
    queryFn: api.getAgents,
    refetchInterval: 5000,
  })

  const selectedAgent: EnrichedAgent | null = useMemo(() => {
    if (!urlAgentId || !data?.agents) return null
    return data.agents.find((a) => a.agent_id === urlAgentId) || null
  }, [urlAgentId, data])

  const setFilterParam = (key: string, val: string) => {
    const next = new URLSearchParams(searchParams)
    if (!val || (key === 'state' && val === 'all')) {
      next.delete(key)
    } else {
      next.set(key, val)
    }
    setSearchParams(next, { replace: true })
  }

  const bundleQuery = useQuery({
    queryKey: ['agent-bundle', urlAgentId],
    queryFn: () => api.getAgentBundle(urlAgentId!),
    enabled: !!urlAgentId,
  })

  const filtered = useMemo(() => {
    const list = data?.agents || []
    return list.filter((a) => {
      if (stateFilter !== 'all' && a.rollout_state !== stateFilter) return false
      if (!search.trim()) return true
      const q = search.toLowerCase()
      const lblStr = Object.entries(a.labels || {})
        .map(([k, v]) => `${k}=${v}`)
        .join(' ')
        .toLowerCase()
      return (
        a.agent_id.toLowerCase().includes(q) ||
        (a.source || '').toLowerCase().includes(q) ||
        lblStr.includes(q)
      )
    })
  }, [data, search, stateFilter])

  if (isLoading) {
    return <div className="h-72 animate-pulse rounded-xl border border-slate-800 bg-[#0d1320]" />
  }
  if (error || !data) {
    return (
      <Card className="p-6 text-xs text-rose-300">
        Failed to load fleet agents: {(error as Error)?.message}
      </Card>
    )
  }

  const bundle = bundleQuery.data?.bundle

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title={`Fleet Agents (${filtered.length} / ${data.agents.length})`}
          subtitle={`Inventory generation ${data.generation} · Click any agent to inspect its compiled AgentBundle`}
          help="Every agent registered in MeshConfig or a named Inventory source. Click any row to inspect the exact probes, listeners, triggers, and redacted key metadata compiled for that host."
          icon={<Network className="h-4 w-4" />}
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                <Input
                  value={search}
                  onChange={(e) => setFilterParam('q', e.target.value)}
                  placeholder="Search agent, label, source..."
                  className="pl-8"
                />
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-[#080c14] p-0.5 text-[11px]">
                {(['all', 'current', 'stale', 'never_polled', 'disabled'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setFilterParam('state', st)}
                    className={`cursor-pointer rounded-md px-2 py-1 font-medium transition-colors ${
                      stateFilter === st
                        ? 'bg-cyan-500/20 text-cyan-300'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {st.replace('_', ' ')}
                  </button>
                ))}
              </div>
            </div>
          }
        />

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium">Agent</th>
                <th className="px-4 py-3 font-medium">
                  <span className="inline-flex items-center gap-1">
                    Rollout
                    <HelpTip text="current = agent confirmed latest version token; stale = running older config; never_polled = has not fetched yet; disabled = paused in inventory." />
                  </span>
                </th>
                <th className="px-4 py-3 font-medium">
                  <span className="inline-flex items-center gap-1">
                    Wire ID / Epoch
                    <HelpTip text="Immutable 24-bit sender_agent_id embedded in authenticated UDP/TCP wire headers, plus monotonic key_epoch used for replay-window isolation." />
                  </span>
                </th>
                <th className="px-4 py-3 font-medium">
                  <span className="inline-flex items-center gap-1">
                    Source &amp; Labels
                    <HelpTip text="Inventory source owning this agent plus key=value labels matched by Test Set and Listener selectors." />
                  </span>
                </th>
                <th className="px-4 py-3 font-medium">
                  <span className="inline-flex items-center gap-1">
                    Endpoints
                    <HelpTip text="Advertised IP/port pairs other agents use when targeting this host." />
                  </span>
                </th>
                <th className="px-4 py-3 font-medium">Workload</th>
                <th className="px-4 py-3 font-medium">
                  <span className="inline-flex items-center gap-1">
                    Last Poll
                    <HelpTip text="Time since this agent’s most recent FetchConfig RPC check-in with the CP leader." />
                  </span>
                </th>
                <th className="px-4 py-3 text-right font-medium">Bundle</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((a) => (
                <tr
                  key={a.agent_id}
                  onClick={() =>
                    navigate(
                      `/fleet/${encodeURIComponent(a.agent_id)}${searchParams.toString() ? `?${searchParams.toString()}` : ''}`
                    )
                  }
                  className="cursor-pointer transition-colors hover:bg-slate-800/40"
                >
                  <td className="px-4 py-3">
                    <div className="font-mono font-semibold text-slate-100">{a.agent_id}</div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                      tok {a.bundle_version_token ? a.bundle_version_token.slice(0, 12) : '—'}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <Badge
                      tone={
                        a.rollout_state === 'current'
                          ? 'emerald'
                          : a.rollout_state === 'stale'
                          ? 'amber'
                          : a.rollout_state === 'disabled'
                          ? 'rose'
                          : 'slate'
                      }
                    >
                      {a.rollout_state.replace('_', ' ')}
                    </Badge>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px]">
                    <div className="text-cyan-300">
                      #{a.sender_agent_id}{' '}
                      <span className="text-slate-500">
                        (0x{a.sender_agent_id.toString(16).padStart(6, '0')})
                      </span>
                    </div>
                    <div className="text-slate-500">key_epoch={a.key_epoch}</div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-1">
                      {a.source && <Badge tone="indigo">{a.source}</Badge>}
                      {Object.entries(a.labels || {}).map(([k, v]) => (
                        <Badge key={k} tone="slate">
                          {k}={v}
                        </Badge>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                    {Object.entries(a.advertised_endpoints || {})
                      .slice(0, 2)
                      .map(([k, ep]) => (
                        <div key={k} className="truncate">
                          <span className="text-slate-500">{k}:</span> {ep.address}
                          {ep.port ? `:${ep.port}` : ''}
                        </div>
                      ))}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px]">
                    <span className="text-cyan-300">{a.probe_count} probes</span>
                    <span className="mx-1 text-slate-600">·</span>
                    <span className="text-emerald-300">{a.listener_count} listeners</span>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                    {formatRelativeUnix(a.last_seen_unix)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <Tooltip content="Open compiled AgentBundle (probes, listeners, triggers, and redacted key metadata)" side="left">
                      <Button size="sm" variant="secondary">
                        <Box className="h-3 w-3" /> Inspect
                      </Button>
                    </Tooltip>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-xs text-slate-500">
                    No agents match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Compiled AgentBundle Slide-Over */}
      <SlideOver
        open={!!urlAgentId}
        onClose={() =>
          navigate(`/fleet${searchParams.toString() ? `?${searchParams.toString()}` : ''}`)
        }
        title={urlAgentId ? `AgentBundle — ${selectedAgent?.agent_id || urlAgentId}` : ''}
        subtitle={
          bundle
            ? `token=${bundle.version_token} · mesh_gen=${bundle.config_generation} · inv_gen=${bundle.inventory_generation} · psk_gen=${bundle.psk_generation}`
            : 'Loading compiled bundle from Control Plane...'
        }
      >
        {bundleQuery.isLoading ? (
          <div className="space-y-3">
            {[1, 2, 3].map((i) => (
              <div key={i} className="h-24 animate-pulse rounded-lg bg-slate-900" />
            ))}
          </div>
        ) : bundle ? (
          <div className="space-y-6">
            {/* Identity & Token Header */}
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-lg border border-slate-800 bg-[#080c14] p-3">
                <div className="text-[10px] uppercase text-slate-500">Wire Sender ID</div>
                <div className="mt-1 font-mono text-sm font-semibold text-cyan-300">
                  #{bundle.sender_agent_id} (0x
                  {bundle.sender_agent_id.toString(16).padStart(6, '0')})
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#080c14] p-3">
                <div className="text-[10px] uppercase text-slate-500">Key Epoch</div>
                <div className="mt-1 font-mono text-sm font-semibold text-emerald-300">
                  epoch {bundle.key_epoch}
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#080c14] p-3">
                <div className="flex items-center justify-between text-[10px] uppercase text-slate-500">
                  <span>Version Token</span>
                  <CopyButton text={bundle.version_token} label="" />
                </div>
                <div className="mt-1 truncate font-mono text-xs text-slate-200">
                  {bundle.version_token}
                </div>
              </div>
            </div>

            {/* Listeners */}
            <div>
              <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Radio className="h-3.5 w-3.5 text-emerald-400" />
                Assigned Listeners ({bundle.listeners?.length ?? 0})
              </h4>
              <div className="space-y-2">
                {(bundle.listeners || []).map((l) => (
                  <div
                    key={l.name}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-[#080c14] px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2 font-mono">
                      <span className="font-semibold text-slate-100">{l.name}</span>
                      <Badge tone="emerald">{l.protocol.toUpperCase()}</Badge>
                      <Badge tone={PROTO_AUTH_MODE[l.auth] === 'hmac' ? 'cyan' : 'amber'}>
                        auth:{PROTO_AUTH_MODE[l.auth] || l.auth}
                      </Badge>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      {l.bind || '0.0.0.0'}:{l.port}
                      {l.replay_state_total ? ` · replay=${l.replay_state_total}` : ''}
                      {l.max_conns ? ` · max_conns=${l.max_conns}` : ''}
                    </div>
                  </div>
                ))}
                {(!bundle.listeners || bundle.listeners.length === 0) && (
                  <div className="rounded-lg border border-slate-800/70 bg-[#080c14] p-3 text-xs text-slate-500">
                    No listeners assigned (prober-only agent).
                  </div>
                )}
              </div>
            </div>

            {/* Scheduled Probe Instances */}
            <div>
              <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Tag className="h-3.5 w-3.5 text-cyan-400" />
                Scheduled Probe Instances ({bundle.probes?.length ?? 0})
              </h4>
              <div className="space-y-2">
                {(bundle.probes || []).map((p, idx) => {
                  const pt = PROTO_PROBE_TYPE[p.type] || 'icmp'
                  const meta = PROBE_TYPE_META[pt]
                  return (
                    <div
                      key={`${p.test_set_name}-${p.probe_name}-${p.target_name}-${idx}`}
                      className="rounded-lg border border-slate-800 bg-[#080c14] p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-mono">
                          <Badge tone={meta?.tone || 'slate'}>{meta?.short || pt}</Badge>
                          <span className="font-semibold text-slate-100">{p.probe_name}</span>
                          <span className="text-slate-500">→</span>
                          <span className="text-cyan-300">{p.target_name}</span>
                          <span className="text-slate-500">
                            ({p.target_address}
                            {p.target_port ? `:${p.target_port}` : ''})
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-400">
                          every {p.interval_ms}ms · to {p.timeout_ms}ms · {p.test_set_name}
                        </span>
                      </div>
                      {p.triggers && p.triggers.length > 0 && (
                        <div className="mt-2 space-y-1 border-t border-slate-800/70 pt-2">
                          {p.triggers.map((tr) => (
                            <div
                              key={tr.name}
                              className="flex flex-wrap items-center gap-2 font-mono text-[11px]"
                            >
                              <GitBranch className="h-3 w-3 text-amber-400" />
                              <span className="text-amber-300">{tr.name}</span>
                              <span className="text-slate-500">when</span>
                              <code className="rounded bg-slate-900 px-1.5 py-0.5 text-slate-200">
                                {tr.condition}
                              </code>
                              <span className="text-slate-500">→</span>
                              <Badge tone="violet">{tr.target_probe}</Badge>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Derived HKDF Pair Keys (Redacted) */}
            <div>
              <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <KeyRound className="h-3.5 w-3.5 text-amber-400" />
                Provisioned HKDF Pair Keys ({bundle.keys?.length ?? 0}) — Key Material Redacted
              </h4>
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {(bundle.keys || []).map((k, idx) => (
                  <div
                    key={idx}
                    className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#080c14] px-3 py-1.5 font-mono text-[11px]"
                  >
                    <span className="text-slate-200">
                      #{k.sender_agent_id} ↔ #{k.peer_agent_id}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Badge tone="slate">{k.protocol}</Badge>
                      <Badge tone={k.primary ? 'emerald' : 'amber'}>k{k.key_id}</Badge>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Egress Snapshot */}
            {bundle.egress_policy && (
              <div>
                <h4 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Shield className="h-3.5 w-3.5 text-indigo-400" />
                  Effective Egress Policy Snapshot
                </h4>
                <div className="grid grid-cols-3 gap-2 rounded-lg border border-slate-800 bg-[#080c14] p-3 font-mono text-[11px]">
                  <div>
                    <div className="mb-1 text-slate-500">denylist_exclude</div>
                    {(bundle.egress_policy.denylist_exclude || []).map((x) => (
                      <div key={x} className="text-amber-300">
                        {x}
                      </div>
                    ))}
                  </div>
                  <div>
                    <div className="mb-1 text-slate-500">deny</div>
                    {(bundle.egress_policy.deny || []).map((x) => (
                      <div key={x} className="text-rose-300">
                        {x}
                      </div>
                    ))}
                  </div>
                  <div>
                    <div className="mb-1 text-slate-500">allow</div>
                    {(bundle.egress_policy.allow || []).map((x) => (
                      <div key={x} className="text-emerald-300">
                        {x}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        ) : null}
      </SlideOver>
    </div>
  )
}
