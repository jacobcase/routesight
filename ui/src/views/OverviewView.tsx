import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Cpu,
  Database,
  GitBranch,
  KeyRound,
  Network,
  Radio,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react'
import { api } from '../api/client'
import { Badge, Button, Card, CardHeader, HelpTip, StatTile, Tooltip } from '../components/ui'

export function OverviewView() {
  const { data, isLoading, error } = useQuery({
    queryKey: ['overview'],
    queryFn: api.getOverview,
    refetchInterval: 5000,
  })

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="h-28 animate-pulse rounded-xl border border-slate-800 bg-[#0d1320]" />
        ))}
      </div>
    )
  }

  if (error || !data) {
    return (
      <Card className="p-6">
        <div className="flex items-center gap-3 text-rose-400">
          <AlertTriangle className="h-5 w-5" />
          <div>
            <div className="text-sm font-semibold">Failed to load Control Plane overview</div>
            <div className="text-xs text-slate-400">{(error as Error)?.message}</div>
          </div>
        </div>
      </Card>
    )
  }

  const st = data.status || {}
  const fleet = data.fleet || { total: 0, current: 0, stale: 0, never_polled: 0, disabled: 0 }
  const plan = data.plan
  const rolloutPct =
    fleet.total - fleet.disabled > 0
      ? Math.round((fleet.current / (fleet.total - fleet.disabled)) * 100)
      : 100

  return (
    <div className="space-y-6">
      {st.safe_mode && (
        <div className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <div className="flex-1">
            <div className="text-sm font-semibold text-rose-200">
              Control Plane is in SAFE MODE
            </div>
            <p className="mt-0.5 text-xs text-rose-300/80">
              Agent config delivery and remote writers are paused until safe-mode conditions clear.
            </p>
            {st.safe_mode_reasons && (
              <div className="mt-2 flex flex-wrap gap-2">
                {Object.entries(st.safe_mode_reasons).map(([k, v]) => (
                  <Badge key={k} tone="rose">
                    {k}: {v}
                  </Badge>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {st.dangling_references && st.dangling_references.length > 0 && (
        <div className="flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 p-4">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div className="flex-1">
            <div className="text-xs font-semibold text-amber-200">
              {st.dangling_references.length} Dangling Agent Reference(s)
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5 font-mono text-[11px] text-amber-300/90">
              {st.dangling_references.map((d) => (
                <span key={d} className="rounded bg-amber-950/60 px-2 py-0.5">
                  {d}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Top KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="Control Plane"
          help="Active Raft role, node ID, last applied Raft log index (idx), and replicated cluster feature level (fl). Only the Raft leader serves agent FetchConfig and writes."
          value={
            <span className="flex items-center gap-2">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  st.serving && !st.safe_mode
                    ? 'bg-emerald-400 shadow-[0_0_10px_#34d399]'
                    : 'bg-rose-400'
                }`}
              />
              {st.raft_state || 'Leader'}
            </span>
          }
          tone={st.serving && !st.safe_mode ? 'emerald' : 'rose'}
          icon={<Server className="h-4 w-4" />}
          sub={
            <span className="font-mono">
              node={st.node_id || 'cp'} · idx={st.applied_index ?? 0} · fl={st.feature_level ?? 1}
            </span>
          }
        />

        <Link to="/fleet" className="block transition-transform hover:-translate-y-0.5">
          <StatTile
            label="Fleet Rollout"
            help="Agents running the latest rendered bundle (current) vs agents still on an older version token (stale) or not yet connected (pending)."
            value={`${fleet.current} / ${fleet.total - fleet.disabled}`}
            tone={rolloutPct === 100 ? 'emerald' : 'amber'}
            icon={<Network className="h-4 w-4" />}
            sub={
              <span>
                {rolloutPct}% current · {fleet.stale} stale · {fleet.never_polled} pending
              </span>
            }
          />
        </Link>

        <Link to="/studio/probes" className="block transition-transform hover:-translate-y-0.5">
          <StatTile
            label="Scheduled Instances"
            help="Total expanded (source agent × target × probe) measurement instances compiled across all Test Sets, plus estimated fleet-wide packets/second."
            value={plan?.total_instances ?? 0}
            tone="cyan"
            icon={<Activity className="h-4 w-4" />}
            sub={
              <span className="font-mono">
                {(plan?.total_est_pps ?? 0).toFixed(1)} est PPS · {data.mesh_counts?.probes ?? 0} probes ·{' '}
                {data.mesh_counts?.triggers ?? 0} triggers
              </span>
            }
          />
        </Link>

        <Link to="/store/buckets/meta" className="block transition-transform hover:-translate-y-0.5">
          <StatTile
            label="Generations"
            help="Monotonic replicated version counters: m = MeshConfig generation, i = Inventory generation, k = wire-HMAC PSK generation."
            value={`m${st.mesh_generation ?? 0} · i${st.inventory_generation ?? 0} · k${st.psk_generation ?? 0}`}
            tone="indigo"
            icon={<Database className="h-4 w-4" />}
            sub={
              <span>
                {data.inventory_sources?.length ?? 0} inventory sources · {data.psks?.length ?? 0} active PSKs
              </span>
            }
          />
        </Link>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader
            title="Fleet Measurement Plan"
            subtitle="Compiled per-agent probe fan-out and estimated packet rate (click an agent to inspect its bundle)"
            help="Shows how MeshConfig Test Sets expand onto each registered agent. PPS Budget compares estimated transmit rate against limits.max_pps_per_agent."
            icon={<Cpu className="h-4 w-4" />}
            action={
              <Link to="/studio/probes">
                <Button size="sm">
                  <Zap className="h-3.5 w-3.5 text-cyan-400" />
                  Open Probe Studio
                </Button>
              </Link>
            }
          />
          <div className="p-4">
            {plan && (plan.agents || []).length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="pb-2.5 pr-4 font-medium">Agent</th>
                      <th className="pb-2.5 pr-4 font-medium">
                        <span className="inline-flex items-center gap-1">
                          Listeners
                          <HelpTip text="UDP/TCP measurement responders bound on this agent (matched via listener agent_selector)." />
                        </span>
                      </th>
                      <th className="pb-2.5 pr-4 font-medium">
                        <span className="inline-flex items-center gap-1">
                          Instances
                          <HelpTip text="Scheduled probe instances running on this agent. Capped by limits.max_instances_per_agent." />
                        </span>
                      </th>
                      <th className="pb-2.5 pr-4 font-medium">
                        <span className="inline-flex items-center gap-1">
                          Est. PPS
                          <HelpTip text="Estimated outbound probe packets per second generated by this agent’s scheduled instances." />
                        </span>
                      </th>
                      <th className="pb-2.5 font-medium">
                        <span className="inline-flex items-center gap-1">
                          PPS Budget
                          <HelpTip text="Share of max_pps_per_agent used by scheduled probes. Leave headroom for reactive trigger fires." />
                        </span>
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {(plan.agents || []).map((a) => {
                      const maxPPS = plan.limits?.max_pps_per_agent || 1000
                      const pct = Math.min(100, (a.est_pps / maxPPS) * 100)
                      return (
                        <tr key={a.agent_id} className="hover:bg-slate-800/30">
                          <td className="py-2.5 pr-4 font-mono font-medium">
                            <Link
                              to={`/fleet/${encodeURIComponent(a.agent_id)}`}
                              className="text-slate-100 underline-offset-2 hover:text-cyan-300 hover:underline"
                            >
                              {a.agent_id}
                            </Link>
                          </td>
                          <td className="py-2.5 pr-4">
                            <div className="flex flex-wrap gap-1">
                              {(a.listeners || []).length > 0 ? (
                                (a.listeners || []).map((l) => (
                                  <Badge key={l} tone="emerald">
                                    {l}
                                  </Badge>
                                ))
                              ) : (
                                <span className="text-slate-500">prober-only</span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-200">
                            {a.instance_count}
                          </td>
                          <td className="py-2.5 pr-4 font-mono tabular-nums text-cyan-300">
                            {a.est_pps.toFixed(1)}
                          </td>
                          <td className="w-40 py-2.5">
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                                <div
                                  className={`h-full rounded-full ${
                                    pct > 80
                                      ? 'bg-rose-400'
                                      : pct > 50
                                      ? 'bg-amber-400'
                                      : 'bg-cyan-400'
                                  }`}
                                  style={{ width: `${Math.max(2, pct)}%` }}
                                />
                              </div>
                              <span className="w-9 text-right font-mono text-[10px] text-slate-400">
                                {pct.toFixed(0)}%
                              </span>
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="py-8 text-center text-xs text-slate-400">
                No active agent plans compiled yet. Add inventory agents and test sets to begin measuring.
              </div>
            )}
          </div>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader
              title="Raft Consensus"
              subtitle={
                data.cluster?.cluster_epoch
                  ? `epoch ${data.cluster.cluster_epoch}`
                  : 'Single-node / cluster state'
              }
              help="3-voter Raft quorum replicates MeshConfig, Inventory, PSKs, and Agent Registry atomically into bbolt state.db. Only the leader accepts mutations and serves TCP FetchConfig."
              icon={<Radio className="h-4 w-4" />}
              action={
                <Link to="/store/buckets/meta">
                  <Button size="sm" variant="ghost">
                    bbolt <ArrowRight className="h-3 w-3" />
                  </Button>
                </Link>
              }
            />
            <div className="space-y-2.5 p-4 text-xs">
              {data.cluster?.members && data.cluster.members.length > 0 ? (
                data.cluster.members.map((m) => (
                  <div
                    key={m.node_id}
                    className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#080c14] px-3 py-2"
                  >
                    <div>
                      <div className="font-mono font-medium text-slate-100">{m.node_id}</div>
                      <div className="font-mono text-[11px] text-slate-500">{m.address}</div>
                    </div>
                    <Badge tone={m.is_leader ? 'emerald' : 'slate'}>
                      {m.is_leader ? 'leader' : m.suffrage}
                    </Badge>
                  </div>
                ))
              ) : (
                <div className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#080c14] px-3 py-2">
                  <span className="font-mono text-slate-200">{st.node_id || 'cp-node'}</span>
                  <Badge tone="emerald">{st.raft_state || 'Leader'}</Badge>
                </div>
              )}
              <div className="grid grid-cols-2 gap-2 pt-1 text-[11px] text-slate-400">
                <Tooltip content="Current Raft election term. Increments whenever a new leader election occurs.">
                  <div className="w-full cursor-help rounded-lg bg-slate-900/60 px-2.5 py-1.5">
                    Term: <span className="font-mono text-slate-200">{data.cluster?.term ?? '—'}</span>
                  </div>
                </Tooltip>
                <Tooltip content="Highest Raft log index durably committed and applied to this CP node’s state.db.">
                  <div className="w-full cursor-help rounded-lg bg-slate-900/60 px-2.5 py-1.5">
                    Applied: <span className="font-mono text-slate-200">{st.applied_index ?? 0}</span>
                  </div>
                </Tooltip>
              </div>
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Active Trigger Chains"
              subtitle={`${(plan?.trigger_edges || []).length} compiled reactive edges`}
              help="Reactive rules evaluated locally on each agent: when a source probe violates its condition expression, the agent fires the target diagnostic probe (e.g. Path or PMTUD) subject to cooldown and hourly budget."
              icon={<GitBranch className="h-4 w-4" />}
              action={
                <Link to="/studio/triggers">
                  <Button size="sm" variant="ghost">
                    Edit <ArrowRight className="h-3 w-3" />
                  </Button>
                </Link>
              }
            />
            <div className="space-y-2 p-4">
              {plan && (plan.trigger_edges || []).length > 0 ? (
                (plan.trigger_edges || []).map((e) => (
                  <Link
                    key={e.name}
                    to={`/studio/triggers/${encodeURIComponent(e.name)}`}
                    className="block rounded-lg border border-slate-800/80 bg-[#080c14] p-2.5 text-xs transition-colors hover:border-amber-500/40"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-amber-300">{e.name}</span>
                      <span className="font-mono text-[10px] text-slate-400">
                        cd {e.cooldown}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-300">
                      <Badge tone="cyan">{e.source_probe}</Badge>
                      <ArrowRight className="h-3 w-3 text-slate-500" />
                      <Badge tone="violet">{e.target_probe}</Badge>
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[11px] text-slate-400">
                      {e.condition}
                    </div>
                  </Link>
                ))
              ) : (
                <div className="py-4 text-center text-xs text-slate-500">
                  No triggers configured. Build reactive diagnostics in Probe Studio.
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Wire HMAC PSK Window"
              subtitle="Per-pair HKDF root keys (ciphertexts never exported)"
              help="Root pre-shared keys encrypted at rest with master.key. Agents receive unique per-pair HKDF directional subkeys; during zero-downtime rotation, the prior key stays active as secondary."
              icon={<KeyRound className="h-4 w-4" />}
              action={
                <Link to="/security/psks">
                  <Button size="sm" variant="ghost">
                    Manage <ArrowRight className="h-3 w-3" />
                  </Button>
                </Link>
              }
            />
            <div className="space-y-2 p-4">
              {(data.psks || []).map((p) => (
                <div
                  key={p.key_id}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#080c14] px-3 py-2 text-xs"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-slate-100">
                        key #{p.key_id}
                      </span>
                      <Badge tone={p.state === 'primary' ? 'emerald' : 'amber'}>{p.state}</Badge>
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                      {p.fingerprint}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 text-[11px] text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    gen {p.created_generation}
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
