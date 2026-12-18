import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  Flame,
  Gauge,
  RefreshCw,
  ScrollText,
  Search,
  XCircle,
  Zap,
} from 'lucide-react'
import { api } from '../api/client'
import { Badge, Button, Card, CardHeader, HelpTip, Input, StatTile, Tooltip } from '../components/ui'

interface PairTelemetryRow {
  key: string
  agent: string
  target: string
  probe: string
  testSet: string
  lossRatio: number
  rttP95Ms: number | null
  sampleRate: number | null
}

function parseFinite(raw: string | undefined): number | null {
  if (raw === undefined) return null
  const n = Number(raw)
  return Number.isFinite(n) ? n : null
}

export function AuditTelemetryView({ mode }: { mode: 'audit' | 'telemetry' }) {
  const [searchParams, setSearchParams] = useSearchParams()
  const rpcFilter = searchParams.get('rpc') || ''
  const principalFilter = searchParams.get('principal') || ''

  const [pairSearch, setPairSearch] = useState('')
  const [faultedOnly, setFaultedOnly] = useState(false)
  const [eventSearch, setEventSearch] = useState('')

  const setFilter = (key: string, val: string) => {
    const next = new URLSearchParams(searchParams)
    if (!val) next.delete(key)
    else next.set(key, val)
    setSearchParams(next, { replace: true })
  }

  const auditQuery = useQuery({
    queryKey: ['audit', rpcFilter, principalFilter],
    queryFn: () =>
      api.inspectAudit({
        rpc: rpcFilter.trim() || undefined,
        principal: principalFilter.trim() || undefined,
        limit: 200,
      }),
  })

  const telemetryQuery = useQuery({
    queryKey: ['telemetry'],
    queryFn: api.getTelemetry,
    enabled: mode === 'telemetry',
    refetchInterval: 3000,
  })

  // Join VictoriaMetrics loss, p95 RTT, and sample rate vectors by (src/agent, family/test_set, probe, dst/target).
  const pairRows = useMemo<PairTelemetryRow[]>(() => {
    const map = new Map<string, PairTelemetryRow>()
    const ensure = (m: Record<string, string>) => {
      const agent = m.src || m.agent || 'unknown'
      const target = m.dst || m.target || 'unknown'
      const probe = m.probe || 'probe'
      const testSet = m.family || m.test_set || ''
      const key = `${agent}|${testSet}|${probe}|${target}`
      let row = map.get(key)
      if (!row) {
        row = { key, agent, target, probe, testSet, lossRatio: 0, rttP95Ms: null, sampleRate: null }
        map.set(key, row)
      }
      return row
    }

    for (const item of telemetryQuery.data?.loss_matrix?.data?.result || []) {
      const row = ensure(item.metric)
      const v = parseFinite(item.value?.[1])
      if (v !== null) row.lossRatio = Math.max(0, Math.min(1, v))
    }
    for (const item of telemetryQuery.data?.rtt_p95_matrix?.data?.result || []) {
      const row = ensure(item.metric)
      const v = parseFinite(item.value?.[1])
      if (v !== null) row.rttP95Ms = v * 1000
    }
    for (const item of telemetryQuery.data?.sample_rate_matrix?.data?.result || []) {
      const row = ensure(item.metric)
      const v = parseFinite(item.value?.[1])
      if (v !== null) row.sampleRate = v
    }

    return Array.from(map.values()).sort((a, b) => {
      if (Math.abs(b.lossRatio - a.lossRatio) > 0.001) return b.lossRatio - a.lossRatio
      return (b.rttP95Ms ?? -1) - (a.rttP95Ms ?? -1)
    })
  }, [telemetryQuery.data])

  const filteredPairs = useMemo(() => {
    const q = pairSearch.trim().toLowerCase()
    return pairRows.filter((r) => {
      if (faultedOnly && r.lossRatio <= 0.01 && (r.rttP95Ms ?? 0) < 30) return false
      if (!q) return true
      return (
        r.agent.toLowerCase().includes(q) ||
        r.target.toLowerCase().includes(q) ||
        r.probe.toLowerCase().includes(q) ||
        r.testSet.toLowerCase().includes(q)
      )
    })
  }, [pairRows, pairSearch, faultedOnly])

  const triggerFires = useMemo(() => {
    const list: Array<{ agent: string; triggerId: string; count: number }> = []
    for (const item of telemetryQuery.data?.trigger_fires?.data?.result || []) {
      const count = parseFinite(item.value?.[1]) ?? 0
      if (count > 0.01) {
        list.push({
          agent: item.metric.agent || 'agent',
          triggerId: item.metric.trigger_id || 'trigger',
          count: Math.round(count),
        })
      }
    }
    return list.sort((a, b) => b.count - a.count)
  }, [telemetryQuery.data])

  const filteredEvents = useMemo(() => {
    const raw = telemetryQuery.data?.recent_events || []
    const q = eventSearch.trim().toLowerCase()
    if (!q) return raw
    return raw.filter((ev) => JSON.stringify(ev).toLowerCase().includes(q))
  }, [telemetryQuery.data, eventSearch])

  const faultedCount = pairRows.filter((r) => r.lossRatio > 0.01).length
  const worstRttMs = pairRows.reduce<number | null>(
    (acc, r) => (r.rttP95Ms !== null && (acc === null || r.rttP95Ms > acc) ? r.rttP95Ms : acc),
    null
  )
  const totalTriggerFires = triggerFires.reduce((sum, t) => sum + t.count, 0)

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
          <Link
            to="/audit"
            className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
              mode === 'audit'
                ? 'bg-cyan-500/15 text-cyan-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <ScrollText className="h-3.5 w-3.5" />
            CP Audit Trail ({(auditQuery.data?.records || []).length})
          </Link>
          <Link
            to="/telemetry"
            className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
              mode === 'telemetry'
                ? 'bg-cyan-500/15 text-cyan-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Activity className="h-3.5 w-3.5" />
            Live Telemetry (VM / VL)
          </Link>
        </div>

        {mode === 'telemetry' && (
          <div className="flex items-center gap-2">
            <Badge tone={telemetryQuery.data?.vm_configured ? 'emerald' : 'slate'}>
              {telemetryQuery.data?.vm_configured ? 'VM Live · 3s poll' : 'VM Off'}
            </Badge>
            <Button
              size="sm"
              onClick={() => telemetryQuery.refetch()}
              disabled={telemetryQuery.isFetching}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${telemetryQuery.isFetching ? 'animate-spin' : ''}`}
              />
              Refresh
            </Button>
          </div>
        )}
      </div>

      {mode === 'audit' ? (
        <Card>
          <CardHeader
            title="Immutable Control Plane Audit Log"
            subtitle="Group-committed hash-chained JSONL records with mutation_seq and request hashes"
            help="Every mutating RPC is durably fsynced to audit.jsonl before the CP replies. Use mutation_seq and audit_request_hash to correlate BFF web-ui writes with CP records."
            icon={<FileSearch className="h-4 w-4" />}
            action={
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={rpcFilter}
                  onChange={(e) => setFilter('rpc', e.target.value)}
                  placeholder="Filter RPC..."
                  className="!w-44 font-mono"
                />
                <Input
                  value={principalFilter}
                  onChange={(e) => setFilter('principal', e.target.value)}
                  placeholder="Filter principal..."
                  className="!w-40 font-mono"
                />
                <Button size="sm" onClick={() => auditQuery.refetch()}>
                  <RefreshCw className="h-3.5 w-3.5" />
                </Button>
              </div>
            }
          />
          <div className="overflow-x-auto">
            {auditQuery.data && !auditQuery.data.available ? (
              <div className="p-8 text-center text-xs text-slate-400">{auditQuery.data.note}</div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-2.5">Seq</th>
                    <th className="px-4 py-2.5">Timestamp</th>
                    <th className="px-4 py-2.5">Decision</th>
                    <th className="px-4 py-2.5">RPC</th>
                    <th className="px-4 py-2.5">Principal / Role</th>
                    <th className="px-4 py-2.5">Mutation / Hash</th>
                    <th className="px-4 py-2.5">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                  {(auditQuery.data?.records || []).map((r, i) => (
                    <tr key={`${r.seq}-${i}`} className="hover:bg-slate-800/35">
                      <td className="px-4 py-2.5 text-slate-400">#{r.seq ?? 0}</td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-slate-400">
                        {r.time ? r.time.replace('T', ' ').replace('Z', '') : '—'}
                      </td>
                      <td className="px-4 py-2.5">
                        {r.allowed ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> ALLOW
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-400">
                            <XCircle className="h-3.5 w-3.5" /> DENY
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-cyan-300">
                        {(r.rpc || '').replace('/routesight.v1.', '')}
                      </td>
                      <td className="px-4 py-2.5">
                        <span className="text-slate-200">{r.principal || '—'}</span>{' '}
                        {r.role && <Badge tone="indigo">{r.role}</Badge>}
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">
                        {r.mutation_seq ? `mut #${r.mutation_seq}` : ''}
                        {r.audit_request_hash ? ` · ${r.audit_request_hash.slice(0, 12)}` : ''}
                      </td>
                      <td className="max-w-xs truncate px-4 py-2.5 text-slate-300">
                        {r.outcome || r.msg || '—'}
                      </td>
                    </tr>
                  ))}
                  {(!auditQuery.data?.records || auditQuery.data.records.length === 0) && (
                    <tr>
                      <td colSpan={7} className="py-10 text-center font-sans text-slate-500">
                        No audit records matching filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      ) : (
        <div className="space-y-5">
          {/* KPI Summary Row */}
          {telemetryQuery.data?.vm_configured && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <StatTile
                label="Active Probe Pairs (1m)"
                help="Distinct (source agent, target, probe) streams reporting samples to VictoriaMetrics in the last 60 seconds."
                value={pairRows.length}
                tone="cyan"
                icon={<Activity className="h-4 w-4" />}
                sub="Live agent → target measurement streams"
              />
              <StatTile
                label="Degraded Pairs (>1% Loss)"
                help="Probe pairs experiencing >1% packet loss over the rolling 1-minute window. Use Faulted Only below to isolate them."
                value={faultedCount}
                tone={faultedCount > 0 ? 'rose' : 'emerald'}
                icon={<AlertTriangle className="h-4 w-4" />}
                sub={faultedCount > 0 ? 'Active packet loss detected' : 'All mesh pairs clean'}
              />
              <StatTile
                label="Worst p95 RTT (1m)"
                help="Highest 95th-percentile round-trip latency across all active pairs computed from routesight_rtt_seconds_bucket."
                value={worstRttMs !== null ? `${worstRttMs.toFixed(1)} ms` : '—'}
                tone={
                  worstRttMs === null
                    ? 'slate'
                    : worstRttMs >= 100
                    ? 'rose'
                    : worstRttMs >= 30
                    ? 'amber'
                    : 'emerald'
                }
                icon={<Gauge className="h-4 w-4" />}
                sub="Highest histogram_quantile(0.95) across fleet"
              />
              <StatTile
                label="Trigger Fires (5m)"
                help="Total reactive cross-probe diagnostic triggers fired across the fleet in the last 5 minutes (routesight_trigger_fires_total)."
                value={totalTriggerFires}
                tone={totalTriggerFires > 0 ? 'amber' : 'indigo'}
                icon={<Zap className="h-4 w-4" />}
                sub={`${(telemetryQuery.data?.recent_events || []).length} recent VL log entries`}
              />
            </div>
          )}

          {/* Active Trigger Fires Banner */}
          {triggerFires.length > 0 && (
            <Card className="border-amber-500/40 bg-amber-500/5">
              <div className="flex flex-wrap items-center gap-3 px-4 py-3 text-xs">
                <span className="flex items-center gap-1.5 font-semibold text-amber-300">
                  <Flame className="h-4 w-4" /> Reactive Triggers Fired (last 5m):
                </span>
                {triggerFires.map((t) => (
                  <Badge key={`${t.agent}:${t.triggerId}`} tone="amber">
                    {t.agent} · {t.triggerId} ×{t.count}
                  </Badge>
                ))}
              </div>
            </Card>
          )}

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* VictoriaMetrics Live Pair Loss + p95 RTT Matrix */}
            <Card className="xl:col-span-7">
              <CardHeader
                title="VictoriaMetrics — Live Pair Loss & p95 RTT (1m window)"
                subtitle={
                  telemetryQuery.data?.vm_configured
                    ? telemetryQuery.data.vm_endpoint
                    : 'Not connected — pass --vm-endpoint http://127.0.0.1:8428'
                }
                help="Sorted by highest packet loss and highest p95 RTT first so injected network faults jump straight to the top."
                action={
                  telemetryQuery.data?.vm_configured && (
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="relative w-44">
                        <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                        <Input
                          value={pairSearch}
                          onChange={(e) => setPairSearch(e.target.value)}
                          placeholder="Filter pairs..."
                          className="pl-8"
                        />
                      </div>
                      <Tooltip content="Toggle between all active pairs and only pairs with >1% packet loss or ≥30ms p95 RTT">
                        <Button
                          size="sm"
                          variant={faultedOnly ? 'danger' : 'secondary'}
                          onClick={() => setFaultedOnly((v) => !v)}
                        >
                          {faultedOnly ? 'Faulted Only' : 'All Pairs'}
                        </Button>
                      </Tooltip>
                    </div>
                  )
                }
              />
              <div className="p-4 text-xs">
                {!telemetryQuery.data?.vm_configured ? (
                  <div className="rounded-lg border border-slate-800 bg-[#080c14] p-4 text-slate-400">
                    Start the 6-node lab with{' '}
                    <code className="font-mono text-cyan-300">
                      ./deploy/compose/fault-lab.sh up
                    </code>{' '}
                    or pass{' '}
                    <code className="font-mono text-cyan-300">
                      --vm-endpoint http://127.0.0.1:8428
                    </code>{' '}
                    to stream live pair loss and p95 RTT matrices here.
                  </div>
                ) : telemetryQuery.data.vm_error ? (
                  <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-rose-300">
                    {telemetryQuery.data.vm_error}
                  </div>
                ) : filteredPairs.length === 0 ? (
                  <div className="py-10 text-center text-slate-500">
                    {pairRows.length === 0
                      ? 'Connected to VictoriaMetrics — waiting for initial 1m probe samples...'
                      : 'No probe pairs match the current filter.'}
                  </div>
                ) : (
                  <div className="max-h-[520px] overflow-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 bg-[#0d1320]">
                        <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                          <th className="pb-2 pr-3">Source → Target</th>
                          <th className="pb-2 pr-3">Probe</th>
                          <th className="pb-2 pr-3">
                            <span className="inline-flex items-center gap-1">
                              Loss (1m)
                              <HelpTip text="Fraction of non-ok probe outcomes (timeouts/errors) over total samples in the last 60s." />
                            </span>
                          </th>
                          <th className="pb-2 pr-3 text-right">
                            <span className="inline-flex items-center gap-1">
                              p95 RTT
                              <HelpTip text="95th-percentile round-trip latency over the last 60s (emerald <5ms, cyan <30ms, amber <100ms, rose ≥100ms)." />
                            </span>
                          </th>
                          <th className="pb-2 text-right">
                            <span className="inline-flex items-center gap-1">
                              Rate
                              <HelpTip text="Observed probe sample execution rate (samples per second)." />
                            </span>
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                        {filteredPairs.map((row) => {
                          const lossPct = row.lossRatio * 100
                          const lossTone =
                            lossPct >= 5 ? 'rose' : lossPct > 1 ? 'amber' : 'emerald'
                          const rttClass =
                            row.rttP95Ms === null
                              ? 'text-slate-500'
                              : row.rttP95Ms >= 100
                              ? 'text-rose-300 font-semibold'
                              : row.rttP95Ms >= 30
                              ? 'text-amber-300 font-semibold'
                              : row.rttP95Ms >= 5
                              ? 'text-cyan-300'
                              : 'text-emerald-300'

                          return (
                            <tr key={row.key} className="hover:bg-slate-800/35">
                              <td className="py-2 pr-3">
                                <Link
                                  to={`/fleet/${encodeURIComponent(row.agent)}`}
                                  className="text-slate-100 hover:text-cyan-300 hover:underline"
                                >
                                  {row.agent}
                                </Link>
                                <span className="mx-1.5 text-slate-500">→</span>
                                <span className="text-slate-300">{row.target}</span>
                              </td>
                              <td className="py-2 pr-3">
                                <Badge tone="slate">{row.probe}</Badge>
                              </td>
                              <td className="py-2 pr-3">
                                <div className="flex items-center gap-2">
                                  <div className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-800">
                                    <div
                                      className={`h-full rounded-full ${
                                        lossPct >= 5
                                          ? 'bg-rose-400'
                                          : lossPct > 1
                                          ? 'bg-amber-400'
                                          : 'bg-emerald-400'
                                      }`}
                                      style={{ width: `${Math.max(lossPct > 0 ? 4 : 0, Math.min(100, lossPct))}%` }}
                                    />
                                  </div>
                                  <Badge tone={lossTone}>{lossPct.toFixed(1)}%</Badge>
                                </div>
                              </td>
                              <td className={`py-2 pr-3 text-right tabular-nums ${rttClass}`}>
                                {row.rttP95Ms !== null ? `${row.rttP95Ms.toFixed(2)} ms` : '—'}
                              </td>
                              <td className="py-2 text-right tabular-nums text-slate-400">
                                {row.sampleRate !== null ? `${row.sampleRate.toFixed(1)}/s` : '—'}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </Card>

            {/* VictoriaLogs Structured Diagnostic Event Stream */}
            <Card className="xl:col-span-5">
              <CardHeader
                title="VictoriaLogs — Live Events & Diagnostics"
                subtitle={
                  telemetryQuery.data?.vl_configured
                    ? telemetryQuery.data.vl_endpoint
                    : 'Not connected — pass --vl-endpoint http://127.0.0.1:9428'
                }
                help="Newest-first stream of agent events (trigger fires, ICMP anomalies, path traces, PMTUD sweeps) and forwarded CP audit records. Click raw fields to inspect full JSON."
                action={
                  telemetryQuery.data?.vl_configured && (
                    <div className="relative w-44">
                      <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                      <Input
                        value={eventSearch}
                        onChange={(e) => setEventSearch(e.target.value)}
                        placeholder="Filter logs..."
                        className="pl-8"
                      />
                    </div>
                  )
                }
              />
              <div className="p-4 text-xs">
                {!telemetryQuery.data?.vl_configured ? (
                  <div className="rounded-lg border border-slate-800 bg-[#080c14] p-4 text-slate-400">
                    Pass{' '}
                    <code className="font-mono text-cyan-300">
                      --vl-endpoint http://127.0.0.1:9428
                    </code>{' '}
                    to correlate trigger fires, path traces, PMTUD sweeps, and audit events from
                    VictoriaLogs.
                  </div>
                ) : telemetryQuery.data.vl_error ? (
                  <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-rose-300">
                    {telemetryQuery.data.vl_error}
                  </div>
                ) : filteredEvents.length === 0 ? (
                  <div className="py-10 text-center text-slate-500">
                    Connected to VictoriaLogs — no matching events yet.
                  </div>
                ) : (
                  <div className="max-h-[520px] space-y-2 overflow-y-auto">
                    {filteredEvents.map((ev, idx) => {
                      const ts = String(ev._time || ev.time || '').replace('T', ' ').slice(0, 19)
                      const evType = String(ev.event || ev.type || ev.service || 'event')
                      const actor = String(ev.agent || ev.node || ev.principal || '')
                      const msg = String(ev._msg || ev.msg || ev.reason || ev.rpc || '')
                      const isAlert =
                        evType.includes('trigger') ||
                        evType.includes('anomaly') ||
                        evType.includes('deny') ||
                        evType.includes('fail') ||
                        evType.includes('error')
                      return (
                        <div
                          key={idx}
                          className={`rounded-lg border p-2.5 font-mono text-[11px] ${
                            isAlert
                              ? 'border-amber-500/35 bg-amber-500/5'
                              : 'border-slate-800 bg-[#080c14]'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1.5">
                            <div className="flex items-center gap-1.5">
                              <Badge tone={isAlert ? 'amber' : 'cyan'}>{evType}</Badge>
                              {actor && <span className="text-slate-200">{actor}</span>}
                            </div>
                            <span className="text-[10px] text-slate-500">{ts}</span>
                          </div>
                          {msg && <div className="mt-1 text-slate-300">{msg}</div>}
                          <details className="mt-1">
                            <summary className="cursor-pointer text-[10px] text-slate-500 hover:text-slate-300">
                              raw fields
                            </summary>
                            <pre className="mt-1 overflow-x-auto rounded bg-slate-950/80 p-2 text-[10px] text-slate-400">
                              {JSON.stringify(ev, null, 2)}
                            </pre>
                          </details>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </Card>
          </div>
        </div>
      )}
    </div>
  )
}
