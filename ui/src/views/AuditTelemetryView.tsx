import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  CheckCircle2,
  FileSearch,
  RefreshCw,
  ScrollText,
  XCircle,
} from 'lucide-react'
import { api } from '../api/client'
import { Badge, Button, Card, CardHeader, Input } from '../components/ui'

export function AuditTelemetryView({ mode }: { mode: 'audit' | 'telemetry' }) {
  const [searchParams, setSearchParams] = useSearchParams()
  const rpcFilter = searchParams.get('rpc') || ''
  const principalFilter = searchParams.get('principal') || ''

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
    refetchInterval: 10000,
  })

  return (
    <div className="space-y-5">
      <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
        <Link
          to="/audit"
          className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
            mode === 'audit' ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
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

      {mode === 'audit' ? (
        <Card>
          <CardHeader
            title="Immutable Control Plane Audit Log"
            subtitle="Group-committed hash-chained JSONL records with mutation_seq and request hashes"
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
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <Card>
            <CardHeader
              title="VictoriaMetrics — Live Pair Loss & p95 RTT"
              subtitle={
                telemetryQuery.data?.vm_configured
                  ? telemetryQuery.data.vm_endpoint
                  : 'Not connected — pass --vm-endpoint http://127.0.0.1:8428'
              }
            />
            <div className="p-5 text-xs">
              {!telemetryQuery.data?.vm_configured ? (
                <div className="rounded-lg border border-slate-800 bg-[#080c14] p-4 text-slate-400">
                  Start the local monitoring stack with{' '}
                  <code className="font-mono text-cyan-300">
                    docker compose -f deploy/compose/monitoring-stack.yml up -d
                  </code>{' '}
                  and pass{' '}
                  <code className="font-mono text-cyan-300">
                    --vm-endpoint http://127.0.0.1:8428
                  </code>{' '}
                  to stream live pair loss and RTT matrices here.
                </div>
              ) : telemetryQuery.data.vm_error ? (
                <div className="text-rose-300">{telemetryQuery.data.vm_error}</div>
              ) : (
                <div className="space-y-2">
                  {(telemetryQuery.data.loss_matrix?.data?.result || []).map((row, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080c14] px-3 py-2 font-mono"
                    >
                      <span>
                        {row.metric.agent} → {row.metric.target} ({row.metric.probe})
                      </span>
                      <Badge tone={Number(row.value[1]) > 0.01 ? 'rose' : 'emerald'}>
                        loss {(Number(row.value[1]) * 100).toFixed(2)}%
                      </Badge>
                    </div>
                  ))}
                  {!(telemetryQuery.data.loss_matrix?.data?.result || []).length && (
                    <div className="py-6 text-center text-slate-500">
                      Connected to VictoriaMetrics — no probe series ingested yet.
                    </div>
                  )}
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader
              title="VictoriaLogs — Diagnostic Events"
              subtitle={
                telemetryQuery.data?.vl_configured
                  ? telemetryQuery.data.vl_endpoint
                  : 'Not connected — pass --vl-endpoint http://127.0.0.1:9428'
              }
            />
            <div className="p-5 text-xs">
              {!telemetryQuery.data?.vl_configured ? (
                <div className="rounded-lg border border-slate-800 bg-[#080c14] p-4 text-slate-400">
                  Pass{' '}
                  <code className="font-mono text-cyan-300">
                    --vl-endpoint http://127.0.0.1:9428
                  </code>{' '}
                  to correlate trigger chains, path traces, and PMTUD sweeps from VictoriaLogs.
                </div>
              ) : telemetryQuery.data.vl_error ? (
                <div className="text-rose-300">{telemetryQuery.data.vl_error}</div>
              ) : (
                <div className="max-h-96 space-y-2 overflow-y-auto font-mono text-[11px]">
                  {(telemetryQuery.data.recent_events || []).map((ev, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg border border-slate-800 bg-[#080c14] p-2.5 text-slate-300"
                    >
                      {JSON.stringify(ev)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>
        </div>
      )}
    </div>
  )
}
