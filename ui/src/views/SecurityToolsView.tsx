import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  Flame,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react'
import { api } from '../api/client'
import type { EgressExplainResponse } from '../api/types'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CodeBlock,
  CopyButton,
  Input,
  Label,
  Tooltip,
} from '../components/ui'

export function SecurityToolsView({
  canWrite,
  hasHostAdmin,
  onToast,
}: {
  canWrite: boolean
  hasHostAdmin: boolean
  onToast: (msg: string, tone?: 'emerald' | 'rose' | 'cyan') => void
}) {
  const qc = useQueryClient()
  const { tab: urlTab } = useParams<{ tab?: string }>()
  const tab: 'psks' | 'egress' | 'host_policy' =
    urlTab === 'egress' ? 'egress' : urlTab === 'host-policy' ? 'host_policy' : 'psks'

  // PSKs
  const psksQuery = useQuery({ queryKey: ['psks'], queryFn: api.listPSKs })
  const [rotReason, setRotReason] = useState('')
  const [emergReason, setEmergReason] = useState('')
  const [emergKeyID, setEmergKeyID] = useState<number | null>(null)

  const rotateMut = useMutation({
    mutationFn: () => api.rotatePSK(rotReason, psksQuery.data?.psk_generation),
    onSuccess: (res) => {
      setRotReason('')
      qc.invalidateQueries({ queryKey: ['psks'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast(
        `Rotated PSK -> new primary key #${res.new_primary.key_id} (${res.new_primary.fingerprint})`,
        'emerald'
      )
    },
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  const emergMut = useMutation({
    mutationFn: () => api.emergencyRevokePSK(emergKeyID || 0, emergReason),
    onSuccess: (res) => {
      setEmergReason('')
      setEmergKeyID(null)
      qc.invalidateQueries({ queryKey: ['psks'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast(
        `Emergency revoked! Sole active primary is now key #${res.replacement_primary.key_id}`,
        'cyan'
      )
    },
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  // Egress Explainer
  const [egressInput, setEgressInput] = useState(
    '1.1.1.1\n10.10.1.11\n169.254.169.254\n192.168.1.1\n::ffff:169.254.169.254\n64:ff9b::169.254.169.254'
  )
  const [egressRes, setEgressRes] = useState<EgressExplainResponse | null>(null)
  const explainMut = useMutation({
    mutationFn: () => {
      const addrs = egressInput
        .split(/[\n,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean)
      return api.explainEgress(addrs)
    },
    onSuccess: (res) => setEgressRes(res),
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  // Host Policy (served via ControlPlane.GetHostPolicy for operators & admins)
  const hpQuery = useQuery({
    queryKey: ['host-policy'],
    queryFn: api.getHostPolicy,
    enabled: tab === 'host_policy',
  })

  return (
    <div className="space-y-5">
      <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
        {(
          [
            ['psks', '/security/psks', 'Wire PSK Rotation', KeyRound],
            ['egress', '/security/egress', 'Egress Policy Explainer', Shield],
            ['host_policy', '/security/host-policy', 'Host Policy', ShieldCheck],
          ] as const
        ).map(([id, to, label, Icon]) => (
          <Link
            key={id}
            to={to}
            className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
              tab === id ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </Link>
        ))}
      </div>

      {/* PSK MANAGEMENT */}
      {tab === 'psks' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-7">
            <CardHeader
              title={`Active PSK Generations (psk_gen=${psksQuery.data?.psk_generation ?? 0})`}
              subtitle="Per-pair HKDF directional keys are derived from these AES-256-GCM wrapped roots"
              help="primary signs new outbound probe packets; secondary remains accepted during the overlap grace window so agents roll over with zero packet loss."
              icon={<KeyRound className="h-4 w-4" />}
            />
            <div className="space-y-3 p-5">
              {(psksQuery.data?.keys || []).map((k) => (
                <div
                  key={k.key_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#080c14] p-4"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-slate-100">
                        Key #{k.key_id}
                      </span>
                      <Badge
                        tone={
                          k.state === 'active' || k.state === 'primary'
                            ? 'emerald'
                            : k.state === 'pending'
                            ? 'cyan'
                            : k.state === 'revoked' || k.state === 'expired'
                            ? 'rose'
                            : 'amber'
                        }
                      >
                        {k.state}
                      </Badge>
                      <Badge tone="slate">created gen {k.created_generation}</Badge>
                    </div>
                    <div className="mt-1.5 flex items-center gap-2 font-mono text-xs text-cyan-300">
                      <span>{k.fingerprint}</span>
                      <CopyButton text={k.fingerprint} label="" />
                    </div>
                  </div>
                  <Tooltip
                    content={
                      canWrite
                        ? 'Immediately purge all prior PSK generations with ZERO grace overlap (incident response for suspected key compromise)'
                        : 'Admin role required for PSK revocation'
                    }
                  >
                    <Button
                      size="sm"
                      variant="danger"
                      disabled={!canWrite}
                      onClick={() => setEmergKeyID(k.key_id)}
                    >
                      <Flame className="h-3.5 w-3.5" /> Emergency Revoke
                    </Button>
                  </Tooltip>
                </div>
              ))}
            </div>
          </Card>

          <div className="space-y-5 lg:col-span-5">
            <Card>
              <CardHeader
                title="Zero-Downtime PSK Rotation"
                subtitle="Promotes a fresh primary key & demotes prior primary to secondary grace window"
                help="Generates a fresh 256-bit root key encrypted under master.key, promotes it to primary, and retains the previous key as secondary during overlap_window."
                icon={<RefreshCw className="h-4 w-4" />}
              />
              <div className="space-y-3 p-5">
                <div>
                  <Label hint="required for audit log">Audit Reason</Label>
                  <Input
                    value={rotReason}
                    onChange={(e) => setRotReason(e.target.value)}
                    placeholder="e.g. quarterly key rotation"
                  />
                </div>
                <Button
                  variant="primary"
                  className="w-full"
                  disabled={!canWrite || !rotReason.trim() || rotateMut.isPending}
                  onClick={() => rotateMut.mutate()}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${rotateMut.isPending ? 'animate-spin' : ''}`} />
                  {rotateMut.isPending ? 'Rotating...' : 'Rotate Primary PSK'}
                </Button>
              </div>
            </Card>

            {emergKeyID !== null && (
              <Card className="border-rose-500/40">
                <CardHeader
                  title={`Emergency Revoke Key #${emergKeyID}`}
                  subtitle="Purges ALL prior PSK generations immediately with ZERO grace overlap"
                  icon={<ShieldAlert className="h-4 w-4 text-rose-400" />}
                />
                <div className="space-y-3 p-5">
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                    In-flight packets signed by old keys will drop immediately until agents pull
                    the new bundle.
                  </div>
                  <div>
                    <Label hint="required">Incident / Audit Reason</Label>
                    <Input
                      value={emergReason}
                      onChange={(e) => setEmergReason(e.target.value)}
                      placeholder="e.g. INC-402 suspected key compromise"
                    />
                  </div>
                  <div className="flex gap-2">
                    <Button variant="secondary" onClick={() => setEmergKeyID(null)}>
                      Cancel
                    </Button>
                    <Button
                      variant="danger"
                      className="flex-1"
                      disabled={!emergReason.trim() || emergMut.isPending}
                      onClick={() => emergMut.mutate()}
                    >
                      Confirm Emergency Purge &amp; Rotate
                    </Button>
                  </div>
                </div>
              </Card>
            )}
          </div>
        </div>
      )}

      {/* EGRESS EXPLAINER */}
      {tab === 'egress' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-5">
            <CardHeader
              title="Test Target Addresses"
              subtitle="Evaluates IPv4, IPv6, IPv4-mapped (::ffff:) & NAT64 (64:ff9b::) across all 4 layers"
              help="Tests how the CP’s active egress policy classifies any IPv4/IPv6 address, including unwrapping IPv4-mapped and NAT64 addresses to block SSRF bypasses."
              icon={<Shield className="h-4 w-4" />}
            />
            <div className="space-y-3 p-5">
              <div>
                <Label hint="one per line (max 32)">IP Addresses to Evaluate</Label>
                <textarea
                  value={egressInput}
                  onChange={(e) => setEgressInput(e.target.value)}
                  rows={8}
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-700/90 bg-[#060a12] p-3 font-mono text-xs text-cyan-200 outline-none focus:border-cyan-500/70"
                />
              </div>
              <Button
                variant="primary"
                className="w-full"
                disabled={explainMut.isPending}
                onClick={() => explainMut.mutate()}
              >
                <Shield className="h-3.5 w-3.5" />
                {explainMut.isPending ? 'Evaluating...' : 'Evaluate Against Live CP Policy'}
              </Button>
            </div>
          </Card>

          <div className="space-y-5 lg:col-span-7">
            <Card>
              <CardHeader title="Evaluation Decisions" subtitle="Layer 1 Default-Deny → Layer 2 Explicit Deny → Layer 3 Allow → Layer 4 Implicit Drop" />
              <div className="p-4">
                {egressRes ? (
                  <div className="space-y-2">
                    {egressRes.results.map((r) => {
                      const d = r.decision
                      const allowed = !!d?.allowed
                      return (
                        <div
                          key={r.address}
                          className={`rounded-lg border p-3 text-xs ${
                            allowed
                              ? 'border-emerald-500/30 bg-emerald-500/5'
                              : 'border-rose-500/30 bg-rose-500/5'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 font-mono">
                              {allowed ? (
                                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                              ) : (
                                <XCircle className="h-4 w-4 text-rose-400" />
                              )}
                              <span className="font-semibold text-slate-100">{r.address}</span>
                              {d?.embedded_ipv4 && (
                                <Badge tone="amber">embedded IPv4: {d.embedded_ipv4}</Badge>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5">
                              {d && <Badge tone="slate">Layer {d.layer}</Badge>}
                              {d?.rule && (
                                <Badge tone={allowed ? 'emerald' : 'rose'}>{d.rule}</Badge>
                              )}
                            </div>
                          </div>
                          <div className="mt-1.5 font-mono text-[11px] text-slate-400">
                            {r.error || d?.reason}
                            {d?.matched_prefix ? ` (prefix ${d.matched_prefix})` : ''}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                ) : (
                  <div className="py-10 text-center text-xs text-slate-500">
                    Click <strong className="text-slate-300">Evaluate</strong> to trace how the CP
                    classifies each address (including NAT64 &amp; IPv4-mapped IPv6 bypass checks).
                  </div>
                )}
              </div>
            </Card>

            {egressRes?.builtin_deny_sets && (
              <Card>
                <CardHeader
                  title="Built-In Default-Deny Sets (Layer 1)"
                  subtitle="Denied unless explicitly exempted in egress_denylist_exclude"
                />
                <div className="grid grid-cols-1 gap-2 p-4 sm:grid-cols-2">
                  {Object.entries(egressRes.builtin_deny_sets)
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([name, cidrs]) => (
                      <div
                        key={name}
                        className="rounded-lg border border-slate-800 bg-[#080c14] p-2.5 text-xs"
                      >
                        <div className="font-mono font-semibold text-amber-300">{name}</div>
                        <div className="mt-1 font-mono text-[10px] leading-relaxed text-slate-400">
                          {cidrs.join(', ')}
                        </div>
                      </div>
                    ))}
                </div>
              </Card>
            )}
          </div>
        </div>
      )}

      {/* HOST POLICY */}
      {tab === 'host_policy' && (
        <Card>
          <CardHeader
            title="Host Policy (Mesh-Wide Security Policy)"
            subtitle={
              hpQuery.data
                ? `serial=${hpQuery.data.serial} · sha256=${hpQuery.data.sha256.slice(0, 16)}…`
                : 'Controls principal SAN templates, writer cert lifetime caps, Layer-0 egress bounds, ceilings, and revocations'
            }
            help="HostPolicy is mutated via HostAdmin and replicated via Raft to enforce SAN-to-role bindings, writer_cert_max_lifetime, Layer-0 egress relaxable/ceiling bounds, safety ceilings, and certificate revocations."
            icon={<ShieldCheck className="h-4 w-4" />}
            action={hpQuery.data && <CopyButton text={hpQuery.data.yaml} label="Copy YAML" />}
          />
          <div className="p-5">
            {hpQuery.isLoading ? (
              <div className="h-48 animate-pulse rounded-lg bg-slate-900" />
            ) : hpQuery.isError ? (
              <div className="flex items-center gap-2 text-xs text-amber-300">
                <AlertTriangle className="h-4 w-4" />
                {(hpQuery.error as Error)?.message || 'Failed to load HostPolicy.'}
              </div>
            ) : hpQuery.data ? (
              <div className="space-y-4">
                {hpQuery.data.policy && (
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {(
                      [
                        ['Admins (read/write)', hpQuery.data.policy.Principals?.Admins, 'rose'],
                        ['Operators (read-only UI / CLI)', hpQuery.data.policy.Principals?.Operators, 'emerald'],
                        ['Inventory Syncers', hpQuery.data.policy.Principals?.Inventory, 'cyan'],
                        ['Agents', hpQuery.data.policy.Principals?.Agents, 'indigo'],
                      ] as const
                    ).map(([label, list, tone]) => (
                      <div
                        key={label}
                        className="rounded-lg border border-slate-800 bg-[#080c14] p-3 text-xs"
                      >
                        <div className="mb-1.5 flex items-center justify-between">
                          <span className="font-medium text-slate-300">{label}</span>
                          <Badge tone={tone}>{(list ?? []).length}</Badge>
                        </div>
                        <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                          {(list ?? []).length > 0 ? (
                            (list ?? []).map((t) => (
                              <span
                                key={t}
                                className="rounded bg-slate-900 px-2 py-0.5 text-slate-200"
                              >
                                {t}
                              </span>
                            ))
                          ) : (
                            <span className="text-slate-500">none configured</span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
                <CodeBlock code={hpQuery.data.yaml} maxHeight="500px" />
              </div>
            ) : (
              <div className="text-xs text-rose-300">Failed to load HostPolicy.</div>
            )}
          </div>
        </Card>
      )}
    </div>
  )
}
