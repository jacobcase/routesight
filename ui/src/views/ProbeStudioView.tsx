import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Layers,
  Plus,
  Radio,
  Rocket,
  RotateCcw,
  Trash2,
  Zap,
} from 'lucide-react'
import { api } from '../api/client'
import type {
  DiffMeshResponse,
  ListenerDTO,
  MeshDTO,
  ProbeDTO,
  ProbeType,
  TestSetDTO,
  TriggerDTO,
  ValidateMeshResponse,
} from '../api/types'
import { TriggerConditionBuilder } from '../components/TriggerConditionBuilder'
import { TriggerDAG } from '../components/TriggerDAG'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  HelpTip,
  Input,
  Label,
  PROBE_TYPE_META,
  Select,
  SlideOver,
  UnifiedDiffView,
} from '../components/ui'

function defaultProbeForType(type: ProbeType, listeners: Record<string, ListenerDTO>): ProbeDTO {
  const udpL = Object.entries(listeners).find(([, l]) => l.protocol === 'udp')
  const tcpL = Object.entries(listeners).find(([, l]) => l.protocol === 'tcp')
  switch (type) {
    case 'icmp':
      return { type: 'icmp', interval: '1s', timeout: '500ms', payload_bytes: 56 }
    case 'udp_twoway':
      return {
        type: 'udp_twoway',
        interval: '1s',
        timeout: '500ms',
        auth: udpL ? udpL[1].auth : 'hmac',
        listener_ref: udpL ? udpL[0] : '',
        port: udpL ? undefined : 19400,
        burst_size: 1,
      }
    case 'tcp':
      return {
        type: 'tcp',
        interval: '2s',
        timeout: '1s',
        app_ping: true,
        auth: tcpL ? tcpL[1].auth : 'hmac',
        listener_ref: tcpL ? tcpL[0] : '',
        port: tcpL ? undefined : 19401,
      }
    case 'path':
      return {
        type: 'path',
        interval: '30s',
        timeout: '2s',
        max_hops: 24,
        path_protocol: 'udp',
        on_demand_only: true,
      }
    case 'pmtud':
      return {
        type: 'pmtud',
        interval: '60s',
        timeout: '2s',
        min_mtu: 1280,
        max_mtu: 1500,
        on_demand_only: true,
      }
  }
}

function emptyMesh(): MeshDTO {
  return {
    kind: 'MeshConfig',
    schema_version: 1,
    egress_policy: { allow: ['@all'] },
    probes: {},
    triggers: {},
    listeners: {},
    test_sets: {},
    target_groups: {},
    address_sets: {},
  }
}

export function ProbeStudioView({
  canWrite,
  onToast,
}: {
  canWrite: boolean
  onToast: (msg: string, tone?: 'emerald' | 'rose' | 'cyan') => void
}) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { section: urlSection, itemName: urlItemName } = useParams<{
    section?: string
    itemName?: string
  }>()

  const subTab: 'probes' | 'triggers' | 'test_sets' | 'listeners' =
    urlSection === 'triggers'
      ? 'triggers'
      : urlSection === 'test-sets'
      ? 'test_sets'
      : urlSection === 'listeners'
      ? 'listeners'
      : 'probes'

  const sectionSlug = (s: typeof subTab) => (s === 'test_sets' ? 'test-sets' : s)

  const { data, isLoading, error } = useQuery({
    queryKey: ['mesh'],
    queryFn: api.getMesh,
  })
  const agentsQuery = useQuery({
    queryKey: ['agents'],
    queryFn: api.getAgents,
  })

  const [draft, setDraft] = useState<MeshDTO | null>(null)
  const [dirty, setDirty] = useState(false)

  const [selectedProbe, setSelectedProbe] = useState<string | null>(null)
  const [selectedTrigger, setSelectedTrigger] = useState<string | null>(null)
  const [selectedTestSet, setSelectedTestSet] = useState<string | null>(null)
  const [selectedListener, setSelectedListener] = useState<string | null>(null)

  const [newName, setNewName] = useState('')
  const [validation, setValidation] = useState<ValidateMeshResponse | null>(null)
  const [diffDrawer, setDiffDrawer] = useState<DiffMeshResponse | null>(null)

  // Sync URL itemName into local selected state so Back/Forward & deep links work seamlessly.
  useEffect(() => {
    if (!urlItemName) return
    if (subTab === 'probes') setSelectedProbe(urlItemName)
    else if (subTab === 'triggers') setSelectedTrigger(urlItemName)
    else if (subTab === 'test_sets') setSelectedTestSet(urlItemName)
    else if (subTab === 'listeners') setSelectedListener(urlItemName)
  }, [subTab, urlItemName])

  const selectItem = (sec: typeof subTab, name: string | null) => {
    if (sec === 'probes') setSelectedProbe(name)
    else if (sec === 'triggers') setSelectedTrigger(name)
    else if (sec === 'test_sets') setSelectedTestSet(name)
    else if (sec === 'listeners') setSelectedListener(name)
    const slug = sectionSlug(sec)
    navigate(name ? `/studio/${slug}/${encodeURIComponent(name)}` : `/studio/${slug}`)
  }

  // Hydrate draft from live CP mesh when not dirty.
  useEffect(() => {
    if (!data || dirty) return
    if (data.mesh) {
      const cloned: MeshDTO = structuredClone(data.mesh)
      cloned.probes ||= {}
      cloned.triggers ||= {}
      cloned.listeners ||= {}
      cloned.test_sets ||= {}
      cloned.target_groups ||= {}
      cloned.address_sets ||= {}
      setDraft(cloned)
      setSelectedProbe((prev) => prev ?? (Object.keys(cloned.probes || {}).sort()[0] || null))
      setSelectedTrigger((prev) => prev ?? (Object.keys(cloned.triggers || {}).sort()[0] || null))
      setSelectedTestSet((prev) => prev ?? (Object.keys(cloned.test_sets || {}).sort()[0] || null))
      setSelectedListener((prev) => prev ?? (Object.keys(cloned.listeners || {}).sort()[0] || null))
    } else {
      setDraft((prev) => prev ?? emptyMesh())
    }
  }, [data, dirty])

  // Debounced live CP validation whenever draft changes.
  useEffect(() => {
    if (!draft) return
    let cancelled = false
    const t = setTimeout(async () => {
      try {
        const res = await api.validateMesh({ mesh: draft })
        if (!cancelled) setValidation(res)
      } catch {
        // Ignore transient errors while editing
      }
    }, 300)
    return () => {
      cancelled = true
      clearTimeout(t)
    }
  }, [draft])

  const diffMut = useMutation({
    mutationFn: () => api.diffMesh({ mesh: draft! }),
    onSuccess: (res) => setDiffDrawer(res),
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  const applyMut = useMutation({
    mutationFn: () =>
      api.applyMesh({
        mesh: draft!,
        expected_generation: data?.generation,
      }),
    onSuccess: (res) => {
      setDirty(false)
      setDiffDrawer(null)
      qc.invalidateQueries({ queryKey: ['mesh'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast(
        `Applied mesh gen ${res.receipt?.generation ?? '?'} (seq #${res.receipt?.mutation_seq ?? '?'}, ${res.affected_agents} agents updated)`,
        'emerald'
      )
    },
    onError: (e) => onToast(`Apply failed: ${(e as Error).message}`, 'rose'),
  })

  const mutateDraft = (fn: (m: MeshDTO) => void) => {
    if (!draft) return
    const next = structuredClone(draft)
    fn(next)
    setDraft(next)
    setDirty(true)
  }

  const allAgentIDs = useMemo(
    () => (agentsQuery.data?.agents || []).map((a) => a.agent_id).sort(),
    [agentsQuery.data]
  )

  const allAgentLabels = useMemo(() => {
    const map: Record<string, Set<string>> = {}
    for (const a of agentsQuery.data?.agents || []) {
      for (const [k, v] of Object.entries(a.labels || {})) {
        if (!map[k]) map[k] = new Set()
        map[k].add(v)
      }
    }
    return map
  }, [agentsQuery.data])

  if (isLoading || !draft) {
    return <div className="h-96 animate-pulse rounded-xl border border-slate-800 bg-[#0d1320]" />
  }
  if (error) {
    return (
      <Card className="p-6 text-xs text-rose-300">
        Failed to load mesh config: {(error as Error).message}
      </Card>
    )
  }

  const probes = draft.probes || {}
  const triggers = draft.triggers || {}
  const listeners = draft.listeners || {}
  const testSets = draft.test_sets || {}
  const probeNames = Object.keys(probes).sort()
  const triggerNames = Object.keys(triggers).sort()
  const listenerNames = Object.keys(listeners).sort()
  const testSetNames = Object.keys(testSets).sort()

  const activeProbe = selectedProbe ? probes[selectedProbe] : undefined
  const activeTrigger = selectedTrigger ? triggers[selectedTrigger] : undefined
  const activeTestSet = selectedTestSet ? testSets[selectedTestSet] : undefined
  const activeListener = selectedListener ? listeners[selectedListener] : undefined

  const addProbe = () => {
    const name = newName.trim() || `probe_${probeNames.length + 1}`
    if (probes[name]) return
    mutateDraft((m) => {
      m.probes![name] = defaultProbeForType('icmp', listeners)
    })
    selectItem('probes', name)
    setNewName('')
  }

  const addTrigger = () => {
    if (probeNames.length < 2) {
      onToast('Create at least 2 probes before adding a trigger', 'rose')
      return
    }
    const name = newName.trim() || `trigger_${triggerNames.length + 1}`
    if (triggers[name]) return
    const src = probeNames.find((n) => !probes[n].on_demand_only) || probeNames[0]
    const dst = probeNames.find((n) => n !== src && probes[n].on_demand_only) || probeNames.find((n) => n !== src)!
    mutateDraft((m) => {
      m.triggers![name] = {
        source_probe: src,
        target_probe: dst,
        condition: 'loss_rate("1m") > 0.05 && sample_count("1m") >= 10',
        cooldown: '60s',
        max_per_hour: 12,
        pin_dst_addr: true,
      }
    })
    selectItem('triggers', name)
    setNewName('')
  }

  const addTestSet = () => {
    const name = newName.trim() || `test_set_${testSetNames.length + 1}`
    if (testSets[name]) return
    mutateDraft((m) => {
      m.test_sets![name] = {
        source_selector: {},
        target_selector: {},
        probes: probeNames.slice(0, 1),
        triggers: [],
      }
    })
    selectItem('test_sets', name)
    setNewName('')
  }

  const addListener = () => {
    const name = newName.trim() || `listener_${listenerNames.length + 1}`
    if (listeners[name]) return
    mutateDraft((m) => {
      m.listeners![name] = {
        protocol: 'udp',
        bind: '0.0.0.0',
        port: 19402,
        auth: 'hmac',
        agent_selector: {},
      }
    })
    selectItem('listeners', name)
    setNewName('')
  }

  return (
    <div className="space-y-5">
      {/* Sticky Validation + Direct Apply Bar */}
      <div className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#0c1322]/95 px-4 py-3 shadow-lg backdrop-blur">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div className="flex items-center gap-2">
            <Zap className="h-4 w-4 text-cyan-400" />
            <span className="font-semibold text-slate-100">Probe &amp; Trigger Studio</span>
          </div>
          <Badge tone={dirty ? 'amber' : 'slate'}>
            {dirty ? 'unsaved draft' : `synced gen ${data?.generation ?? 0}`}
          </Badge>
          {validation ? (
            validation.valid ? (
              <div className="flex items-center gap-2 text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>
                  CP Valid · {validation.agent_count ?? 0} agents · {validation.total_instances ?? 0}{' '}
                  instances · {(validation.plan?.total_est_pps ?? 0).toFixed(1)} PPS
                </span>
              </div>
            ) : (
              <div className="flex items-center gap-1.5 text-rose-400">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span className="max-w-md truncate font-mono text-[11px]">
                  {validation.errors?.[0] || 'Validation failed'}
                </span>
              </div>
            )
          ) : null}
        </div>

        <div className="flex items-center gap-2">
          {dirty && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setDirty(false)
                setDiffDrawer(null)
              }}
            >
              <RotateCcw className="h-3.5 w-3.5" /> Discard
            </Button>
          )}
          <Button
            size="sm"
            variant="secondary"
            disabled={!dirty || diffMut.isPending}
            onClick={() => diffMut.mutate()}
          >
            Preview Diff
          </Button>
          <Button
            size="sm"
            variant="primary"
            disabled={!canWrite || !dirty || validation?.valid === false || diffMut.isPending}
            onClick={() => diffMut.mutate()}
          >
            <Rocket className="h-3.5 w-3.5" />
            Review &amp; Apply to CP
          </Button>
        </div>
      </div>

      {/* Interactive Trigger & Probe DAG Visualization */}
      <Card>
        <CardHeader
          title="Live Probe & Trigger DAG"
          subtitle="Click any probe node or trigger edge to inspect and edit · Cycles and chain depth > 4 are rejected live by the CP"
          icon={<GitBranch className="h-4 w-4" />}
          action={
            <div className="flex items-center gap-2 text-[11px] text-slate-400">
              <Badge tone="cyan">{probeNames.length} probes</Badge>
              <Badge tone="amber">{triggerNames.length} triggers</Badge>
              <Badge tone="indigo">{testSetNames.length} test sets</Badge>
            </div>
          }
        />
        <div className="p-4">
          <TriggerDAG
            probes={probes}
            triggers={triggers}
            selectedProbe={subTab === 'probes' ? selectedProbe : null}
            selectedTrigger={subTab === 'triggers' ? selectedTrigger : null}
            onSelectProbe={(name) => selectItem('probes', name)}
            onSelectTrigger={(name) => selectItem('triggers', name)}
          />
        </div>
      </Card>

      {/* Studio Tabs */}
      <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
        {(
          [
            ['probes', '/studio/probes', `Probes (${probeNames.length})`, Zap],
            ['triggers', '/studio/triggers', `Triggers (${triggerNames.length})`, GitBranch],
            ['test_sets', '/studio/test-sets', `Test Sets (${testSetNames.length})`, Layers],
            ['listeners', '/studio/listeners', `Listeners (${listenerNames.length})`, Radio],
          ] as const
        ).map(([id, to, label, Icon]) => (
          <Link
            key={id}
            to={to}
            className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors ${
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

      {/* PROBES BUILDER */}
      {subTab === 'probes' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-4">
            <CardHeader
              title="Probe Templates"
              subtitle="Reusable measurement definitions"
              help="Define protocol parameters once, then attach probes to one or more Test Sets (or mark them On-Demand so they run only when fired by a Trigger)."
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="flex gap-2">
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="new_probe_name"
                  className="font-mono"
                  onKeyDown={(e) => e.key === 'Enter' && addProbe()}
                />
                <Button size="sm" variant="primary" onClick={addProbe}>
                  <Plus className="h-3.5 w-3.5" /> Add
                </Button>
              </div>
            </div>
            <div className="divide-y divide-slate-800/60 p-2">
              {probeNames.map((name) => {
                const p = probes[name]
                const meta = PROBE_TYPE_META[p.type]
                const isSel = selectedProbe === name
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => selectItem('probes', name)}
                    className={`flex w-full cursor-pointer items-center justify-between rounded-lg px-3 py-2.5 text-left transition-colors ${
                      isSel ? 'bg-cyan-500/15 text-cyan-100' : 'text-slate-300 hover:bg-slate-800/40'
                    }`}
                  >
                    <div>
                      <div className="font-mono text-xs font-semibold">{name}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {p.on_demand_only ? 'on-demand trigger target' : `every ${p.interval} · to ${p.timeout}`}
                      </div>
                    </div>
                    <Badge tone={meta?.tone || 'slate'}>{meta?.short || p.type}</Badge>
                  </button>
                )
              })}
            </div>
          </Card>

          <Card className="lg:col-span-8">
            {selectedProbe && activeProbe ? (
              <>
                <CardHeader
                  title={`Probe: ${selectedProbe}`}
                  subtitle={PROBE_TYPE_META[activeProbe.type]?.desc}
                  action={
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        mutateDraft((m) => {
                          delete m.probes![selectedProbe]
                          // Clean up references in test_sets
                          for (const ts of Object.values(m.test_sets || {})) {
                            ts.probes = (ts.probes || []).filter((x) => x !== selectedProbe)
                          }
                        })
                        setSelectedProbe(probeNames.find((x) => x !== selectedProbe) || null)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Delete
                    </Button>
                  }
                />
                <div className="space-y-5 p-5">
                  {/* Probe Type Picker Cards */}
                  <div>
                    <Label help="Determines wire protocol and metrics collected: ICMP (echo RTT/loss), UDP Two-Way (authenticated OWD/IPDV/directional loss), TCP (handshake/TLS/app-ping), Path (traceroute), or PMTUD (MTU binary search).">
                      Probe Protocol Type
                    </Label>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
                      {(['icmp', 'udp_twoway', 'tcp', 'path', 'pmtud'] as ProbeType[]).map((t) => {
                        const meta = PROBE_TYPE_META[t]
                        const active = activeProbe.type === t
                        return (
                          <button
                            key={t}
                            type="button"
                            onClick={() => {
                              mutateDraft((m) => {
                                m.probes![selectedProbe] = defaultProbeForType(t, listeners)
                              })
                            }}
                            className={`cursor-pointer rounded-lg border p-2.5 text-left transition-all ${
                              active
                                ? 'border-cyan-400/70 bg-cyan-500/15 text-cyan-100'
                                : 'border-slate-800 bg-[#080c14] text-slate-400 hover:border-slate-700 hover:text-slate-200'
                            }`}
                          >
                            <div className="font-mono text-xs font-bold">{meta.short}</div>
                            <div className="mt-0.5 text-[10px] leading-tight opacity-80">
                              {meta.label}
                            </div>
                          </button>
                        )
                      })}
                    </div>
                  </div>

                  {/* Core Schedule Fields */}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                    <div>
                      <Label hint=">= 100ms" help="Time between consecutive probe ticks (e.g. 1s, 500ms). Shorter intervals increase per-agent PPS budget usage.">
                        Interval
                      </Label>
                      <Input
                        value={activeProbe.interval || ''}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.probes![selectedProbe].interval = e.target.value
                          })
                        }
                        placeholder="1s"
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label hint=">= 50ms, <= 4x interval" help="How long to wait for a reply before counting the packet as lost. Replies arriving later count as late drops.">
                        Timeout
                      </Label>
                      <Input
                        value={activeProbe.timeout || ''}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.probes![selectedProbe].timeout = e.target.value
                          })
                        }
                        placeholder="500ms"
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label hint="0..63" help="IP DSCP traffic class (0–63) to measure a specific QoS queue. Values other than 0 must be allowed in HostPolicy ceilings.dscp.">
                        DSCP
                      </Label>
                      <Input
                        type="number"
                        min={0}
                        max={63}
                        value={activeProbe.dscp ?? 0}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.probes![selectedProbe].dscp = Number(e.target.value) || 0
                          })
                        }
                        className="font-mono"
                      />
                    </div>
                  </div>

                  {/* On-demand toggle */}
                  <label className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-800 bg-[#080c14] px-3.5 py-2.5 text-xs">
                    <div>
                      <div className="font-medium text-slate-200">On-Demand Trigger Target Only</div>
                      <div className="text-[11px] text-slate-500">
                        Skip periodic scheduling; only fire when invoked by a reactive cross-probe
                        trigger.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={!!activeProbe.on_demand_only}
                      onChange={(e) =>
                        mutateDraft((m) => {
                          m.probes![selectedProbe].on_demand_only = e.target.checked
                            ? true
                            : undefined
                        })
                      }
                      className="h-4 w-4 accent-cyan-400"
                    />
                  </label>

                  {/* Contextual Type-Specific Fields */}
                  {activeProbe.type === 'icmp' && (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-3">
                      <div>
                        <Label hint="0..1400 B" help="ICMP echo payload size in bytes (excluding IP/ICMP headers). Combine with Don’t Fragment to detect MTU issues.">
                          Payload Bytes
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={1400}
                          value={activeProbe.payload_bytes ?? 56}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].payload_bytes = Number(e.target.value) || 0
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                      <label className="flex cursor-pointer items-center gap-2 pt-5 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={!!activeProbe.dont_fragment}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].dont_fragment = e.target.checked
                                ? true
                                : undefined
                            })
                          }
                          className="accent-cyan-400"
                        />
                        Set Don&apos;t Fragment (DF)
                      </label>
                      <label className="flex cursor-pointer items-center gap-2 pt-5 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={!!activeProbe.log_icmp_anomaly_events}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].log_icmp_anomaly_events = e.target.checked
                                ? true
                                : undefined
                            })
                          }
                          className="accent-cyan-400"
                        />
                        Log ICMP Anomaly Events
                      </label>
                    </div>
                  )}

                  {activeProbe.type === 'udp_twoway' && (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-2">
                      <div>
                        <Label help="hmac uses per-pair HKDF-SHA256 keys (enabling directional loss & replay protection); none disables wire MACs and requires explicit listener ACLs.">
                          Wire Authentication
                        </Label>
                        <Select
                          value={activeProbe.auth || 'hmac'}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].auth = e.target.value as 'hmac' | 'none'
                            })
                          }
                        >
                          <option value="hmac">hmac (HKDF per-pair HMAC-SHA256)</option>
                          <option value="none">none (unauthenticated, ACL required)</option>
                        </Select>
                      </div>
                      <div>
                        <Label help="Name of a UDP listener defined in the Listeners tab. Agents resolve each target’s advertised port for this listener automatically.">
                          Target UDP Listener Ref
                        </Label>
                        <Select
                          value={activeProbe.listener_ref || ''}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].listener_ref = e.target.value
                              if (e.target.value && listeners[e.target.value]) {
                                m.probes![selectedProbe].auth = listeners[e.target.value].auth
                              }
                            })
                          }
                        >
                          <option value="">(explicit port)</option>
                          {listenerNames
                            .filter((l) => listeners[l].protocol === 'udp')
                            .map((l) => (
                              <option key={l} value={l}>
                                {l} (:{listeners[l].port}, {listeners[l].auth})
                              </option>
                            ))}
                        </Select>
                      </div>
                      <div>
                        <Label hint="0..64 packets" help="Number of back-to-back UDP probe packets sent per tick to measure micro-burst loss and IPDV jitter.">
                          Burst Size
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={64}
                          value={activeProbe.burst_size ?? 1}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].burst_size = Number(e.target.value) || 0
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                      <div>
                        <Label hint="e.g. 25ms" help="Delay between consecutive packets inside a single UDP burst.">
                          Burst Spacing
                        </Label>
                        <Input
                          value={activeProbe.burst_spacing || ''}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].burst_spacing = e.target.value
                            })
                          }
                          placeholder="25ms"
                          className="font-mono"
                        />
                      </div>
                      {!activeProbe.listener_ref && (
                        <div>
                          <Label help="Explicit target UDP port used when no Listener Ref is selected.">
                            Explicit Target Port
                          </Label>
                          <Input
                            type="number"
                            min={1}
                            max={65535}
                            value={activeProbe.port ?? 19400}
                            onChange={(e) =>
                              mutateDraft((m) => {
                                m.probes![selectedProbe].port = Number(e.target.value) || 0
                              })
                            }
                            className="font-mono"
                          />
                        </div>
                      )}
                      <div>
                        <Label
                          hint={activeProbe.auth === 'none' ? '0 or 46..1472 B' : '0 or 62..1472 B'}
                          help="Total UDP payload size in bytes (46 B header + zero-padding + 16 B HMAC tag when auth=hmac, up to 1472 B). Set 0 for minimum size, or e.g. 1400 B for size-bucketed loss & MTU sensitivity testing."
                        >
                          Payload Bytes (Dummy Padding)
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={1472}
                          value={activeProbe.payload_bytes ?? 0}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const v = Number(e.target.value) || 0
                              m.probes![selectedProbe].payload_bytes = v > 0 ? v : undefined
                            })
                          }
                          placeholder="0 (default min)"
                          className="font-mono"
                        />
                      </div>
                      <label className="flex cursor-pointer items-center gap-2 pt-5 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={!!activeProbe.dont_fragment}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].dont_fragment = e.target.checked
                                ? true
                                : undefined
                            })
                          }
                          className="accent-cyan-400"
                        />
                        Set Don&apos;t Fragment (DF)
                        <HelpTip text="Sets the IP Don’t Fragment bit on outbound UDP probe datagrams. Combine with large Payload Bytes (e.g. 1400 B) to catch MTU blackholes." />
                      </label>
                    </div>
                  )}

                  {activeProbe.type === 'tcp' && (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-2">
                      <div>
                        <Label help="app_ping keeps a persistent TCP connection and exchanges authenticated pings; connect-only measures TCP/TLS handshake latency per tick.">
                          TCP Probe Mode
                        </Label>
                        <Select
                          value={activeProbe.bare ? 'bare' : activeProbe.app_ping ? 'app_ping' : 'connect'}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const p = m.probes![selectedProbe]
                              if (e.target.value === 'bare') {
                                p.bare = true
                                p.app_ping = undefined
                                p.auth = ''
                              } else if (e.target.value === 'app_ping') {
                                p.bare = undefined
                                p.app_ping = true
                                p.auth = p.auth || 'hmac'
                              } else {
                                p.bare = undefined
                                p.app_ping = undefined
                              }
                            })
                          }
                        >
                          <option value="app_ping">Authenticated App-Ping (long-lived)</option>
                          <option value="bare">Bare TCP Connect (external targets)</option>
                          <option value="connect">Standard TCP Connect</option>
                        </Select>
                      </div>
                      <div>
                        <Label help="Name of a TCP listener defined in the Listeners tab for authenticated app-ping measurement.">
                          Target TCP Listener Ref
                        </Label>
                        <Select
                          value={activeProbe.listener_ref || ''}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].listener_ref = e.target.value
                              if (e.target.value && listeners[e.target.value]) {
                                m.probes![selectedProbe].auth = listeners[e.target.value].auth
                              }
                            })
                          }
                        >
                          <option value="">(explicit port)</option>
                          {listenerNames
                            .filter((l) => listeners[l].protocol === 'tcp')
                            .map((l) => (
                              <option key={l} value={l}>
                                {l} (:{listeners[l].port}, {listeners[l].auth})
                              </option>
                            ))}
                        </Select>
                      </div>
                      {!activeProbe.listener_ref && (
                        <div>
                          <Label help="Explicit destination TCP port used when no Listener Ref is selected (e.g. 443 for HTTPS external targets).">
                            Explicit Target Port
                          </Label>
                          <Input
                            type="number"
                            min={1}
                            max={65535}
                            value={activeProbe.port ?? 443}
                            onChange={(e) =>
                              mutateDraft((m) => {
                                m.probes![selectedProbe].port = Number(e.target.value) || 0
                              })
                            }
                            className="font-mono"
                          />
                        </div>
                      )}
                      {activeProbe.app_ping && (
                        <>
                          <div>
                            <Label help="hmac uses per-pair HKDF-SHA256 keys (enabling directional loss & replay protection); none disables wire MACs and requires explicit listener ACLs.">
                              Wire Authentication
                            </Label>
                            <Select
                              value={activeProbe.auth || 'hmac'}
                              onChange={(e) =>
                                mutateDraft((m) => {
                                  m.probes![selectedProbe].auth = e.target.value as 'hmac' | 'none'
                                })
                              }
                            >
                              <option value="hmac">hmac</option>
                              <option value="none">none</option>
                            </Select>
                          </div>
                          <div>
                            <Label
                              hint={activeProbe.auth === 'none' ? '0 or 43..256 B' : '0 or 59..256 B'}
                              help="Padded TCP app-ping frame body length in bytes (43 B header + zero-padding + 16 B HMAC tag when auth=hmac, up to 256 B). Set 0 for minimum wire size."
                            >
                              Payload Bytes (App-Ping Padding)
                            </Label>
                            <Input
                              type="number"
                              min={0}
                              max={256}
                              value={activeProbe.payload_bytes ?? 0}
                              onChange={(e) =>
                                mutateDraft((m) => {
                                  const v = Number(e.target.value) || 0
                                  m.probes![selectedProbe].payload_bytes = v > 0 ? v : undefined
                                })
                              }
                              placeholder="0 (default min)"
                              className="font-mono"
                            />
                          </div>
                        </>
                      )}
                      <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                        <input
                          type="checkbox"
                          checked={!!activeProbe.tls}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].tls = e.target.checked ? true : undefined
                            })
                          }
                          className="accent-cyan-400"
                        />
                        Measure TLS Handshake
                        <HelpTip text="Performs a TLS handshake immediately after TCP connect and reports routesight_tcp_tls_handshake_duration_seconds separately from TCP SYN-ACK." />
                      </label>
                      {activeProbe.tls && (
                        <div>
                          <Label help="Optional TLS SNI hostname sent during ClientHello when probing by IP address or behind virtual hosting.">
                            TLS Server Name (SNI)
                          </Label>
                          <Input
                            value={activeProbe.tls_server_name || ''}
                            onChange={(e) =>
                              mutateDraft((m) => {
                                m.probes![selectedProbe].tls_server_name = e.target.value
                              })
                            }
                            placeholder="optional SNI override"
                            className="font-mono"
                          />
                        </div>
                      )}
                    </div>
                  )}

                  {activeProbe.type === 'path' && (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-3">
                      <div>
                        <Label help="Protocol used for TTL-incrementing path discovery hops (UDP, ICMP, or TCP SYN).">
                          Path Protocol Variant
                        </Label>
                        <Select
                          value={activeProbe.path_protocol || 'udp'}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].path_protocol = e.target.value as
                                | 'icmp'
                                | 'udp'
                                | 'tcp'
                            })
                          }
                        >
                          <option value="udp">udp (Paris-style ECMP-stable)</option>
                          <option value="icmp">icmp (Echo TTL sweep)</option>
                          <option value="tcp">tcp (TCP SYN TTL sweep)</option>
                        </Select>
                      </div>
                      <div>
                        <Label hint="1..64" help="Maximum TTL / hop limit probed during path traces.">
                          Max Hops
                        </Label>
                        <Input
                          type="number"
                          min={1}
                          max={64}
                          value={activeProbe.max_hops ?? 24}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].max_hops = Number(e.target.value) || 24
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                      <div>
                        <Label hint="0 = default" help="Optional destination port for UDP or TCP path traces (e.g. 33434 or 443).">
                          Target Port
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={65535}
                          value={activeProbe.port ?? 0}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const v = Number(e.target.value) || 0
                              m.probes![selectedProbe].port = v > 0 ? v : undefined
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                    </div>
                  )}

                  {activeProbe.type === 'pmtud' && (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-2">
                      <div>
                        <Label hint="576..9216" help="Lower bound of the binary-search Path MTU discovery sweep (bytes).">
                          Min MTU
                        </Label>
                        <Input
                          type="number"
                          min={576}
                          max={9216}
                          value={activeProbe.min_mtu ?? 1280}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].min_mtu = Number(e.target.value) || 1280
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                      <div>
                        <Label hint="576..9216" help="Upper bound of the binary-search Path MTU discovery sweep (bytes).">
                          Max MTU
                        </Label>
                        <Input
                          type="number"
                          min={576}
                          max={9216}
                          value={activeProbe.max_mtu ?? 1500}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.probes![selectedProbe].max_mtu = Number(e.target.value) || 1500
                            })
                          }
                          className="font-mono"
                        />
                      </div>
                    </div>
                  )}

                  <SelectorEditor
                    title="Probe Labels"
                    help="Optional key=value metadata labels attached to this probe definition."
                    selector={activeProbe.labels || {}}
                    suggestions={{ plane: new Set(['underlay', 'transport', 'diagnostic']) }}
                    onChange={(lbls) =>
                      mutateDraft((m) => {
                        m.probes![selectedProbe].labels = Object.keys(lbls).length ? lbls : undefined
                      })
                    }
                  />
                </div>
              </>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select or create a probe template on the left.
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TRIGGERS BUILDER */}
      {subTab === 'triggers' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-4">
            <CardHeader
              title="Reactive Triggers"
              subtitle="Cross-probe diagnostic automation"
              help="Triggers watch a scheduled source probe’s rolling metrics on each agent and automatically fire an on-demand diagnostic probe (e.g. Path or PMTUD) when conditions breach."
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="flex gap-2">
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="new_trigger_name"
                  className="font-mono"
                  onKeyDown={(e) => e.key === 'Enter' && addTrigger()}
                />
                <Button size="sm" variant="primary" onClick={addTrigger}>
                  <Plus className="h-3.5 w-3.5" /> Add
                </Button>
              </div>
            </div>
            <div className="divide-y divide-slate-800/60 p-2">
              {triggerNames.map((name) => {
                const tr = triggers[name]
                const isSel = selectedTrigger === name
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => selectItem('triggers', name)}
                    className={`w-full cursor-pointer rounded-lg px-3 py-2.5 text-left transition-colors ${
                      isSel ? 'bg-amber-500/15 text-amber-100' : 'text-slate-300 hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="font-mono text-xs font-semibold">{name}</div>
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-400">
                      <span className="text-cyan-300">{tr.source_probe}</span>
                      <span>→</span>
                      <span className="text-violet-300">{tr.target_probe}</span>
                    </div>
                  </button>
                )
              })}
              {triggerNames.length === 0 && (
                <div className="py-8 text-center text-xs text-slate-500">
                  No triggers yet. Add one to auto-fire Path or PMTUD probes on loss/latency spikes.
                </div>
              )}
            </div>
          </Card>

          <Card className="lg:col-span-8">
            {selectedTrigger && activeTrigger ? (
              <>
                <CardHeader
                  title={`Trigger: ${selectedTrigger}`}
                  subtitle="Evaluated on agents inside a 50ms sandboxed expr VM with fire-ledger budgets"
                  action={
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        mutateDraft((m) => {
                          delete m.triggers![selectedTrigger]
                          for (const ts of Object.values(m.test_sets || {})) {
                            ts.triggers = (ts.triggers || []).filter((x) => x !== selectedTrigger)
                          }
                        })
                        setSelectedTrigger(triggerNames.find((x) => x !== selectedTrigger) || null)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Delete
                    </Button>
                  }
                />
                <div className="space-y-4 p-5">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <Label help="The scheduled probe whose rolling loss, RTT, or jitter samples are evaluated against the condition expression.">
                        Source Probe (Trigger Evaluator)
                      </Label>
                      <Select
                        value={activeTrigger.source_probe}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.triggers![selectedTrigger].source_probe = e.target.value
                          })
                        }
                        className="font-mono"
                      >
                        {probeNames.map((pn) => (
                          <option key={pn} value={pn}>
                            {pn} ({probes[pn].type})
                          </option>
                        ))}
                      </Select>
                    </div>
                    <div>
                      <Label help="The diagnostic probe (usually on_demand_only Path or PMTUD) fired on the same agent toward the affected target when the condition evaluates true.">
                        Target Diagnostic Probe (Fired Action)
                      </Label>
                      <Select
                        value={activeTrigger.target_probe}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.triggers![selectedTrigger].target_probe = e.target.value
                          })
                        }
                        className="font-mono"
                      >
                        {probeNames
                          .filter((pn) => pn !== activeTrigger.source_probe)
                          .map((pn) => (
                            <option key={pn} value={pn}>
                              {pn} ({probes[pn].type}
                              {probes[pn].on_demand_only ? ' · on-demand' : ''})
                            </option>
                          ))}
                      </Select>
                    </div>
                  </div>

                  {/* Interactive Expression Builder + Live AST Compiler */}
                  <TriggerConditionBuilder
                    value={activeTrigger.condition}
                    maxWindow={draft.limits?.max_trigger_window}
                    onChange={(expr) =>
                      mutateDraft((m) => {
                        m.triggers![selectedTrigger].condition = expr
                      })
                    }
                  />

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <div>
                      <Label
                        hint="1..100 (0 = 1)"
                        help="How many finite executions each trigger fire runs: count ICMP packets, UDP bursts, TCP runs, Path trace cycles, or PMTUD sweeps (capped at 10m wall-clock)."
                      >
                        Fire Count
                      </Label>
                      <Input
                        type="number"
                        min={0}
                        max={100}
                        value={activeTrigger.count ?? 0}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            const v = Number(e.target.value) || 0
                            m.triggers![selectedTrigger].count = v > 0 ? v : undefined
                          })
                        }
                        placeholder="1"
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label
                        hint="optional"
                        help="Spacing between iterations when Fire Count > 1 (e.g. 500ms, 5s). Leave blank to inherit the target probe’s own interval."
                      >
                        Fire Interval
                      </Label>
                      <Input
                        value={activeTrigger.interval || ''}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.triggers![selectedTrigger].interval = e.target.value || undefined
                          })
                        }
                        placeholder="target probe interval"
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label hint=">= 1s" help="Minimum quiet period after a trigger fires for a given (source, target) pair before it may fire again.">
                        Cooldown
                      </Label>
                      <Input
                        value={activeTrigger.cooldown}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.triggers![selectedTrigger].cooldown = e.target.value
                          })
                        }
                        placeholder="60s"
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label hint="0 = default 60" help="Per-agent hourly firing cap for this trigger, protecting targets and CPU from alert storms.">
                        Max Fires / Hour
                      </Label>
                      <Input
                        type="number"
                        min={0}
                        value={activeTrigger.max_per_hour ?? 12}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.triggers![selectedTrigger].max_per_hour = Number(e.target.value) || 0
                          })
                        }
                        className="font-mono"
                      />
                    </div>
                  </div>
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                    <input
                      type="checkbox"
                      checked={activeTrigger.pin_dst_addr !== false}
                      onChange={(e) =>
                        mutateDraft((m) => {
                          m.triggers![selectedTrigger].pin_dst_addr = e.target.checked
                        })
                      }
                      className="accent-cyan-400"
                    />
                    Pin $dst_addr (originating IP)
                    <HelpTip text="Pins the fired diagnostic probe to the exact resolved destination IP that triggered the alert, preventing DNS round-robin from tracing a different host." />
                  </label>

                  {/* Bindings quick-toggle across Test Sets */}
                  <div className="rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
                    <Label hint="triggers fire only on test sets that bind them">
                      Bound to Test Sets
                    </Label>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {testSetNames.map((tsName) => {
                        const bound = (testSets[tsName].triggers || []).includes(selectedTrigger)
                        return (
                          <button
                            key={tsName}
                            type="button"
                            onClick={() =>
                              mutateDraft((m) => {
                                const cur = m.test_sets![tsName].triggers || []
                                m.test_sets![tsName].triggers = bound
                                  ? cur.filter((x) => x !== selectedTrigger)
                                  : [...cur, selectedTrigger]
                              })
                            }
                            className={`cursor-pointer rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors ${
                              bound
                                ? 'border-amber-400/50 bg-amber-500/15 text-amber-200'
                                : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {bound ? '✓ ' : '+ '}
                            {tsName}
                          </button>
                        )
                      })}
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select or create a trigger on the left.
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TEST SETS BUILDER */}
      {subTab === 'test_sets' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-4">
            <CardHeader
              title="Test Sets"
              subtitle="Bind source agents, targets, probes & triggers"
              help="A Test Set expands (source agents × target agents or target group × probes) into concrete measurement instances deployed to each source agent."
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="flex gap-2">
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="new_test_set"
                  className="font-mono"
                  onKeyDown={(e) => e.key === 'Enter' && addTestSet()}
                />
                <Button size="sm" variant="primary" onClick={addTestSet}>
                  <Plus className="h-3.5 w-3.5" /> Add
                </Button>
              </div>
            </div>
            <div className="divide-y divide-slate-800/60 p-2">
              {testSetNames.map((name) => {
                const ts = testSets[name]
                const isSel = selectedTestSet === name
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => selectItem('test_sets', name)}
                    className={`w-full cursor-pointer rounded-lg px-3 py-2.5 text-left transition-colors ${
                      isSel ? 'bg-indigo-500/15 text-indigo-100' : 'text-slate-300 hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="font-mono text-xs font-semibold">{name}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      {ts.probes?.length || 0} probes · {ts.triggers?.length || 0} triggers
                    </div>
                  </button>
                )
              })}
            </div>
          </Card>

          <Card className="lg:col-span-8">
            {selectedTestSet && activeTestSet ? (
              <>
                <CardHeader
                  title={`Test Set: ${selectedTestSet}`}
                  subtitle="Self-pairs are automatically omitted during CP fan-out"
                  action={
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        mutateDraft((m) => {
                          delete m.test_sets![selectedTestSet]
                        })
                        setSelectedTestSet(testSetNames.find((x) => x !== selectedTestSet) || null)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Delete
                    </Button>
                  }
                />
                <div className="space-y-4 p-5">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <SelectorEditor
                      title="Source Agent Selector"
                      help="Matches source agents whose inventory labels satisfy all listed key=value pairs."
                      selector={activeTestSet.source_selector || {}}
                      suggestions={allAgentLabels}
                      onChange={(sel) =>
                        mutateDraft((m) => {
                          m.test_sets![selectedTestSet].source_selector = sel
                        })
                      }
                    />
                    <SelectorEditor
                      title="Target Agent Selector"
                      help="Matches target agents whose inventory labels satisfy all listed key=value pairs."
                      selector={activeTestSet.target_selector || {}}
                      suggestions={allAgentLabels}
                      onChange={(sel) =>
                        mutateDraft((m) => {
                          m.test_sets![selectedTestSet].target_selector = sel
                        })
                      }
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <AgentPicker
                      title="Explicit Source Agents"
                      help="Optionally pin specific source agent IDs directly (combined with Source Agent Selector)."
                      selected={activeTestSet.sources || []}
                      allAgents={allAgentIDs}
                      onChange={(list) =>
                        mutateDraft((m) => {
                          m.test_sets![selectedTestSet].sources = list.length ? list : undefined
                        })
                      }
                    />
                    <AgentPicker
                      title="Explicit Target Agents"
                      help="Optionally pin specific target agent IDs directly (combined with Target Agent Selector)."
                      selected={activeTestSet.target_agents || []}
                      allAgents={allAgentIDs}
                      onChange={(list) =>
                        mutateDraft((m) => {
                          m.test_sets![selectedTestSet].target_agents = list.length ? list : undefined
                        })
                      }
                    />
                  </div>

                  <div>
                    <Label help="Select a static list of external targets (e.g. public DNS canaries) instead of matching fleet agents by label selector.">
                      Or Target Static Target Group
                    </Label>
                    <Select
                      value={activeTestSet.target_group || ''}
                      onChange={(e) =>
                        mutateDraft((m) => {
                          m.test_sets![selectedTestSet].target_group = e.target.value || undefined
                        })
                      }
                      className="font-mono"
                    >
                      <option value="">(none — use target_selector / target_agents)</option>
                      {Object.keys(draft.target_groups || {})
                        .sort()
                        .map((tg) => (
                          <option key={tg} value={tg}>
                            {tg} ({draft.target_groups![tg].targets.length} targets)
                          </option>
                        ))}
                    </Select>
                  </div>

                  {/* Probes checkboxes */}
                  <div className="rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
                    <Label help="Scheduled probes that every matched source agent will run against every matched target in this Test Set.">
                      Assigned Probes
                    </Label>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {probeNames.map((pn) => {
                        const on = (activeTestSet.probes || []).includes(pn)
                        return (
                          <button
                            key={pn}
                            type="button"
                            onClick={() =>
                              mutateDraft((m) => {
                                const cur = m.test_sets![selectedTestSet].probes || []
                                m.test_sets![selectedTestSet].probes = on
                                  ? cur.filter((x) => x !== pn)
                                  : [...cur, pn]
                              })
                            }
                            className={`cursor-pointer rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors ${
                              on
                                ? 'border-cyan-400/60 bg-cyan-500/15 text-cyan-200'
                                : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {on ? '✓ ' : '+ '}
                            {pn}
                          </button>
                        )
                      })}
                    </div>
                  </div>

                  {/* Triggers checkboxes */}
                  <div className="rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
                    <Label help="Reactive triggers enabled on this Test Set. A trigger only fires if its source probe is assigned and the trigger is bound here.">
                      Bound Triggers
                    </Label>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {triggerNames.map((tn) => {
                        const on = (activeTestSet.triggers || []).includes(tn)
                        return (
                          <button
                            key={tn}
                            type="button"
                            onClick={() =>
                              mutateDraft((m) => {
                                const cur = m.test_sets![selectedTestSet].triggers || []
                                m.test_sets![selectedTestSet].triggers = on
                                  ? cur.filter((x) => x !== tn)
                                  : [...cur, tn]
                              })
                            }
                            className={`cursor-pointer rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors ${
                              on
                                ? 'border-amber-400/60 bg-amber-500/15 text-amber-200'
                                : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200'
                            }`}
                          >
                            {on ? '✓ ' : '+ '}
                            {tn}
                          </button>
                        )
                      })}
                    </div>
                  </div>

                  <SelectorEditor
                    title="Test Set Labels"
                    help="Optional key=value metadata labels attached to this Test Set."
                    selector={activeTestSet.labels || {}}
                    suggestions={{ mesh: new Set(['global-backbone', 'edge-uplink', 'six-node-lab']) }}
                    onChange={(lbls) =>
                      mutateDraft((m) => {
                        m.test_sets![selectedTestSet].labels = Object.keys(lbls).length
                          ? lbls
                          : undefined
                      })
                    }
                  />
                </div>
              </>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select or create a test set on the left.
              </div>
            )}
          </Card>
        </div>
      )}

      {/* LISTENERS BUILDER */}
      {subTab === 'listeners' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-4">
            <CardHeader
              title="Reflector Listeners"
              subtitle="UDP two-way & TCP app-ping responders"
              help="Listeners bind on matched agents (via agent_selector) to answer authenticated UDP two-way and TCP app-ping probes from peer agents."
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="flex gap-2">
                <Input
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="new_listener"
                  className="font-mono"
                  onKeyDown={(e) => e.key === 'Enter' && addListener()}
                />
                <Button size="sm" variant="primary" onClick={addListener}>
                  <Plus className="h-3.5 w-3.5" /> Add
                </Button>
              </div>
            </div>
            <div className="divide-y divide-slate-800/60 p-2">
              {listenerNames.map((name) => {
                const l = listeners[name]
                const isSel = selectedListener === name
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => selectItem('listeners', name)}
                    className={`flex w-full cursor-pointer items-center justify-between rounded-lg px-3 py-2.5 text-left transition-colors ${
                      isSel ? 'bg-emerald-500/15 text-emerald-100' : 'text-slate-300 hover:bg-slate-800/40'
                    }`}
                  >
                    <div>
                      <div className="font-mono text-xs font-semibold">{name}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {l.bind}:{l.port}
                      </div>
                    </div>
                    <Badge tone="emerald">{l.protocol.toUpperCase()}</Badge>
                  </button>
                )
              })}
            </div>
          </Card>

          <Card className="lg:col-span-8">
            {selectedListener && activeListener ? (
              <>
                <CardHeader
                  title={`Listener: ${selectedListener}`}
                  subtitle="Bound onto matching agents via agent_selector or explicit agent list"
                  action={
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        mutateDraft((m) => {
                          delete m.listeners![selectedListener]
                        })
                        setSelectedListener(listenerNames.find((x) => x !== selectedListener) || null)
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" /> Delete
                    </Button>
                  }
                />
                <div className="space-y-4 p-5">
                  <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                    <div>
                      <Label help="Transport protocol: udp answers Probe 2 (UDP two-way); tcp answers Probe 3 (TCP app-ping).">
                        Protocol
                      </Label>
                      <Select
                        value={activeListener.protocol}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.listeners![selectedListener].protocol = e.target.value as 'udp' | 'tcp'
                          })
                        }
                      >
                        <option value="udp">udp</option>
                        <option value="tcp">tcp</option>
                      </Select>
                    </div>
                    <div>
                      <Label help="Local interface IP to bind on matched agents (e.g. 0.0.0.0 or ::).">
                        Bind IP
                      </Label>
                      <Input
                        value={activeListener.bind}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.listeners![selectedListener].bind = e.target.value
                          })
                        }
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label help="UDP or TCP port number the reflector listens on.">Port</Label>
                      <Input
                        type="number"
                        min={1}
                        max={65535}
                        value={activeListener.port}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.listeners![selectedListener].port = Number(e.target.value) || 0
                          })
                        }
                        className="font-mono"
                      />
                    </div>
                    <div>
                      <Label help="hmac validates per-pair HKDF-SHA256 wire signatures + anti-replay sequence windows; none allows unauthenticated probes restricted by ACL CIDRs.">
                        Auth Mode
                      </Label>
                      <Select
                        value={activeListener.auth}
                        onChange={(e) =>
                          mutateDraft((m) => {
                            m.listeners![selectedListener].auth = e.target.value as 'hmac' | 'none'
                          })
                        }
                      >
                        <option value="hmac">hmac</option>
                        <option value="none">none</option>
                      </Select>
                    </div>
                  </div>

                  {activeListener.protocol === 'udp' ? (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-2">
                      <div>
                        <Label
                          hint="0 = default"
                          help="Maximum total anti-replay sliding-window state entries tracked across all remote probe instances at this UDP listener."
                        >
                          Replay State Total
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={262144}
                          value={activeListener.replay_state_total ?? 0}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const v = Number(e.target.value) || 0
                              m.listeners![selectedListener].replay_state_total = v > 0 ? v : undefined
                            })
                          }
                          placeholder="16384"
                          className="font-mono"
                        />
                      </div>
                      <div>
                        <Label
                          hint="0 = default"
                          help="Maximum anti-replay state entries allowed per source IP (protects memory against spoofed-source state exhaustion)."
                        >
                          Replay State Per Source
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={4096}
                          value={activeListener.replay_state_per_source ?? 0}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const v = Number(e.target.value) || 0
                              m.listeners![selectedListener].replay_state_per_source =
                                v > 0 ? v : undefined
                            })
                          }
                          placeholder="64"
                          className="font-mono"
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800/80 bg-[#080c14] p-4 sm:grid-cols-2">
                      <div>
                        <Label
                          hint="0 = default"
                          help="Maximum concurrent long-lived TCP connections accepted by this listener (bounded by limits.max_listener_conns)."
                        >
                          Max Connections
                        </Label>
                        <Input
                          type="number"
                          min={0}
                          max={8192}
                          value={activeListener.max_conns ?? 0}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              const v = Number(e.target.value) || 0
                              m.listeners![selectedListener].max_conns = v > 0 ? v : undefined
                            })
                          }
                          placeholder="512"
                          className="font-mono"
                        />
                      </div>
                      <div>
                        <Label
                          hint="e.g. 5m (max 1h)"
                          help="Idle timeout after which the TCP listener closes an inactive connection."
                        >
                          Idle Timeout
                        </Label>
                        <Input
                          value={activeListener.idle_timeout || ''}
                          onChange={(e) =>
                            mutateDraft((m) => {
                              m.listeners![selectedListener].idle_timeout =
                                e.target.value || undefined
                            })
                          }
                          placeholder="5m"
                          className="font-mono"
                        />
                      </div>
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <SelectorEditor
                      title="Host Agent Selector"
                      help="Agents whose inventory labels match all listed pairs will bind this listener."
                      selector={activeListener.agent_selector || {}}
                      suggestions={allAgentLabels}
                      onChange={(sel) =>
                        mutateDraft((m) => {
                          m.listeners![selectedListener].agent_selector = sel
                        })
                      }
                    />
                    <AgentPicker
                      title="Explicit Host Agents"
                      help="Optionally bind this listener directly onto specific agent IDs (combined with Host Agent Selector)."
                      selected={activeListener.agents || []}
                      allAgents={allAgentIDs}
                      onChange={(list) =>
                        mutateDraft((m) => {
                          m.listeners![selectedListener].agents = list.length ? list : undefined
                        })
                      }
                    />
                  </div>
                </div>
              </>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Select or create a listener on the left.
              </div>
            )}
          </Card>
        </div>
      )}

      {/* Diff & Apply Confirmation Drawer */}
      <SlideOver
        open={!!diffDrawer}
        onClose={() => setDiffDrawer(null)}
        title="Review MeshConfig Diff & Apply"
        subtitle={
          diffDrawer
            ? `current_gen=${diffDrawer.current_generation} · ${diffDrawer.affected_agents} affected agent(s)`
            : ''
        }
      >
        {diffDrawer && (
          <div className="space-y-4">
            <UnifiedDiffView diff={diffDrawer.unified_diff} />
            <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#080c14] p-4">
              <div className="text-xs text-slate-300">
                Commits atomically via Raft with{' '}
                <code className="font-mono text-cyan-300">
                  expected_generation={data?.generation}
                </code>{' '}
                optimistic concurrency check.
              </div>
              <div className="flex items-center gap-2">
                <Button variant="secondary" onClick={() => setDiffDrawer(null)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  disabled={!canWrite || !diffDrawer.has_changes || applyMut.isPending}
                  onClick={() => applyMut.mutate()}
                >
                  <Rocket className="h-3.5 w-3.5" />
                  {applyMut.isPending ? 'Applying...' : 'Commit to Control Plane'}
                </Button>
              </div>
            </div>
          </div>
        )}
      </SlideOver>
    </div>
  )
}

function SelectorEditor({
  title,
  help,
  selector,
  suggestions,
  onChange,
}: {
  title: string
  help?: string
  selector: Record<string, string>
  suggestions: Record<string, Set<string>>
  onChange: (next: Record<string, string>) => void
}) {
  const [k, setK] = useState('')
  const [v, setV] = useState('')
  const entries = Object.entries(selector)

  const add = () => {
    if (!k.trim() || !v.trim()) return
    onChange({ ...selector, [k.trim()]: v.trim() })
    setK('')
    setV('')
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
      <Label help={help}>{title}</Label>
      <div className="mb-2.5 flex flex-wrap gap-1.5">
        {entries.map(([key, val]) => (
          <span
            key={key}
            className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
          >
            {key}={val}
            <button
              type="button"
              onClick={() => {
                const copy = { ...selector }
                delete copy[key]
                onChange(copy)
              }}
              className="cursor-pointer text-cyan-400 hover:text-rose-300"
            >
              ×
            </button>
          </span>
        ))}
        {entries.length === 0 && <span className="text-[11px] text-slate-500">No labels set</span>}
      </div>
      <div className="flex gap-1.5">
        <Input
          value={k}
          onChange={(e) => setK(e.target.value)}
          placeholder="label key (e.g. tier)"
          className="font-mono"
        />
        <Input
          value={v}
          onChange={(e) => setV(e.target.value)}
          placeholder="value (e.g. backbone)"
          className="font-mono"
          onKeyDown={(e) => e.key === 'Enter' && add()}
        />
        <Button size="sm" onClick={add}>
          Add
        </Button>
      </div>
      {Object.keys(suggestions).length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {Object.entries(suggestions)
            .slice(0, 4)
            .flatMap(([sk, svs]) =>
              Array.from(svs)
                .slice(0, 2)
                .map((sv) => (
                  <button
                    key={`${sk}=${sv}`}
                    type="button"
                    onClick={() => onChange({ ...selector, [sk]: sv })}
                    className="cursor-pointer rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                  >
                    +{sk}={sv}
                  </button>
                ))
            )}
        </div>
      )}
    </div>
  )
}

function AgentPicker({
  title,
  help,
  selected,
  allAgents,
  onChange,
}: {
  title: string
  help?: string
  selected: string[]
  allAgents: string[]
  onChange: (next: string[]) => void
}) {
  const [custom, setCustom] = useState('')
  const addCustom = () => {
    const id = custom.trim()
    if (!id || selected.includes(id)) return
    onChange([...selected, id])
    setCustom('')
  }
  const toggle = (id: string) => {
    onChange(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id])
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
      <Label help={help}>{title}</Label>
      <div className="mb-2.5 flex flex-wrap gap-1.5">
        {selected.map((id) => (
          <span
            key={id}
            className="inline-flex items-center gap-1 rounded-md border border-indigo-500/35 bg-indigo-500/15 px-2 py-0.5 font-mono text-[11px] text-indigo-200"
          >
            {id}
            <button
              type="button"
              onClick={() => toggle(id)}
              className="cursor-pointer text-indigo-300 hover:text-rose-300"
            >
              ×
            </button>
          </span>
        ))}
        {selected.length === 0 && (
          <span className="text-[11px] text-slate-500">No explicit agents pinned</span>
        )}
      </div>
      <div className="flex gap-1.5">
        <Input
          value={custom}
          onChange={(e) => setCustom(e.target.value)}
          placeholder="agent id (e.g. cp-1)"
          className="font-mono"
          onKeyDown={(e) => e.key === 'Enter' && addCustom()}
        />
        <Button size="sm" onClick={addCustom}>
          Add
        </Button>
      </div>
      {allAgents.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {allAgents.slice(0, 8).map((id) => {
            const on = selected.includes(id)
            return (
              <button
                key={id}
                type="button"
                onClick={() => toggle(id)}
                className={`cursor-pointer rounded px-1.5 py-0.5 font-mono text-[10px] transition-colors ${
                  on
                    ? 'bg-indigo-500/25 text-indigo-200'
                    : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-indigo-300'
                }`}
              >
                {on ? '✓ ' : '+'}
                {id}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
