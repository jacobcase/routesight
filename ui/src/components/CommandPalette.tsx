import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  ArrowRight,
  Command,
  Database,
  FileCode2,
  KeyRound,
  LayoutDashboard,
  Network,
  ScrollText,
  Search,
  Shield,
  Zap,
} from 'lucide-react'
import { api } from '../api/client'

interface PaletteItem {
  id: string
  group: string
  label: string
  detail: string
  to: string
  icon: typeof LayoutDashboard
}

const STATIC_ITEMS: PaletteItem[] = [
  { id: 'nav-overview', group: 'Views', label: 'Overview', detail: 'Cluster health, Raft leader & rollout', to: '/', icon: LayoutDashboard },
  { id: 'nav-probes', group: 'Probe Studio', label: 'Probes', detail: 'ICMP, UDP two-way, TCP, Path & PMTUD', to: '/studio/probes', icon: Zap },
  { id: 'nav-triggers', group: 'Probe Studio', label: 'Triggers & DAG', detail: 'Reactive diagnostic trigger chains', to: '/studio/triggers', icon: Zap },
  { id: 'nav-testsets', group: 'Probe Studio', label: 'Test Sets', detail: 'Source/target selectors & mesh bindings', to: '/studio/test-sets', icon: Zap },
  { id: 'nav-listeners', group: 'Probe Studio', label: 'Listeners', detail: 'UDP/TCP HMAC & auth-none listeners', to: '/studio/listeners', icon: Zap },
  { id: 'nav-fleet', group: 'Views', label: 'Fleet & Bundles', detail: 'Inspect agent rollout & compiled bundles', to: '/fleet', icon: Network },
  { id: 'nav-store', group: 'bbolt Store', label: 'bbolt Inspector', detail: 'All 8 state.db buckets & HWM metadata', to: '/store/buckets', icon: Database },
  { id: 'nav-store-reg', group: 'bbolt Store', label: 'Agent Registry & Runtime', detail: '24-bit wire IDs & FetchConfig polls', to: '/store/agents', icon: Database },
  { id: 'nav-store-rev', group: 'bbolt Store', label: 'Local Cert Revocations', detail: 'Host-local deny list & revoke cert', to: '/store/revocations', icon: Shield },
  { id: 'nav-mesh-yaml', group: 'YAML Editors', label: 'MeshConfig YAML', detail: 'Validate, diff & apply mesh.yaml', to: '/config/mesh', icon: FileCode2 },
  { id: 'nav-inv-yaml', group: 'YAML Editors', label: 'Inventory Sources', detail: 'Manage named inventory/<source> docs', to: '/config/inventory', icon: FileCode2 },
  { id: 'nav-psks', group: 'Keys & Security', label: 'Wire PSK Rotation', detail: 'Zero-downtime rotation & emergency revoke', to: '/security/psks', icon: KeyRound },
  { id: 'nav-egress', group: 'Keys & Security', label: 'Egress Policy Explainer', detail: 'Trace 4-layer IPv4/IPv6/NAT64 decisions', to: '/security/egress', icon: Shield },
  { id: 'nav-hostpol', group: 'Keys & Security', label: 'Host Policy', detail: 'Trust anchors, principals & ceilings', to: '/security/host-policy', icon: Shield },
  { id: 'nav-audit', group: 'Observability', label: 'CP Audit Log', detail: 'Tamper-resistant mutation & deny log', to: '/audit', icon: ScrollText },
  { id: 'nav-telemetry', group: 'Observability', label: 'Telemetry (VM / VL)', detail: 'VictoriaMetrics & VictoriaLogs summaries', to: '/telemetry', icon: ScrollText },
]

export function CommandPalette({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)

  const agentsQuery = useQuery({
    queryKey: ['agents'],
    queryFn: api.getAgents,
    enabled: open,
    staleTime: 10_000,
  })
  const storeQuery = useQuery({
    queryKey: ['store'],
    queryFn: api.getStore,
    enabled: open,
    staleTime: 10_000,
  })

  useEffect(() => {
    if (open) {
      setQuery('')
      setActiveIndex(0)
      requestAnimationFrame(() => inputRef.current?.focus())
    }
  }, [open])

  const allItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [...STATIC_ITEMS]

    for (const b of storeQuery.data?.buckets ?? []) {
      items.push({
        id: `bucket-${b.name}`,
        group: 'bbolt Buckets',
        label: b.name,
        detail: `${b.replicated ? 'replicated' : 'host-local'} · ${b.key_count ?? b.entries?.length ?? 0} keys`,
        to: `/store/buckets/${encodeURIComponent(b.name)}`,
        icon: Database,
      })
    }

    for (const a of agentsQuery.data?.agents ?? []) {
      items.push({
        id: `agent-${a.agent_id}`,
        group: 'Fleet Agents',
        label: a.agent_id,
        detail: `${a.rollout_state || 'agent'} · source=${a.source || 'mesh'}`,
        to: `/fleet/${encodeURIComponent(a.agent_id)}`,
        icon: Network,
      })
    }

    return items
  }, [agentsQuery.data, storeQuery.data])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return allItems.slice(0, 14)
    return allItems
      .filter(
        (it) =>
          it.label.toLowerCase().includes(q) ||
          it.detail.toLowerCase().includes(q) ||
          it.group.toLowerCase().includes(q) ||
          it.to.toLowerCase().includes(q)
      )
      .slice(0, 14)
  }, [allItems, query])

  const clampedIdx = filtered.length === 0 ? 0 : Math.min(activeIndex, filtered.length - 1)

  if (!open) return null

  const selectItem = (item: PaletteItem) => {
    onClose()
    navigate(item.to)
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/75 pt-[12vh] backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-xl border border-slate-700/80 bg-[#0c1220] shadow-2xl shadow-black/60"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-4 py-3">
          <Search className="h-4 w-4 text-cyan-400" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActiveIndex(0)
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault()
                onClose()
              } else if (e.key === 'ArrowDown') {
                e.preventDefault()
                setActiveIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0))
              } else if (e.key === 'ArrowUp') {
                e.preventDefault()
                setActiveIndex((i) =>
                  filtered.length ? (i - 1 + filtered.length) % filtered.length : 0
                )
              } else if (e.key === 'Enter' && filtered[clampedIdx]) {
                e.preventDefault()
                selectItem(filtered[clampedIdx])
              }
            }}
            placeholder="Jump to view, bbolt bucket, or fleet agent..."
            className="flex-1 bg-transparent text-sm text-slate-100 placeholder-slate-500 outline-none"
          />
          <kbd className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            ESC
          </kbd>
        </div>

        <div className="max-h-96 overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No matching views, buckets, or agents.
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon
              const active = idx === clampedIdx
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => selectItem(item)}
                  className={`flex w-full cursor-pointer items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition-colors ${
                    active
                      ? 'bg-cyan-500/15 text-cyan-100'
                      : 'text-slate-300 hover:bg-slate-800/60'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Icon
                      className={`h-4 w-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-500'}`}
                    />
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold">{item.label}</div>
                      <div className="truncate text-[11px] text-slate-500">{item.detail}</div>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {item.group}
                    </span>
                    {active && <ArrowRight className="h-3.5 w-3.5 text-cyan-400" />}
                  </div>
                </button>
              )
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-800 bg-[#080c14] px-4 py-2 text-[10px] text-slate-500">
          <span className="flex items-center gap-1.5">
            <Command className="h-3 w-3" /> Quick Jump
          </span>
          <span className="font-mono">↑↓ navigate · ↵ open · esc close</span>
        </div>
      </div>
    </div>
  )
}
