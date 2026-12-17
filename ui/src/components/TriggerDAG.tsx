import { useMemo } from 'react'
import type { ProbeDTO, TriggerDTO } from '../api/types'
import { PROBE_TYPE_META } from './ui'

interface Props {
  probes: Record<string, ProbeDTO>
  triggers: Record<string, TriggerDTO>
  selectedProbe: string | null
  selectedTrigger: string | null
  onSelectProbe: (name: string) => void
  onSelectTrigger: (name: string) => void
}

const NODE_W = 216
const NODE_H = 82
const COL_GAP = 140
const ROW_GAP = 32
const PAD_X = 32
const PAD_Y = 32

const STROKE_COLORS: Record<string, string> = {
  icmp: '#22d3ee',
  udp_twoway: '#34d399',
  tcp: '#818cf8',
  path: '#fbbf24',
  pmtud: '#c084fc',
}

export function TriggerDAG({
  probes,
  triggers,
  selectedProbe,
  selectedTrigger,
  onSelectProbe,
  onSelectTrigger,
}: Props) {
  const layout = useMemo(() => {
    const names = Object.keys(probes).sort()
    const inDeg: Record<string, number> = {}
    const outAdj: Record<string, string[]> = {}
    for (const n of names) {
      inDeg[n] = 0
      outAdj[n] = []
    }
    const trigList = Object.entries(triggers).sort(([a], [b]) => a.localeCompare(b))
    for (const [, tr] of trigList) {
      if (probes[tr.source_probe] && probes[tr.target_probe]) {
        outAdj[tr.source_probe].push(tr.target_probe)
        inDeg[tr.target_probe] = (inDeg[tr.target_probe] || 0) + 1
      }
    }

    // Assign topological column depth via Kahn-style longest path (clamped at 5 for safety on invalid cycle drafts).
    const depth: Record<string, number> = {}
    for (const n of names) {
      depth[n] = probes[n].on_demand_only && inDeg[n] === 0 ? 1 : 0
    }
    for (let iter = 0; iter < names.length + 1; iter++) {
      let changed = false
      for (const [, tr] of trigList) {
        if (probes[tr.source_probe] && probes[tr.target_probe]) {
          const next = Math.min(5, (depth[tr.source_probe] || 0) + 1)
          if (next > (depth[tr.target_probe] || 0)) {
            depth[tr.target_probe] = next
            changed = true
          }
        }
      }
      if (!changed) break
    }

    const cols: Record<number, string[]> = {}
    let maxCol = 0
    for (const n of names) {
      const c = depth[n] || 0
      maxCol = Math.max(maxCol, c)
      if (!cols[c]) cols[c] = []
      cols[c].push(n)
    }

    let maxRows = 1
    for (let c = 0; c <= maxCol; c++) {
      maxRows = Math.max(maxRows, (cols[c] || []).length)
    }

    const positions: Record<string, { x: number; y: number }> = {}
    const totalHeight = Math.max(260, PAD_Y * 2 + maxRows * NODE_H + (maxRows - 1) * ROW_GAP)
    for (let c = 0; c <= maxCol; c++) {
      const list = cols[c] || []
      const colH = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP
      const startY = (totalHeight - colH) / 2
      list.forEach((n, idx) => {
        positions[n] = {
          x: PAD_X + c * (NODE_W + COL_GAP),
          y: startY + idx * (NODE_H + ROW_GAP),
        }
      })
    }

    const totalWidth = Math.max(
      680,
      PAD_X * 2 + (maxCol + 1) * NODE_W + maxCol * COL_GAP
    )

    const edges = trigList
      .filter(([, tr]) => positions[tr.source_probe] && positions[tr.target_probe])
      .map(([name, tr], idx) => {
        const s = positions[tr.source_probe]
        const t = positions[tr.target_probe]
        return {
          name,
          tr,
          x1: s.x + NODE_W,
          y1: s.y + NODE_H / 2,
          x2: t.x,
          y2: t.y + NODE_H / 2,
          offset: (idx % 3) * 14 - 14,
        }
      })

    return { names, positions, edges, totalWidth, totalHeight, maxCol }
  }, [probes, triggers])

  if (layout.names.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#070b12] text-xs text-slate-500">
        Create probes and triggers to visualize the reactive diagnostic DAG.
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-[#070b12]">
      <svg
        width={layout.totalWidth}
        height={layout.totalHeight}
        className="block select-none"
      >
        <defs>
          <pattern id="rs-grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#111a2c" strokeWidth="1" />
          </pattern>
          <marker
            id="arrow-default"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
          </marker>
          <marker
            id="arrow-selected"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="7"
            markerHeight="7"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee" />
          </marker>
        </defs>

        <rect width="100%" height="100%" fill="url(#rs-grid)" />

        {/* Column headers */}
        {Array.from({ length: layout.maxCol + 1 }).map((_, col) => (
          <text
            key={col}
            x={PAD_X + col * (NODE_W + COL_GAP)}
            y={18}
            fill="#64748b"
            fontSize="10"
            fontWeight="600"
            letterSpacing="0.06em"
          >
            {col === 0 ? 'STEADY-STATE PROBES' : `TRIGGER DEPTH ${col}`}
          </text>
        ))}

        {/* Trigger Edges */}
        {layout.edges.map((e) => {
          const isSel = selectedTrigger === e.name
          const midX = (e.x1 + e.x2) / 2
          const d = `M ${e.x1} ${e.y1} C ${midX} ${e.y1 + e.offset}, ${midX} ${e.y2 + e.offset}, ${e.x2 - 4} ${e.y2}`
          const labelX = midX
          const labelY = (e.y1 + e.y2) / 2 + e.offset * 0.75 - 8

          return (
            <g
              key={e.name}
              onClick={() => onSelectTrigger(e.name)}
              className="cursor-pointer"
            >
              {/* Wide invisible hit target */}
              <path d={d} fill="none" stroke="transparent" strokeWidth="16" />
              <path
                d={d}
                fill="none"
                stroke={isSel ? '#22d3ee' : '#f59e0b'}
                strokeWidth={isSel ? 2.5 : 1.75}
                strokeOpacity={isSel ? 1 : 0.75}
                className="animate-flow"
                markerEnd={isSel ? 'url(#arrow-selected)' : 'url(#arrow-default)'}
              />
              <g transform={`translate(${labelX}, ${labelY})`}>
                <rect
                  x={-68}
                  y={-12}
                  width={136}
                  height={22}
                  rx={6}
                  fill={isSel ? '#0e293d' : '#111827'}
                  stroke={isSel ? '#22d3ee' : '#334155'}
                  strokeWidth={1}
                />
                <text
                  x={0}
                  y={2}
                  textAnchor="middle"
                  fill={isSel ? '#67e8f9' : '#fcd34d'}
                  fontSize="10"
                  fontFamily="ui-monospace, monospace"
                  fontWeight="600"
                >
                  {e.name.length > 20 ? e.name.slice(0, 19) + '…' : e.name}
                </text>
              </g>
            </g>
          )
        })}

        {/* Probe Nodes */}
        {layout.names.map((name) => {
          const p = probes[name]
          const pos = layout.positions[name]
          const isSel = selectedProbe === name
          const meta = PROBE_TYPE_META[p.type]
          const accent = STROKE_COLORS[p.type] || '#94a3b8'
          return (
            <g
              key={name}
              transform={`translate(${pos.x}, ${pos.y})`}
              onClick={() => onSelectProbe(name)}
              className="cursor-pointer"
            >
              <rect
                width={NODE_W}
                height={NODE_H}
                rx={10}
                fill={isSel ? '#111c32' : '#0d1424'}
                stroke={isSel ? '#22d3ee' : p.on_demand_only ? '#7c3aed' : '#1e293b'}
                strokeWidth={isSel ? 2 : 1.25}
              />
              {/* Left color bar */}
              <rect x={0} y={8} width={3.5} height={NODE_H - 16} rx={2} fill={accent} />

              {/* Probe Type Pill */}
              <rect
                x={12}
                y={10}
                width={54}
                height={17}
                rx={4}
                fill="#131d33"
                stroke={accent}
                strokeOpacity={0.4}
              />
              <text
                x={39}
                y={22}
                textAnchor="middle"
                fill={accent}
                fontSize="9.5"
                fontFamily="ui-monospace, monospace"
                fontWeight="700"
              >
                {meta?.short || p.type}
              </text>

              {p.on_demand_only && (
                <>
                  <rect x={72} y={10} width={66} height={17} rx={4} fill="#2e1065" />
                  <text
                    x={105}
                    y={22}
                    textAnchor="middle"
                    fill="#d8b4fe"
                    fontSize="9"
                    fontWeight="600"
                  >
                    ON-DEMAND
                  </text>
                </>
              )}

              {/* Probe Name */}
              <text
                x={12}
                y={46}
                fill="#f1f5f9"
                fontSize="12.5"
                fontFamily="ui-monospace, monospace"
                fontWeight="600"
              >
                {name.length > 23 ? name.slice(0, 22) + '…' : name}
              </text>

              {/* Timing / Auth detail */}
              <text
                x={12}
                y={66}
                fill="#94a3b8"
                fontSize="10.5"
                fontFamily="ui-monospace, monospace"
              >
                {p.on_demand_only ? `to ${p.timeout}` : `every ${p.interval || '1s'} · to ${p.timeout}`}
                {p.auth ? ` · ${p.auth}` : ''}
              </text>
            </g>
          )
        })}
      </svg>
    </div>
  )
}
