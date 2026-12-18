import { useEffect, useState } from 'react'
import { AlertCircle, CheckCircle2, Plus, Sparkles, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import { Badge, Button, Input, Label, Select, Tooltip } from './ui'

interface Clause {
  id: number
  fn: string
  window: string
  op: string
  value: string
  joiner: '&&' | '||'
}

const TRIGGER_FUNCS: Array<{
  id: string
  label: string
  hasWindow: boolean
  render: (win: string) => string
  hint: string
}> = [
  {
    id: 'loss_ratio',
    label: 'loss_ratio(window)',
    hasWindow: true,
    render: (w) => `loss_ratio("${w}")`,
    hint: '0.0–1.0 (e.g. 0.05 = 5%)',
  },
  {
    id: 'loss_count',
    label: 'loss_count(window)',
    hasWindow: true,
    render: (w) => `loss_count("${w}")`,
    hint: 'integer lost packets',
  },
  {
    id: 'count',
    label: 'count(window)',
    hasWindow: true,
    render: (w) => `count("${w}")`,
    hint: 'integer samples',
  },
  {
    id: 'mean_rtt',
    label: 'mean("rtt_ms", window)',
    hasWindow: true,
    render: (w) => `mean("rtt_ms", "${w}")`,
    hint: 'milliseconds (e.g. 80)',
  },
  {
    id: 'p95_rtt',
    label: 'quantile("rtt_ms", 0.95, window)',
    hasWindow: true,
    render: (w) => `quantile("rtt_ms", 0.95, "${w}")`,
    hint: 'milliseconds (e.g. 120)',
  },
  {
    id: 'p99_rtt',
    label: 'quantile("rtt_ms", 0.99, window)',
    hasWindow: true,
    render: (w) => `quantile("rtt_ms", 0.99, "${w}")`,
    hint: 'milliseconds (e.g. 250)',
  },
  {
    id: 'max_rtt',
    label: 'max("rtt_ms", window)',
    hasWindow: true,
    render: (w) => `max("rtt_ms", "${w}")`,
    hint: 'milliseconds',
  },
  {
    id: 'min_rtt',
    label: 'min("rtt_ms", window)',
    hasWindow: true,
    render: (w) => `min("rtt_ms", "${w}")`,
    hint: 'milliseconds',
  },
  {
    id: 'ipdv_p95',
    label: 'quantile("ipdv_upstream_ms", 0.95, window)',
    hasWindow: true,
    render: (w) => `quantile("ipdv_upstream_ms", 0.95, "${w}")`,
    hint: 'milliseconds (e.g. 25)',
  },
  {
    id: 'consecutive_losses',
    label: 'consecutive_losses',
    hasWindow: false,
    render: () => 'consecutive_losses',
    hint: 'integer streak',
  },
  {
    id: 'consecutive_connect_failures',
    label: 'consecutive_connect_failures',
    hasWindow: false,
    render: () => 'consecutive_connect_failures',
    hint: 'TCP connect streak',
  },
]

const PRESETS = [
  {
    name: '5% Loss (min 10 samples)',
    expr: 'loss_ratio("1m") > 0.05 && count("1m") >= 10',
  },
  {
    name: 'p95 Latency > 100ms',
    expr: 'quantile("rtt_ms", 0.95, "2m") > 100 && count("2m") >= 5',
  },
  {
    name: 'Jitter > 25ms OR 2% Loss',
    expr: 'quantile("ipdv_upstream_ms", 0.95, "2m") > 25 || loss_ratio("1m") > 0.02',
  },
  {
    name: '3 Consecutive Losses',
    expr: 'consecutive_losses >= 3',
  },
]

function buildExpr(clauses: Clause[]): string {
  return clauses
    .map((c, idx) => {
      const fnMeta = TRIGGER_FUNCS.find((f) => f.id === c.fn)
      const call = fnMeta ? fnMeta.render(c.window || '1m') : `${c.fn}("${c.window || '1m'}")`
      const part = `${call} ${c.op} ${c.value}`
      return idx === 0 ? part : `${c.joiner} ${part}`
    })
    .join(' ')
}

export function TriggerConditionBuilder({
  value,
  maxWindow,
  onChange,
}: {
  value: string
  maxWindow?: string
  onChange: (expr: string) => void
}) {
  const [mode, setMode] = useState<'visual' | 'raw'>('raw')
  const [clauses, setClauses] = useState<Clause[]>([
    { id: 1, fn: 'loss_ratio', window: '1m', op: '>', value: '0.05', joiner: '&&' },
    { id: 2, fn: 'count', window: '1m', op: '>=', value: '10', joiner: '&&' },
  ])
  const [validation, setValidation] = useState<{
    checking: boolean
    valid?: boolean
    max_window?: string
    error?: string
  }>({ checking: false })

  // Live server-side AST validation via CP's real expr compiler
  useEffect(() => {
    const trimmed = value.trim()
    if (!trimmed) {
      setValidation({ checking: false, valid: false, error: 'Condition cannot be empty' })
      return
    }
    let cancelled = false
    setValidation((v) => ({ ...v, checking: true }))
    const t = setTimeout(async () => {
      try {
        const res = await api.validateTriggerExpr(trimmed, maxWindow)
        if (!cancelled) {
          setValidation({
            checking: false,
            valid: res.valid,
            max_window: res.max_window,
            error: res.error,
          })
        }
      } catch (e) {
        if (!cancelled) {
          setValidation({ checking: false, valid: false, error: (e as Error).message })
        }
      }
    }, 220)
    return () => {
      cancelled = true
      clearTimeout(t)
    }
  }, [value, maxWindow])

  const syncFromClauses = (next: Clause[]) => {
    setClauses(next)
    onChange(buildExpr(next))
  }

  return (
    <div className="space-y-3 rounded-xl border border-slate-800 bg-[#080c14] p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label help="Evaluated locally on each agent in a sandboxed, allocation-bounded expr AST (no loops, I/O, or arbitrary calls). Validated live against the Control Plane compiler.">
          Condition Expression (Sandboxed expr AST)
        </Label>
        <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => {
              setMode('visual')
              onChange(buildExpr(clauses))
            }}
            className={`cursor-pointer rounded-md px-2 py-0.5 font-medium ${
              mode === 'visual' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'
            }`}
          >
            Visual Clauses
          </button>
          <button
            type="button"
            onClick={() => setMode('raw')}
            className={`cursor-pointer rounded-md px-2 py-0.5 font-medium ${
              mode === 'raw' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'
            }`}
          >
            Expression Editor
          </button>
        </div>
      </div>

      {/* Quick Presets */}
      <div className="flex flex-wrap items-center gap-1.5">
        <Sparkles className="h-3 w-3 text-amber-400" />
        {PRESETS.map((p) => (
          <Tooltip key={p.name} content={`Click to insert: ${p.expr}`}>
            <button
              type="button"
              onClick={() => {
                setMode('raw')
                onChange(p.expr)
              }}
              className="cursor-pointer rounded-md border border-slate-800 bg-slate-900/70 px-2 py-0.5 text-[11px] text-slate-300 transition-colors hover:border-amber-500/40 hover:text-amber-200"
            >
              {p.name}
            </button>
          </Tooltip>
        ))}
      </div>

      {mode === 'visual' ? (
        <div className="space-y-2">
          {clauses.map((c, idx) => {
            const fnMeta = TRIGGER_FUNCS.find((f) => f.id === c.fn)
            return (
              <div
                key={c.id}
                className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800/90 bg-[#0d1320] p-2"
              >
                {idx > 0 && (
                  <Select
                    value={c.joiner}
                    onChange={(e) => {
                      const next = clauses.map((x) =>
                        x.id === c.id ? { ...x, joiner: e.target.value as '&&' | '||' } : x
                      )
                      syncFromClauses(next)
                    }}
                    className="!w-16 font-mono font-semibold text-amber-300"
                  >
                    <option value="&&">AND</option>
                    <option value="||">OR</option>
                  </Select>
                )}
                <Select
                  value={c.fn}
                  onChange={(e) => {
                    const next = clauses.map((x) =>
                      x.id === c.id ? { ...x, fn: e.target.value } : x
                    )
                    syncFromClauses(next)
                  }}
                  className="!w-44 font-mono"
                >
                  {TRIGGER_FUNCS.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.label}
                    </option>
                  ))}
                </Select>
                {fnMeta?.hasWindow && (
                  <Select
                    value={c.window}
                    onChange={(e) => {
                      const next = clauses.map((x) =>
                        x.id === c.id ? { ...x, window: e.target.value } : x
                      )
                      syncFromClauses(next)
                    }}
                    className="!w-20 font-mono"
                  >
                    {['10s', '30s', '1m', '2m', '3m', '5m'].map((w) => (
                      <option key={w} value={w}>
                        {w}
                      </option>
                    ))}
                  </Select>
                )}
                <Select
                  value={c.op}
                  onChange={(e) => {
                    const next = clauses.map((x) =>
                      x.id === c.id ? { ...x, op: e.target.value } : x
                    )
                    syncFromClauses(next)
                  }}
                  className="!w-16 font-mono"
                >
                  {['>', '>=', '<', '<=', '==', '!='].map((o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ))}
                </Select>
                <Input
                  value={c.value}
                  onChange={(e) => {
                    const next = clauses.map((x) =>
                      x.id === c.id ? { ...x, value: e.target.value } : x
                    )
                    syncFromClauses(next)
                  }}
                  placeholder={fnMeta?.hint}
                  className="!w-24 font-mono"
                />
                {clauses.length > 1 && (
                  <button
                    type="button"
                    onClick={() => syncFromClauses(clauses.filter((x) => x.id !== c.id))}
                    className="ml-auto cursor-pointer rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            )
          })}
          <Button
            size="sm"
            variant="ghost"
            onClick={() =>
              syncFromClauses([
                ...clauses,
                {
                  id: Date.now(),
                  fn: 'count',
                  window: '1m',
                  op: '>=',
                  value: '5',
                  joiner: '&&',
                },
              ])
            }
          >
            <Plus className="h-3.5 w-3.5" /> Add Clause
          </Button>
          <div className="rounded-lg border border-slate-800 bg-[#050810] px-3 py-2 font-mono text-xs text-cyan-200">
            {value}
          </div>
        </div>
      ) : (
        <div className="space-y-2">
          <textarea
            value={value}
            onChange={(e) => onChange(e.target.value)}
            rows={2}
            spellCheck={false}
            placeholder='loss_ratio("1m") > 0.05 && count("1m") >= 10'
            className="w-full rounded-lg border border-slate-700/90 bg-[#050810] p-2.5 font-mono text-xs text-cyan-200 outline-none focus:border-cyan-500/70"
          />
          <div className="flex flex-wrap gap-1 text-[10px]">
            {TRIGGER_FUNCS.map((f) => (
              <button
                key={f.id}
                type="button"
                title={f.hint}
                onClick={() => {
                  const snippet = f.render('1m')
                  onChange(value ? `${value} && ${snippet} > 0` : `${snippet} > 0`)
                }}
                className="cursor-pointer rounded bg-slate-900 px-1.5 py-0.5 font-mono text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
              >
                +{f.id}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Live AST Verification Status */}
      <div className="flex items-center justify-between gap-2 pt-1 text-xs">
        {validation.checking ? (
          <span className="text-slate-400">Compiling trigger AST...</span>
        ) : validation.valid ? (
          <div className="flex items-center gap-1.5 text-emerald-400">
            <CheckCircle2 className="h-3.5 w-3.5" />
            <span>AST valid (sandboxed expr)</span>
            {validation.max_window && validation.max_window !== '0s' && (
              <Badge tone="emerald">window {validation.max_window}</Badge>
            )}
          </div>
        ) : (
          <div className="flex items-start gap-1.5 text-rose-400">
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span className="font-mono text-[11px]">{validation.error}</span>
          </div>
        )}
      </div>
    </div>
  )
}
