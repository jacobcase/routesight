import React, { useCallback, useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Check, Copy, HelpCircle, X } from 'lucide-react'

export function Tooltip({
  content,
  children,
  side = 'top',
  maxWidth = 270,
  className = '',
}: {
  content?: React.ReactNode
  children: React.ReactNode
  side?: 'top' | 'bottom' | 'left' | 'right'
  maxWidth?: number
  className?: string
}) {
  const [open, setOpen] = useState(false)
  const [coords, setCoords] = useState<{ top: number; left: number; actualSide: 'top' | 'bottom' | 'left' | 'right' } | null>(null)
  const triggerRef = useRef<HTMLSpanElement>(null)
  const timerRef = useRef<number | null>(null)
  const tooltipId = useId()

  const computePos = useCallback(() => {
    const el = triggerRef.current
    if (!el) return
    const r = el.getBoundingClientRect()
    const pad = 12
    const gap = 8

    let actualSide = side
    if (side === 'top' && r.top < 96) actualSide = 'bottom'
    else if (side === 'bottom' && window.innerHeight - r.bottom < 96) actualSide = 'top'
    else if (side === 'right' && window.innerWidth - r.right < maxWidth + 24) actualSide = 'left'
    else if (side === 'left' && r.left < maxWidth + 24) actualSide = 'right'

    let top = 0
    let left = 0
    if (actualSide === 'top') {
      top = r.top - gap
      left = Math.max(pad + maxWidth / 2, Math.min(window.innerWidth - pad - maxWidth / 2, r.left + r.width / 2))
    } else if (actualSide === 'bottom') {
      top = r.bottom + gap
      left = Math.max(pad + maxWidth / 2, Math.min(window.innerWidth - pad - maxWidth / 2, r.left + r.width / 2))
    } else if (actualSide === 'right') {
      top = Math.max(pad + 20, Math.min(window.innerHeight - pad - 20, r.top + r.height / 2))
      left = r.right + gap
    } else {
      top = Math.max(pad + 20, Math.min(window.innerHeight - pad - 20, r.top + r.height / 2))
      left = r.left - gap
    }
    setCoords({ top, left, actualSide })
  }, [side, maxWidth])

  const show = useCallback(
    (immediate = false) => {
      if (!content) return
      if (timerRef.current !== null) window.clearTimeout(timerRef.current)
      if (immediate) {
        computePos()
        setOpen(true)
      } else {
        timerRef.current = window.setTimeout(() => {
          computePos()
          setOpen(true)
        }, 140)
      }
    },
    [content, computePos]
  )

  const hide = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
    setOpen(false)
  }, [])

  useEffect(() => {
    if (!open) return
    const onScrollOrResize = () => computePos()
    window.addEventListener('scroll', onScrollOrResize, true)
    window.addEventListener('resize', onScrollOrResize)
    return () => {
      window.removeEventListener('scroll', onScrollOrResize, true)
      window.removeEventListener('resize', onScrollOrResize)
    }
  }, [open, computePos])

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current)
    }
  }, [])

  if (!content) return <>{children}</>

  const transform =
    coords?.actualSide === 'top'
      ? 'translate(-50%, -100%)'
      : coords?.actualSide === 'bottom'
      ? 'translate(-50%, 0)'
      : coords?.actualSide === 'right'
      ? 'translate(0, -50%)'
      : 'translate(-100%, -50%)'

  return (
    <span
      ref={triggerRef}
      aria-describedby={open ? tooltipId : undefined}
      onMouseEnter={() => show(false)}
      onMouseLeave={hide}
      onFocus={() => show(true)}
      onBlur={hide}
      className={`inline-flex items-center ${className}`}
    >
      {children}
      {open &&
        coords &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            id={tooltipId}
            role="tooltip"
            style={{
              position: 'fixed',
              top: coords.top,
              left: coords.left,
              transform,
              maxWidth,
            }}
            className="pointer-events-none z-[100] rounded-lg border border-slate-700/90 bg-slate-950/95 px-2.5 py-2 text-[11px] font-normal leading-relaxed text-slate-200 normal-case tracking-normal shadow-2xl shadow-black/70 backdrop-blur-sm"
          >
            {content}
          </div>,
          document.body
        )}
    </span>
  )
}

export function HelpTip({
  text,
  side = 'top',
  className = '',
}: {
  text: React.ReactNode
  side?: 'top' | 'bottom' | 'left' | 'right'
  className?: string
}) {
  return (
    <Tooltip content={text} side={side}>
      <span
        tabIndex={0}
        aria-label="Help"
        onClick={(e) => e.stopPropagation()}
        className={`inline-flex cursor-help items-center text-slate-500 transition-colors hover:text-cyan-400 focus:text-cyan-400 focus:outline-none ${className}`}
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </span>
    </Tooltip>
  )
}

export function Card({
  children,
  className = '',
}: {
  children: React.ReactNode
  className?: string
}) {
  return (
    <div
      className={`rounded-xl border border-slate-800/90 bg-[#0d1320] shadow-[0_1px_0_0_rgba(255,255,255,0.03)_inset] ${className}`}
    >
      {children}
    </div>
  )
}

export function CardHeader({
  title,
  subtitle,
  help,
  action,
  icon,
}: {
  title: string
  subtitle?: string
  help?: React.ReactNode
  action?: React.ReactNode
  icon?: React.ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-3.5">
      <div className="flex items-center gap-2.5">
        {icon && <div className="text-cyan-400">{icon}</div>}
        <div>
          <div className="flex items-center gap-1.5">
            <h3 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h3>
            {help && <HelpTip text={help} />}
          </div>
          {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
        </div>
      </div>
      {action && <div className="flex items-center gap-2">{action}</div>}
    </div>
  )
}

type BadgeTone = 'slate' | 'cyan' | 'emerald' | 'amber' | 'rose' | 'violet' | 'indigo'

const toneClasses: Record<BadgeTone, string> = {
  slate: 'border-slate-700/80 bg-slate-800/70 text-slate-300',
  cyan: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  rose: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  violet: 'border-violet-500/30 bg-violet-500/10 text-violet-300',
  indigo: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
}

export function Badge({
  children,
  tone = 'slate',
  className = '',
}: {
  children: React.ReactNode
  tone?: BadgeTone
  className?: string
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium leading-tight ${toneClasses[tone]} ${className}`}
    >
      {children}
    </span>
  )
}

export function Button({
  children,
  variant = 'secondary',
  size = 'md',
  className = '',
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost'
  size?: 'sm' | 'md'
}) {
  const vCls = {
    primary:
      'bg-cyan-500 text-slate-950 hover:bg-cyan-400 font-semibold border border-cyan-400/50 shadow-sm shadow-cyan-950/50',
    secondary:
      'bg-slate-800/90 text-slate-200 hover:bg-slate-700/90 border border-slate-700/90',
    danger:
      'bg-rose-500/15 text-rose-300 hover:bg-rose-500/25 border border-rose-500/40',
    ghost: 'bg-transparent text-slate-300 hover:bg-slate-800/70 border border-transparent',
  }[variant]
  const sCls = size === 'sm' ? 'px-2.5 py-1 text-xs rounded-lg' : 'px-3.5 py-1.5 text-xs rounded-lg'
  return (
    <button
      className={`inline-flex cursor-pointer items-center justify-center gap-1.5 transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${vCls} ${sCls} ${className}`}
      {...props}
    >
      {children}
    </button>
  )
}

export function StatTile({
  label,
  value,
  sub,
  help,
  tone = 'slate',
  icon,
}: {
  label: string
  value: React.ReactNode
  sub?: React.ReactNode
  help?: React.ReactNode
  tone?: BadgeTone
  icon?: React.ReactNode
}) {
  const accent = {
    slate: 'text-slate-100',
    cyan: 'text-cyan-300',
    emerald: 'text-emerald-300',
    amber: 'text-amber-300',
    rose: 'text-rose-300',
    violet: 'text-violet-300',
    indigo: 'text-indigo-300',
  }[tone]
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-slate-400">
          {label}
          {help && <HelpTip text={help} />}
        </span>
        {icon && <span className="text-slate-500">{icon}</span>}
      </div>
      <div className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${accent}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-400">{sub}</div>}
    </Card>
  )
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard?.writeText(text)
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      }}
      className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-700/80 bg-slate-800/70 px-2 py-1 text-[11px] text-slate-300 transition-colors hover:bg-slate-700"
    >
      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
      {copied ? 'Copied' : label}
    </button>
  )
}

export function CodeBlock({
  code,
  maxHeight = '420px',
  className = '',
}: {
  code: string
  maxHeight?: string
  className?: string
}) {
  return (
    <pre
      style={{ maxHeight }}
      className={`overflow-auto rounded-lg border border-slate-800 bg-[#070b12] p-3.5 font-mono text-xs leading-relaxed text-slate-200 ${className}`}
    >
      <code>{code}</code>
    </pre>
  )
}

export function UnifiedDiffView({ diff }: { diff: string }) {
  if (!diff.trim()) {
    return (
      <div className="rounded-lg border border-slate-800 bg-[#070b12] p-4 text-center text-xs text-slate-400">
        No changes detected compared to the active Control Plane generation.
      </div>
    )
  }
  const lines = diff.split('\n')
  return (
    <div className="max-h-[380px] overflow-auto rounded-lg border border-slate-800 bg-[#070b12] font-mono text-xs leading-relaxed">
      {lines.map((line, idx) => {
        let cls = 'text-slate-300 px-3 py-0.5'
        if (line.startsWith('+++') || line.startsWith('---')) {
          cls = 'text-slate-400 bg-slate-900/70 px-3 py-0.5 font-semibold'
        } else if (line.startsWith('@@')) {
          cls = 'text-cyan-300 bg-cyan-950/30 px-3 py-0.5'
        } else if (line.startsWith('+')) {
          cls = 'text-emerald-300 bg-emerald-500/10 px-3 py-0.5'
        } else if (line.startsWith('-')) {
          cls = 'text-rose-300 bg-rose-500/10 px-3 py-0.5'
        }
        return (
          <div key={idx} className={`whitespace-pre ${cls}`}>
            {line || ' '}
          </div>
        )
      })}
    </div>
  )
}

export function SlideOver({
  open,
  onClose,
  title,
  subtitle,
  children,
  width = 'max-w-3xl',
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  children: React.ReactNode
  width?: string
}) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-[2px]">
      <div className="fixed inset-0" onClick={onClose} />
      <div
        className={`relative z-10 flex h-full w-full ${width} flex-col border-l border-slate-800 bg-[#0b101c] shadow-2xl`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">{title}</h2>
            {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  )
}

export function Input({
  className = '',
  ...props
}: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={`w-full rounded-lg border border-slate-700/90 bg-[#070b12] px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500/70 focus:ring-1 focus:ring-cyan-500/30 ${className}`}
      {...props}
    />
  )
}

export function Select({
  className = '',
  ...props
}: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={`w-full rounded-lg border border-slate-700/90 bg-[#070b12] px-3 py-1.5 text-xs text-slate-100 outline-none transition-colors focus:border-cyan-500/70 focus:ring-1 focus:ring-cyan-500/30 ${className}`}
      {...props}
    />
  )
}

export function Label({
  children,
  hint,
  help,
}: {
  children: React.ReactNode
  hint?: string
  help?: React.ReactNode
}) {
  return (
    <label className="mb-1 flex items-center justify-between gap-2 text-[11px] font-medium text-slate-300">
      <span className="flex items-center gap-1.5">
        {children}
        {help && <HelpTip text={help} />}
      </span>
      {hint && <span className="font-normal text-slate-500">{hint}</span>}
    </label>
  )
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes < 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

export function formatRelativeUnix(unixSec: number): string {
  if (!unixSec) return 'never'
  const diff = Math.floor(Date.now() / 1000) - unixSec
  if (diff < 5) return 'just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

export const PROBE_TYPE_META: Record<
  string,
  { label: string; short: string; tone: BadgeTone; desc: string }
> = {
  icmp: {
    label: 'ICMP Echo',
    short: 'ICMP',
    tone: 'cyan',
    desc: 'IPv4/IPv6 echo with masked Echo.ID demux & anomaly events',
  },
  udp_twoway: {
    label: 'UDP Two-Way',
    short: 'UDP-2W',
    tone: 'emerald',
    desc: 'Authenticated HMAC-SHA256 OWD, IPDV jitter & directional loss',
  },
  tcp: {
    label: 'TCP / TLS',
    short: 'TCP',
    tone: 'indigo',
    desc: 'Connect latency, TLS handshake & optional authenticated app-ping',
  },
  path: {
    label: 'Path Analysis',
    short: 'PATH',
    tone: 'amber',
    desc: 'ECMP-aware traceroute & hop change detection',
  },
  pmtud: {
    label: 'PMTUD Sweep',
    short: 'PMTUD',
    tone: 'violet',
    desc: 'Binary-search path MTU discovery across min..max MTU',
  },
}
