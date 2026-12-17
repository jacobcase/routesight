import { useEffect, useState } from 'react'
import {
  NavLink,
  Navigate,
  Route,
  Routes,
  useLocation,
} from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Database,
  FileCode2,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Network,
  Radio,
  ScrollText,
  Search,
  Zap,
} from 'lucide-react'
import { api } from './api/client'
import { CommandPalette } from './components/CommandPalette'
import { ErrorBoundary } from './components/ErrorBoundary'
import { RouteSightIcon } from './components/RouteSightIcon'
import { Badge, Button, Card, Input, Label, Tooltip } from './components/ui'
import { AuditTelemetryView } from './views/AuditTelemetryView'
import { ConfigEditorView } from './views/ConfigEditorView'
import { FleetView } from './views/FleetView'
import { OverviewView } from './views/OverviewView'
import { ProbeStudioView } from './views/ProbeStudioView'
import { SecurityToolsView } from './views/SecurityToolsView'
import { StoreInspectorView } from './views/StoreInspectorView'

interface ToastItem {
  id: number
  msg: string
  tone: 'emerald' | 'rose' | 'cyan'
}

const NAV_ITEMS = [
  { to: '/', end: true, matchPrefix: '/', label: 'Overview', desc: 'Cluster & rollout', tip: 'Cluster Raft status, fleet rollout progress, per-agent probe budgets, and active wire PSKs.', icon: LayoutDashboard },
  { to: '/studio/probes', end: false, matchPrefix: '/studio', label: 'Probe Studio', desc: 'Probes & triggers', tip: 'Visually design ICMP, UDP two-way, TCP, Path, and PMTUD probes, reactive trigger DAGs, test sets, and listeners.', icon: Zap },
  { to: '/fleet', end: false, matchPrefix: '/fleet', label: 'Fleet & Bundles', desc: 'Agents & wire IDs', tip: 'Inspect every agent’s rollout state, 24-bit wire sender ID, key epoch, and compiled AgentBundle.', icon: Network },
  { to: '/store/buckets', end: false, matchPrefix: '/store', label: 'bbolt Inspector', desc: 'All 8 state.db buckets', tip: 'Read-only atomic snapshot of all 8 CP bbolt buckets (replicated + host-local), HWM anti-rollback, and cert revocations.', icon: Database },
  { to: '/config/mesh', end: false, matchPrefix: '/config', label: 'YAML Editors', desc: 'Mesh & inventory', tip: 'Edit, validate, diff, and apply strict YAML 1.2 MeshConfig and named Inventory sources.', icon: FileCode2 },
  { to: '/security/psks', end: false, matchPrefix: '/security', label: 'Keys & Egress', desc: 'PSKs, egress & policy', tip: 'Rotate wire-HMAC PSKs, trace 4-layer egress IP decisions (incl. NAT64/IPv4-mapped), and inspect HostPolicy.', icon: KeyRound },
  { to: '/audit', end: false, matchPrefix: '/audit', label: 'Audit & Telemetry', desc: 'Audit log & VM/VL', tip: 'Review immutable hash-chained CP audit logs and live VictoriaMetrics / VictoriaLogs probe telemetry.', icon: ScrollText },
]

function resolveSection(pathname: string) {
  if (pathname === '/') return NAV_ITEMS[0]
  if (pathname.startsWith('/telemetry')) return NAV_ITEMS[6]
  return NAV_ITEMS.slice(1).find((i) => pathname.startsWith(i.matchPrefix)) || NAV_ITEMS[0]
}

export function App() {
  const qc = useQueryClient()
  const location = useLocation()
  const [sseConnected, setSseConnected] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [toasts, setToasts] = useState<ToastItem[]>([])

  // Global Cmd+K / Ctrl+K shortcut for Quick Jump Command Palette.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const sessionQuery = useQuery({
    queryKey: ['session'],
    queryFn: api.getSession,
    retry: false,
  })

  const currentSection = resolveSection(location.pathname)

  // Keep browser tab title & history entries meaningful.
  useEffect(() => {
    const suffix = location.pathname === '/' ? '' : ` · ${location.pathname.slice(1)}`
    document.title = `${currentSection.label}${suffix} — RouteSight`
  }, [currentSection.label, location.pathname])

  const addToast = (msg: string, tone: 'emerald' | 'rose' | 'cyan' = 'cyan') => {
    const id = Date.now() + Math.random()
    setToasts((prev) => [...prev, { id, msg, tone }])
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 5000)
  }

  // Live SSE auto-invalidation so mutations & CP updates propagate instantaneously.
  useEffect(() => {
    if (!sessionQuery.data?.authenticated) return
    const es = new EventSource('/api/v1/stream')
    es.addEventListener('connected', () => setSseConnected(true))
    es.addEventListener('update', () => {
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['psks'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      qc.invalidateQueries({ queryKey: ['mesh'] })
      qc.invalidateQueries({ queryKey: ['inventory'] })
      qc.invalidateQueries({ queryKey: ['host-policy'] })
      addToast('Control Plane state updated · refreshed live views', 'cyan')
    })
    es.onerror = () => setSseConnected(false)
    return () => {
      es.close()
      setSseConnected(false)
    }
  }, [sessionQuery.data?.authenticated, qc])

  if (sessionQuery.isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#080c14] text-xs text-slate-400">
        Connecting to RouteSight Control Plane...
      </div>
    )
  }

  const session = sessionQuery.data
  if (session && !session.authenticated) {
    if (session.auth_mode === 'token') {
      return (
        <LoginScreen
          onSuccess={() => {
            qc.invalidateQueries({ queryKey: ['session'] })
          }}
        />
      )
    }
    if (session.auth_mode === 'oidc') {
      return <OIDCLoginScreen redirectPath={location.pathname + location.search} />
    }
    if (session.auth_mode === 'forward_auth') {
      return <ProxyAuthDeniedScreen reason={session.deny_reason} />
    }
  }

  const canWrite = !!session?.capabilities.can_write
  const hasHostAdmin = !!session?.capabilities.has_host_admin

  return (
    <div className="flex min-h-screen bg-[#080c14] text-slate-100">
      {/* Left Navigation Sidebar */}
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-slate-800/90 bg-[#0a0f1a]">
        {/* Brand */}
        <NavLink
          to="/"
          className="flex items-center gap-2.5 border-b border-slate-800/80 px-4 py-4 transition-colors hover:bg-slate-900/50"
        >
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-400 to-indigo-500 text-slate-950 shadow-lg shadow-cyan-950/50">
            <RouteSightIcon className="h-8 w-8" />
          </div>
          <div>
            <div className="flex items-center gap-1.5 text-sm font-bold tracking-tight text-slate-100">
              RouteSight
              {session?.capabilities.demo_mode && <Badge tone="amber">DEMO</Badge>}
            </div>
            <div className="font-mono text-[10px] text-slate-500">
              {session?.cp_version?.version || '0.x-dev'} · web-ui
            </div>
          </div>
        </NavLink>

        {/* Real Link-Based Navigation */}
        <nav className="flex-1 space-y-1 overflow-y-auto p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const isSectionActive =
              item.matchPrefix === '/'
                ? location.pathname === '/'
                : location.pathname.startsWith(item.matchPrefix) ||
                  (item.matchPrefix === '/audit' && location.pathname.startsWith('/telemetry'))

            return (
              <Tooltip key={item.to} content={item.tip} side="right" className="w-full">
                <NavLink
                  to={item.to}
                  end={item.end}
                  className={`group flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left transition-all ${
                    isSectionActive
                      ? 'bg-cyan-500/12 text-cyan-200 shadow-[inset_2px_0_0_0_#22d3ee]'
                      : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isSectionActive ? 'text-cyan-400' : 'text-slate-500 group-hover:text-slate-300'
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold leading-tight">{item.label}</div>
                    <div className="truncate text-[10px] text-slate-500">{item.desc}</div>
                  </div>
                </NavLink>
              </Tooltip>
            )
          })}
        </nav>

        {/* Connection & Auth Footer */}
        <div className="space-y-2 border-t border-slate-800/80 p-3 text-[11px]">
          <div className="flex items-center justify-between">
            <Tooltip
              side="right"
              content={
                sseConnected
                  ? 'Connected to /api/v1/stream (Server-Sent Events). UI caches auto-refresh whenever the Control Plane generation changes.'
                  : 'SSE stream disconnected; falling back to periodic polling.'
              }
            >
              <span className="flex cursor-help items-center gap-1.5 text-slate-400">
                <Radio
                  className={`h-3 w-3 ${sseConnected ? 'text-emerald-400' : 'text-slate-600'}`}
                />
                {sseConnected ? 'Live SSE' : 'Polling'}
              </span>
            </Tooltip>
            <Tooltip
              side="right"
              content={
                canWrite
                  ? 'Your session has admin role and BFF writes are enabled. Mutations require CSRF protection and are audit-logged.'
                  : 'Read-only session (viewer role or --read-only BFF flag). All mutating actions are disabled.'
              }
            >
              <span>
                <Badge tone={canWrite ? 'emerald' : 'slate'}>
                  {canWrite ? 'write-enabled' : 'read-only'}
                </Badge>
              </span>
            </Tooltip>
          </div>
          <Tooltip
            side="right"
            content={`Active Control Plane endpoint: ${session?.cp_endpoint || 'admin.sock'}. Multi-CP configs automatically fail over to the Raft leader.`}
            className="w-full"
          >
            <div className="w-full truncate rounded-md bg-[#060a12] px-2 py-1 font-mono text-[10px] text-slate-400">
              {session?.cp_endpoint || 'admin.sock'}
            </div>
          </Tooltip>
          <div className="flex items-center justify-between text-slate-400">
            <span className="truncate font-mono text-[10px]">
              {session?.user?.username || 'operator'} ({session?.auth_mode})
            </span>
            {(session?.auth_mode === 'token' || session?.auth_mode === 'oidc') && (
              <Tooltip content="Sign out and clear your HttpOnly session cookie" side="right">
                <button
                  type="button"
                  onClick={async () => {
                    await api.logout()
                    qc.invalidateQueries({ queryKey: ['session'] })
                  }}
                  className="cursor-pointer text-slate-500 hover:text-rose-400"
                  aria-label="Sign out"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </Tooltip>
            )}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 overflow-x-hidden">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-[#0a0f1a]/60 px-6 py-4">
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold tracking-tight text-slate-100">
                {currentSection.label}
              </h1>
              <span className="hidden rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-500 sm:inline">
                {location.pathname}
                {location.search}
              </span>
            </div>
            <p className="text-xs text-slate-400">{currentSection.desc}</p>
          </div>
          <div className="flex items-center gap-2">
            <Tooltip content="Open keyboard Quick Jump (⌘K / Ctrl+K) to jump to any view, bbolt bucket, or fleet agent" side="bottom">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#080c14] px-2.5 py-1.5 text-xs text-slate-400 transition-colors hover:border-cyan-500/50 hover:text-slate-200"
              >
                <Search className="h-3.5 w-3.5 text-slate-500" />
                <span className="hidden sm:inline">Quick Jump</span>
                <kbd className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                  ⌘K
                </kbd>
              </button>
            </Tooltip>
            {hasHostAdmin && (
              <Tooltip
                side="bottom"
                content="Connected to the CP HostAdmin socket (local_uid). Enables verbatim 8-bucket bbolt inspection, HostPolicy viewing, Audit log reading, and certificate revocation."
              >
                <span>
                  <Badge tone="indigo">HostAdmin Connected</Badge>
                </span>
              </Tooltip>
            )}
            {session?.capabilities.demo_mode && (
              <Tooltip
                side="bottom"
                content="Running against an ephemeral in-process Control Plane with real bbolt, Raft, PSK rotation, and seeded multi-region fleet data."
              >
                <span>
                  <Badge tone="amber">Embedded Real CP + bbolt Sandbox</Badge>
                </span>
              </Tooltip>
            )}
          </div>
        </header>

        <div className="mx-auto max-w-[1440px] p-6">
          <ErrorBoundary resetKey={location.pathname + location.search}>
            <Routes>
              <Route path="/" element={<OverviewView />} />

              <Route path="/studio" element={<Navigate to="/studio/probes" replace />} />
              <Route
                path="/studio/:section"
                element={<ProbeStudioView canWrite={canWrite} onToast={addToast} />}
              />
              <Route
                path="/studio/:section/:itemName"
                element={<ProbeStudioView canWrite={canWrite} onToast={addToast} />}
              />

              <Route path="/fleet" element={<FleetView />} />
              <Route path="/fleet/:agentId" element={<FleetView />} />

              <Route path="/store" element={<Navigate to="/store/buckets" replace />} />
              <Route
                path="/store/:subTab"
                element={<StoreInspectorView canWrite={canWrite} onToast={addToast} />}
              />
              <Route
                path="/store/:subTab/:bucket"
                element={<StoreInspectorView canWrite={canWrite} onToast={addToast} />}
              />

              <Route path="/config" element={<Navigate to="/config/mesh" replace />} />
              <Route
                path="/config/:mode"
                element={<ConfigEditorView canWrite={canWrite} onToast={addToast} />}
              />
              <Route
                path="/config/:mode/:source"
                element={<ConfigEditorView canWrite={canWrite} onToast={addToast} />}
              />

              <Route path="/security" element={<Navigate to="/security/psks" replace />} />
              <Route
                path="/security/:tab"
                element={
                  <SecurityToolsView
                    canWrite={canWrite}
                    hasHostAdmin={hasHostAdmin}
                    onToast={addToast}
                  />
                }
              />

              <Route path="/audit" element={<AuditTelemetryView mode="audit" />} />
              <Route path="/telemetry" element={<AuditTelemetryView mode="telemetry" />} />

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </ErrorBoundary>
        </div>
      </main>

      {/* Quick Jump Command Palette */}
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />

      {/* Toast Stack */}
      <div className="fixed right-5 bottom-5 z-50 flex max-w-md flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`rounded-lg border px-4 py-2.5 text-xs shadow-xl backdrop-blur ${
              t.tone === 'emerald'
                ? 'border-emerald-500/40 bg-emerald-950/90 text-emerald-100'
                : t.tone === 'rose'
                ? 'border-rose-500/40 bg-rose-950/90 text-rose-100'
                : 'border-cyan-500/40 bg-slate-900/95 text-cyan-100'
            }`}
          >
            {t.msg}
          </div>
        ))}
      </div>
    </div>
  )
}

function LoginScreen({ onSuccess }: { onSuccess: () => void }) {
  const [username, setUsername] = useState('')
  const [token, setToken] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    try {
      await api.login(token, username)
      onSuccess()
    } catch (ex) {
      setErr((ex as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080c14] p-4">
      <Card className="w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
            <Lock className="h-4.5 w-4.5" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-slate-100">RouteSight Web UI</h1>
            <p className="text-xs text-slate-400">Sign in to access the Control Plane</p>
          </div>
        </div>
        <form onSubmit={submit} className="space-y-3.5">
          <div>
            <Label hint="recorded in audit reason">Operator Name</Label>
            <Input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="alice"
            />
          </div>
          <div>
            <Label>Access Token</Label>
            <Input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Admin or Viewer token"
              required
            />
          </div>
          {err && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
              {err}
            </div>
          )}
          <Button type="submit" variant="primary" className="w-full" disabled={busy}>
            {busy ? 'Signing in...' : 'Sign In'}
          </Button>
        </form>
      </Card>
    </div>
  )
}

function OIDCLoginScreen({ redirectPath }: { redirectPath: string }) {
  const params = new URLSearchParams(window.location.search)
  const authErr = params.get('auth_error')
  const safeRedirect = redirectPath.startsWith('/') && !redirectPath.startsWith('//') ? redirectPath : '/'
  const loginHref = `/api/v1/session/oidc/login?redirect=${encodeURIComponent(safeRedirect)}`

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080c14] p-4">
      <Card className="w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
            <Lock className="h-4.5 w-4.5" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-slate-100">RouteSight Web UI</h1>
            <p className="text-xs text-slate-400">Single Sign-On (OIDC + PKCE)</p>
          </div>
        </div>
        {authErr && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            {authErr === 'no_matching_role'
              ? 'Your SSO account authenticated, but is not a member of any configured RouteSight admin or viewer group.'
              : `Sign-in failed: ${authErr}`}
          </div>
        )}
        <a href={loginHref} className="block">
          <Button type="button" variant="primary" className="w-full">
            Sign in with SSO
          </Button>
        </a>
      </Card>
    </div>
  )
}

function ProxyAuthDeniedScreen({ reason }: { reason?: string }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080c14] p-4">
      <Card className="w-full max-w-md border-rose-500/35 p-6">
        <div className="mb-3 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-rose-500/15 text-rose-400">
            <Lock className="h-4.5 w-4.5" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-slate-100">Access Denied</h1>
            <p className="text-xs text-slate-400">Reverse-proxy authentication required</p>
          </div>
        </div>
        <p className="text-xs text-slate-300">
          This RouteSight UI instance requires authenticated requests from a trusted identity proxy.
        </p>
        {reason && (
          <div className="mt-3 rounded-lg bg-[#060a12] px-3 py-2 font-mono text-[11px] text-rose-300">
            reason: {reason}
          </div>
        )}
      </Card>
    </div>
  )
}
