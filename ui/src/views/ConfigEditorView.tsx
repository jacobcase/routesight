import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertCircle,
  CheckCircle2,
  FileCode2,
  FolderGit2,
  Plus,
  Rocket,
  RotateCcw,
  Trash2,
} from 'lucide-react'
import { api } from '../api/client'
import {
  Badge,
  Button,
  Card,
  CardHeader,
  CopyButton,
  Input,
  Tooltip,
  UnifiedDiffView,
} from '../components/ui'

export function ConfigEditorView({
  canWrite,
  onToast,
}: {
  canWrite: boolean
  onToast: (msg: string, tone?: 'emerald' | 'rose' | 'cyan') => void
}) {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { mode: urlMode, source: urlSource } = useParams<{ mode?: string; source?: string }>()
  const mode: 'mesh' | 'inventory' = urlMode === 'inventory' ? 'inventory' : 'mesh'

  // Mesh YAML editor state
  const meshQuery = useQuery({ queryKey: ['mesh'], queryFn: api.getMesh })
  const [meshYAML, setMeshYAML] = useState('')
  const [meshDirty, setMeshDirty] = useState(false)
  const [meshDiff, setMeshDiff] = useState<string | null>(null)
  const [meshVal, setMeshVal] = useState<{ valid: boolean; errors?: string[]; detail?: string } | null>(null)

  useEffect(() => {
    if (meshQuery.data && !meshDirty) {
      setMeshYAML(meshQuery.data.yaml || '')
    }
  }, [meshQuery.data, meshDirty])

  const valMeshMut = useMutation({
    mutationFn: () => api.validateMesh({ yaml: meshYAML }),
    onSuccess: (res) => {
      setMeshVal({
        valid: res.valid,
        errors: res.errors,
        detail: `${res.agent_count ?? 0} agents · ${res.total_instances ?? 0} instances`,
      })
    },
    onError: (e) => setMeshVal({ valid: false, errors: [(e as Error).message] }),
  })

  const diffMeshMut = useMutation({
    mutationFn: () => api.diffMesh({ yaml: meshYAML }),
    onSuccess: (res) => setMeshDiff(res.unified_diff || ''),
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  const applyMeshMut = useMutation({
    mutationFn: () =>
      api.applyMesh({ yaml: meshYAML, expected_generation: meshQuery.data?.generation }),
    onSuccess: (res) => {
      setMeshDirty(false)
      setMeshDiff(null)
      qc.invalidateQueries({ queryKey: ['mesh'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast(
        `Applied MeshConfig gen ${res.receipt?.generation ?? '?'} (seq #${res.receipt?.mutation_seq ?? '?'})`,
        'emerald'
      )
    },
    onError: (e) => onToast(`Mesh apply failed: ${(e as Error).message}`, 'rose'),
  })

  // Inventory editor state
  const invQuery = useQuery({ queryKey: ['inventory'], queryFn: api.getInventory })
  const [selectedSource, setSelectedSource] = useState<string>(urlSource || '')
  const [newSourceName, setNewSourceName] = useState('')
  const [confirmDeleteSrc, setConfirmDeleteSrc] = useState<string | null>(null)
  const [invYAML, setInvYAML] = useState('')
  const [invDirty, setInvDirty] = useState(false)
  const [invDiff, setInvDiff] = useState<{
    diff: string
    added?: string[]
    removed?: string[]
  } | null>(null)

  useEffect(() => {
    if (urlSource && urlSource !== selectedSource) {
      setSelectedSource(urlSource)
      setInvDirty(false)
      setInvDiff(null)
    }
  }, [urlSource, selectedSource])

  useEffect(() => {
    const sources = invQuery.data?.sources || []
    if (!selectedSource && !urlSource && sources.length > 0) {
      setSelectedSource(sources[0].name)
    }
  }, [invQuery.data, selectedSource, urlSource])

  useEffect(() => {
    if (!invDirty && selectedSource && invQuery.data) {
      const found = invQuery.data.sources.find((s) => s.name === selectedSource)
      if (found) {
        setInvYAML(found.yaml)
      }
    }
  }, [selectedSource, invQuery.data, invDirty])

  const diffInvMut = useMutation({
    mutationFn: () => api.diffInventory(selectedSource, { yaml: invYAML }),
    onSuccess: (res) =>
      setInvDiff({
        diff: res.unified_diff || '',
        added: res.added_agents,
        removed: res.removed_agents,
      }),
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  const applyInvMut = useMutation({
    mutationFn: () =>
      api.applyInventory(selectedSource, {
        yaml: invYAML,
        expected_generation: invQuery.data?.generation,
      }),
    onSuccess: (res) => {
      setInvDirty(false)
      setInvDiff(null)
      qc.invalidateQueries({ queryKey: ['inventory'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['overview'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      qc.invalidateQueries({ queryKey: ['audit'] })
      onToast(
        `Applied inventory/${selectedSource} (${res.agent_count} agents, seq #${res.receipt?.mutation_seq ?? '?'})`,
        'emerald'
      )
    },
    onError: (e) => onToast(`Inventory apply failed: ${(e as Error).message}`, 'rose'),
  })

  const deleteSrcMut = useMutation({
    mutationFn: (src: string) => api.deleteInventorySource(src),
    onSuccess: (_, src) => {
      setSelectedSource('')
      setInvDirty(false)
      qc.invalidateQueries({ queryKey: ['inventory'] })
      qc.invalidateQueries({ queryKey: ['agents'] })
      qc.invalidateQueries({ queryKey: ['store'] })
      onToast(`Deleted inventory source "${src}"`, 'cyan')
    },
    onError: (e) => onToast((e as Error).message, 'rose'),
  })

  return (
    <div className="space-y-5">
      <div className="inline-flex rounded-lg border border-slate-800 bg-[#0d1320] p-1">
        <Link
          to="/config/mesh"
          className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
            mode === 'mesh' ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileCode2 className="h-3.5 w-3.5" />
          MeshConfig YAML (gen {meshQuery.data?.generation ?? 0})
        </Link>
        <Link
          to={selectedSource ? `/config/inventory/${encodeURIComponent(selectedSource)}` : '/config/inventory'}
          className={`flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium ${
            mode === 'inventory'
              ? 'bg-cyan-500/15 text-cyan-300'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <FolderGit2 className="h-3.5 w-3.5" />
          Inventory Sources ({(invQuery.data?.sources || []).length})
        </Link>
      </div>

      {mode === 'mesh' ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-7">
            <CardHeader
              title="MeshConfig YAML"
              subtitle="Strict YAML 1.2 (lowercase true/false, KnownFields enforced · Cmd+Enter to Diff)"
              help="Single authoritative mesh policy document defining probes, listeners, triggers, test sets, egress policy, and limits. Validated against HostPolicy ceilings before commit."
              action={
                <div className="flex flex-wrap items-center gap-2">
                  {meshDirty && <Badge tone="amber">Unsaved</Badge>}
                  {meshDirty && (
                    <Tooltip content="Discard local edits and restore the active CP MeshConfig YAML">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setMeshYAML(meshQuery.data?.yaml || '')
                          setMeshDirty(false)
                          setMeshDiff(null)
                        }}
                      >
                        <RotateCcw className="h-3.5 w-3.5" /> Revert
                      </Button>
                    </Tooltip>
                  )}
                  <CopyButton text={meshYAML} />
                  <Tooltip content="Run full CP cross-object validation & capacity checks without writing state">
                    <Button size="sm" onClick={() => valMeshMut.mutate()}>
                      Validate
                    </Button>
                  </Tooltip>
                  <Tooltip content="Preview unified YAML diff against the live Control Plane generation (⌘Enter / Ctrl+Enter)">
                    <Button size="sm" onClick={() => diffMeshMut.mutate()}>
                      Diff
                    </Button>
                  </Tooltip>
                  <Tooltip
                    content={
                      canWrite
                        ? 'Commit MeshConfig via Raft with optimistic-concurrency generation check and push updated bundles to agents'
                        : 'Admin role & write-enabled BFF required to apply changes'
                    }
                  >
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={!canWrite || applyMeshMut.isPending}
                      onClick={() => applyMeshMut.mutate()}
                    >
                      <Rocket className="h-3.5 w-3.5" /> Apply
                    </Button>
                  </Tooltip>
                </div>
              }
            />
            <div className="p-4">
              <textarea
                value={meshYAML}
                onChange={(e) => {
                  setMeshYAML(e.target.value)
                  setMeshDirty(true)
                }}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                    e.preventDefault()
                    diffMeshMut.mutate()
                  }
                }}
                spellCheck={false}
                rows={26}
                className="w-full rounded-lg border border-slate-800 bg-[#060a12] p-3.5 font-mono text-xs leading-relaxed text-slate-200 outline-none focus:border-cyan-500/60"
              />
            </div>
          </Card>

          <div className="space-y-5 lg:col-span-5">
            {meshVal && (
              <Card>
                <CardHeader title="Validation Result" />
                <div className="p-4 text-xs">
                  {meshVal.valid ? (
                    <div className="flex items-center gap-2 text-emerald-400">
                      <CheckCircle2 className="h-4 w-4" />
                      <span>Valid MeshConfig · {meshVal.detail}</span>
                    </div>
                  ) : (
                    <div className="space-y-1.5 text-rose-300">
                      <div className="flex items-center gap-1.5 font-semibold text-rose-400">
                        <AlertCircle className="h-4 w-4" /> Validation Errors
                      </div>
                      {(meshVal.errors || []).map((err, i) => (
                        <div key={i} className="rounded bg-rose-500/10 p-2 font-mono text-[11px]">
                          {err}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </Card>
            )}

            <Card>
              <CardHeader
                title="Live Unified Diff"
                subtitle="Click Diff to compare against active CP mesh_yaml"
              />
              <div className="p-4">
                {meshDiff !== null ? (
                  <UnifiedDiffView diff={meshDiff} />
                ) : (
                  <div className="py-10 text-center text-xs text-slate-500">
                    Click <strong className="text-slate-300">Diff</strong> to preview changes before
                    committing.
                  </div>
                )}
              </div>
            </Card>
          </div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Source list */}
          <Card className="lg:col-span-3">
            <CardHeader
              title="Named Sources"
              subtitle={`inventory_gen=${invQuery.data?.generation ?? 0}`}
              help="Split dynamic agent fleets (e.g. Kubernetes clusters, NetBox, edge PoPs) into up to 64 independent inventory/<source> documents."
            />
            <div className="border-b border-slate-800/80 p-3">
              <div className="flex gap-1.5">
                <Input
                  value={newSourceName}
                  onChange={(e) => setNewSourceName(e.target.value)}
                  placeholder="new-source"
                  className="font-mono"
                />
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    const name = newSourceName.trim()
                    if (!name) return
                    setSelectedSource(name)
                    setInvYAML(`kind: Inventory\nschema_version: 1\nagents:\n  new-agent-01:\n    labels:\n      role: edge\n    advertised_endpoints:\n      default:\n        address: "10.90.0.10"\n`)
                    setInvDirty(true)
                    setNewSourceName('')
                    navigate(`/config/inventory/${encodeURIComponent(name)}`)
                  }}
                >
                  <Plus className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
            <div className="divide-y divide-slate-800/60 p-2">
              {(invQuery.data?.sources || []).map((s) => (
                <Link
                  key={s.name}
                  to={`/config/inventory/${encodeURIComponent(s.name)}`}
                  onClick={() => {
                    setSelectedSource(s.name)
                    setInvDirty(false)
                    setInvDiff(null)
                  }}
                  className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-xs ${
                    selectedSource === s.name
                      ? 'bg-cyan-500/15 text-cyan-200'
                      : 'text-slate-300 hover:bg-slate-800/40'
                  }`}
                >
                  <span className="font-mono font-semibold">{s.name}</span>
                  <Badge tone={selectedSource === s.name ? 'cyan' : 'slate'}>
                    {s.agent_count} agents
                  </Badge>
                </Link>
              ))}
            </div>
          </Card>

          {/* Source YAML editor */}
          <Card className="lg:col-span-5">
            <CardHeader
              title={selectedSource ? `inventory/${selectedSource}` : 'Select Inventory Source'}
              action={
                selectedSource && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {invDirty && <Badge tone="amber">Unsaved</Badge>}
                    {invDirty && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          const found = invQuery.data?.sources.find((s) => s.name === selectedSource)
                          if (found) setInvYAML(found.yaml)
                          setInvDirty(false)
                          setInvDiff(null)
                        }}
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                      </Button>
                    )}
                    <Button size="sm" onClick={() => diffInvMut.mutate()}>
                      Diff
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={!canWrite || applyInvMut.isPending}
                      onClick={() => applyInvMut.mutate()}
                    >
                      <Rocket className="h-3.5 w-3.5" /> Apply
                    </Button>
                    {confirmDeleteSrc === selectedSource ? (
                      <div className="flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2 py-0.5">
                        <span className="text-[11px] text-rose-200">Delete?</span>
                        <Button
                          size="sm"
                          variant="danger"
                          disabled={deleteSrcMut.isPending}
                          onClick={() => {
                            const target = selectedSource
                            setConfirmDeleteSrc(null)
                            deleteSrcMut.mutate(target)
                          }}
                        >
                          Yes
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setConfirmDeleteSrc(null)}
                        >
                          No
                        </Button>
                      </div>
                    ) : (
                      <Button
                        size="sm"
                        variant="danger"
                        disabled={!canWrite || deleteSrcMut.isPending}
                        onClick={() => setConfirmDeleteSrc(selectedSource)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                )
              }
            />
            <div className="p-4">
              <textarea
                value={invYAML}
                onChange={(e) => {
                  setInvYAML(e.target.value)
                  setInvDirty(true)
                }}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && selectedSource) {
                    e.preventDefault()
                    diffInvMut.mutate()
                  }
                }}
                spellCheck={false}
                rows={22}
                className="w-full rounded-lg border border-slate-800 bg-[#060a12] p-3.5 font-mono text-xs leading-relaxed text-slate-200 outline-none focus:border-cyan-500/60"
              />
            </div>
          </Card>

          {/* Inventory diff */}
          <Card className="lg:col-span-4">
            <CardHeader title="Inventory Diff" subtitle="Added / removed agents & YAML delta" />
            <div className="space-y-3 p-4">
              {invDiff ? (
                <>
                  <div className="flex flex-wrap gap-2">
                    {(invDiff.added || []).map((a) => (
                      <Badge key={a} tone="emerald">
                        + {a}
                      </Badge>
                    ))}
                    {(invDiff.removed || []).map((a) => (
                      <Badge key={a} tone="rose">
                        - {a}
                      </Badge>
                    ))}
                  </div>
                  <UnifiedDiffView diff={invDiff.diff} />
                </>
              ) : (
                <div className="py-10 text-center text-xs text-slate-500">
                  Edit an inventory source and click <strong className="text-slate-300">Diff</strong>.
                </div>
              )}
            </div>
          </Card>
        </div>
      )}
    </div>
  )
}
