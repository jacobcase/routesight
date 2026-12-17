import type {
  AgentBundleResponse,
  AgentsResponse,
  ApplyMeshResponse,
  AuditResponse,
  DiffMeshResponse,
  EgressExplainResponse,
  HostPolicyResponse,
  InventoryDTO,
  InventoryResponse,
  MeshDTO,
  MeshResponse,
  MutationReceipt,
  OverviewResponse,
  PSKMetadata,
  SessionInfo,
  StoreInspectionResponse,
  TelemetryResponse,
  ValidateMeshResponse,
} from './types'

export class APIError extends Error {
  status: number
  reason: string
  metadata?: Record<string, string>

  constructor(status: number, reason: string, message: string, metadata?: Record<string, string>) {
    super(message)
    this.status = status
    this.reason = reason
    this.metadata = metadata
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  const method = (init?.method || 'GET').toUpperCase()
  if (method !== 'GET' && method !== 'HEAD') {
    headers.set('X-RouteSight-CSRF', '1')
    if (init?.body && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
  })

  const text = await res.text()
  let parsed: unknown = null
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = text
    }
  }

  if (!res.ok) {
    const errObj = (parsed as { error?: { reason?: string; message?: string; metadata?: Record<string, string> } })?.error
    throw new APIError(
      res.status,
      errObj?.reason || `HTTP_${res.status}`,
      errObj?.message || (typeof parsed === 'string' ? parsed : res.statusText),
      errObj?.metadata
    )
  }

  return parsed as T
}

export const api = {
  getSession: () => request<SessionInfo>('/api/v1/session'),
  login: (token: string, username?: string) =>
    request<{ authenticated: boolean }>('/api/v1/session/login', {
      method: 'POST',
      body: JSON.stringify({ token, username }),
    }),
  logout: () => request<{ ok: boolean }>('/api/v1/session/logout', { method: 'POST' }),

  getOverview: () => request<OverviewResponse>('/api/v1/overview'),
  getStore: () => request<StoreInspectionResponse>('/api/v1/store'),
  getAgents: () => request<AgentsResponse>('/api/v1/agents'),
  getAgentBundle: (id: string) =>
    request<AgentBundleResponse>(`/api/v1/agents/${encodeURIComponent(id)}/bundle`),

  getMesh: () => request<MeshResponse>('/api/v1/mesh'),
  validateMesh: (payload: { yaml?: string; mesh?: MeshDTO }) =>
    request<ValidateMeshResponse>('/api/v1/mesh/validate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  diffMesh: (payload: { yaml?: string; mesh?: MeshDTO }) =>
    request<DiffMeshResponse>('/api/v1/mesh/diff', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  applyMesh: (payload: { yaml?: string; mesh?: MeshDTO; expected_generation?: number; dry_run?: boolean }) =>
    request<ApplyMeshResponse>('/api/v1/mesh/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  validateTriggerExpr: (condition: string, max_window?: string) =>
    request<{ valid: boolean; max_window?: string; error?: string }>('/api/v1/triggers/validate', {
      method: 'POST',
      body: JSON.stringify({ condition, max_window }),
    }),

  getInventory: () => request<InventoryResponse>('/api/v1/inventory'),
  diffInventory: (source: string, payload: { yaml?: string; inventory?: InventoryDTO }) =>
    request<{
      has_changes: boolean
      current_generation: number
      unified_diff: string
      added_agents?: string[]
      removed_agents?: string[]
      yaml: string
    }>(`/api/v1/inventory/${encodeURIComponent(source)}/diff`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  applyInventory: (
    source: string,
    payload: { yaml?: string; inventory?: InventoryDTO; expected_generation?: number; dry_run?: boolean }
  ) =>
    request<{
      receipt?: MutationReceipt
      changed: boolean
      agent_count: number
      warnings?: string[]
      yaml: string
    }>(`/api/v1/inventory/${encodeURIComponent(source)}/apply`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteInventorySource: (source: string) =>
    request<{ receipt?: MutationReceipt; deleted: boolean; warnings?: string[] }>(
      `/api/v1/inventory/${encodeURIComponent(source)}`,
      { method: 'DELETE' }
    ),
  deleteInventoryAgent: (source: string, agent: string) =>
    request<{ receipt?: MutationReceipt; deleted: boolean; warnings?: string[] }>(
      `/api/v1/inventory/${encodeURIComponent(source)}/agents/${encodeURIComponent(agent)}`,
      { method: 'DELETE' }
    ),

  listPSKs: () => request<{ psk_generation: number; keys: PSKMetadata[] }>('/api/v1/psks'),
  rotatePSK: (reason: string, expected_generation?: number) =>
    request<{ receipt?: MutationReceipt; new_primary: PSKMetadata }>('/api/v1/psks/rotate', {
      method: 'POST',
      body: JSON.stringify({ reason, expected_generation }),
    }),
  emergencyRevokePSK: (key_id: number, reason: string) =>
    request<{ receipt?: MutationReceipt; replacement_primary: PSKMetadata }>('/api/v1/psks/emergency-revoke', {
      method: 'POST',
      body: JSON.stringify({ key_id, reason }),
    }),

  explainEgress: (addresses: string[]) =>
    request<EgressExplainResponse>('/api/v1/egress/explain', {
      method: 'POST',
      body: JSON.stringify({ addresses }),
    }),

  getHostPolicy: () => request<HostPolicyResponse>('/api/v1/host-policy'),
  revokeCert: (cert_serial_hex: string, reason: string) =>
    request<{ receipt?: MutationReceipt; cert_serial_hex: string }>('/api/v1/host-admin/revoke-cert', {
      method: 'POST',
      body: JSON.stringify({ cert_serial_hex, reason }),
    }),

  inspectAudit: (params?: { rpc?: string; principal?: string; limit?: number }) => {
    const qs = new URLSearchParams()
    if (params?.rpc) qs.set('rpc', params.rpc)
    if (params?.principal) qs.set('principal', params.principal)
    if (params?.limit) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<AuditResponse>(`/api/v1/audit${suffix}`)
  },

  getTelemetry: () => request<TelemetryResponse>('/api/v1/telemetry/summary'),
}
