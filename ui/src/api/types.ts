export interface SessionInfo {
  authenticated: boolean
  user?: {
    username: string
    email?: string
    role: 'admin' | 'viewer' | string
    auth_mode: string
    expires_at?: string
  }
  auth_mode: 'loopback' | 'token' | 'forward_auth' | 'oidc' | string
  deny_reason?: string
  capabilities: {
    can_write: boolean
    read_only_mode: boolean
    has_host_admin: boolean
    has_vm: boolean
    has_vl: boolean
    demo_mode: boolean
  }
  cp_endpoint: string
  cp_version?: {
    version?: string
    git_commit?: string
    go_version?: string
    api_schema_version?: number
    feature_level?: number
  }
}

export interface CPStatus {
  node_id?: string
  raft_state?: string
  leader_id?: string
  leader_address?: string
  serving?: boolean
  safe_mode?: boolean
  safe_mode_reasons?: Record<string, string>
  mesh_generation?: number
  inventory_generation?: number
  psk_generation?: number
  host_policy_serial?: number
  applied_index?: number
  feature_level?: number
  registered_agents?: number
  dangling_references?: string[]
}

export interface ClusterMember {
  node_id: string
  address: string
  suffrage: string
  is_leader: boolean
}

export interface ClusterStatus {
  node_id?: string
  raft_state?: string
  leader_id?: string
  leader_address?: string
  term?: number
  last_index?: number
  applied_index?: number
  cluster_epoch?: string
  feature_level?: number
  members?: ClusterMember[]
}

export interface PSKMetadata {
  key_id: number
  fingerprint: string
  state: 'primary' | 'secondary' | 'revoked' | string
  created_generation: number
}

export interface MutationReceipt {
  mutation_seq?: number
  audit_request_hash?: string
  generation?: number
}

export interface OverviewResponse {
  status: CPStatus
  version?: SessionInfo['cp_version']
  cluster?: ClusterStatus | null
  fleet: {
    total: number
    current: number
    stale: number
    never_polled: number
    disabled: number
  }
  mesh_counts: Record<string, number>
  inventory_sources?: Array<{ name: string; agent_count: number }>
  psks?: PSKMetadata[]
  plan?: PlanSummary | null
}

// --- Full bbolt Store Inspection ---

export interface StoreBucketEntry {
  key: string
  value_kind: 'uint64' | 'string' | 'yaml' | 'json' | 'bool' | 'redacted' | string
  value_text: string
  size_bytes: number
  redacted?: boolean
}

export interface StoreBucketView {
  name: string
  replicated?: boolean
  key_count?: number
  total_bytes?: number
  entries?: StoreBucketEntry[]
}

export interface StoreInspectionResponse {
  source: 'host_admin_direct' | 'control_plane_synthesized'
  meta?: {
    applied_index?: number
    mesh_generation?: number
    inventory_generation?: number
    psk_generation?: number
    mutation_seq?: number
    feature_level?: number
    cluster_epoch?: string
    next_agent_num_id?: number
    next_psk_id?: number
  }
  local_meta?: {
    hwm_generation?: number
    external_hwm_generation?: number
    external_hwm_applied_index?: number
    joining?: boolean
    recovery_pending?: boolean
    state_db_path?: string
    state_db_size_bytes?: number
  } | null
  buckets: StoreBucketView[]
  agent_registry: Array<{
    agent_id: string
    sender_agent_id: number
    key_epoch: number
  }>
  agent_runtime: Array<{
    agent_id: string
    last_seen_version_token: string
    last_seen_unix: number
  }>
  local_revocations: Array<{
    cert_serial_hex: string
    reason: string
  }>
  psks: PSKMetadata[]
}

// --- Agents & Bundles ---

export interface AdvertisedEndpoint {
  address: string
  port?: number
}

export interface EnrichedAgent {
  agent_id: string
  sender_agent_id: number
  key_epoch: number
  bundle_version_token: string
  last_seen_version_token: string
  last_seen_unix: number
  probe_count: number
  listener_count: number
  disabled: boolean
  labels: Record<string, string>
  source: string
  advertised_endpoints: Record<string, AdvertisedEndpoint>
  rollout_state: 'current' | 'stale' | 'never_polled' | 'disabled'
}

export interface AgentsResponse {
  generation: number
  agents: EnrichedAgent[]
}

export interface AgentBundleResponse {
  bundle: {
    agent_id: string
    sender_agent_id: number
    key_epoch: number
    config_generation: number
    inventory_generation: number
    psk_generation: number
    version_token: string
    max_trigger_chain_depth?: number
    max_trigger_window_ms?: number
    egress_policy?: {
      denylist_exclude?: string[]
      deny?: string[]
      allow?: string[]
      address_sets?: Record<string, { values?: string[] }>
    }
    listeners?: Array<{
      name: string
      protocol: string
      bind: string
      port: number
      auth: number
      max_conns?: number
      idle_timeout_ms?: number
      replay_state_total?: number
      replay_state_per_source?: number
    }>
    probes?: Array<{
      test_set_name: string
      probe_name: string
      target_name: string
      target_address: string
      target_agent?: string
      target_agent_id?: number
      target_port?: number
      listener_ref?: string
      type: number
      interval_ms: number
      timeout_ms: number
      auth?: number
      app_ping?: boolean
      bare?: boolean
      tls?: boolean
      burst_size?: number
      max_hops?: number
      path_protocol?: string
      min_mtu?: number
      max_mtu?: number
      labels?: Record<string, string>
      triggers?: Array<{
        name: string
        source_probe: string
        target_probe: string
        condition: string
        cooldown_ms: number
        max_per_hour?: number
        pin_dst_addr?: boolean
      }>
    }>
    keys?: Array<{
      key_id: number
      key_epoch: number
      sender_agent_id: number
      peer_agent_id: number
      primary?: boolean
      protocol: string
    }>
  }
}

// --- Mesh Config & Probe/Trigger Studio ---

export type ProbeType = 'icmp' | 'udp_twoway' | 'tcp' | 'path' | 'pmtud'

export interface LimitsDTO {
  max_probes_per_agent?: number
  max_instances_per_agent?: number
  max_pps_per_agent?: number
  max_triggers_per_probe?: number
  max_trigger_chain_depth?: number
  max_trigger_window?: string
  max_replay_states_total?: number
  max_replay_states_per_source?: number
  max_listener_conns?: number
  max_config_bytes?: number
  max_targets_per_group?: number
}

export interface TargetEntryDTO {
  name: string
  address?: string
  agent?: string
  listener_ref?: string
  port?: number
  labels?: Record<string, string>
}

export interface ListenerDTO {
  protocol: 'udp' | 'tcp'
  bind: string
  port: number
  auth: 'hmac' | 'none'
  max_conns?: number
  idle_timeout?: string
  replay_state_total?: number
  replay_state_per_source?: number
  agents?: string[]
  agent_selector?: Record<string, string>
}

export interface ProbeDTO {
  type: ProbeType
  interval?: string
  timeout: string
  payload_bytes?: number
  dscp?: number
  dont_fragment?: boolean
  auth?: 'hmac' | 'none' | ''
  listener_ref?: string
  port?: number
  app_ping?: boolean
  bare?: boolean
  tls?: boolean
  tls_server_name?: string
  burst_size?: number
  burst_spacing?: string
  max_hops?: number
  path_protocol?: 'icmp' | 'udp' | 'tcp' | ''
  min_mtu?: number
  max_mtu?: number
  log_icmp_anomaly_events?: boolean
  on_demand_only?: boolean
  labels?: Record<string, string>
}

export interface TestSetDTO {
  sources?: string[]
  source_selector?: Record<string, string>
  target_group?: string
  target_agents?: string[]
  target_selector?: Record<string, string>
  probes: string[]
  triggers?: string[]
  labels?: Record<string, string>
}

export interface TriggerDTO {
  source_probe: string
  target_probe: string
  condition: string
  count?: number
  interval?: string
  cooldown: string
  max_per_hour?: number
  pin_dst_addr?: boolean
}

export interface MeshDTO {
  kind: string
  schema_version: number
  limits?: LimitsDTO
  address_sets?: Record<string, string[]>
  egress_policy: {
    egress_denylist_exclude?: string[]
    deny?: string[]
    allow?: string[]
  }
  target_groups?: Record<string, { targets: TargetEntryDTO[] }>
  listeners?: Record<string, ListenerDTO>
  probes?: Record<string, ProbeDTO>
  test_sets?: Record<string, TestSetDTO>
  triggers?: Record<string, TriggerDTO>
}

export interface PlanSummary {
  total_instances: number
  total_est_pps: number
  agents: Array<{
    agent_id: string
    listener_count: number
    instance_count: number
    est_pps: number
    listeners: string[]
    probes: string[]
  }>
  trigger_edges: Array<{
    name: string
    source_probe: string
    target_probe: string
    condition: string
    cooldown: string
    max_window?: string
    max_per_hour?: number
    pin_dst_addr: boolean
  }>
  dangling_references: string[]
  limits: LimitsDTO
  builtin_deny_sets: Record<string, string[]>
}

export interface MeshResponse {
  generation: number
  yaml: string
  mesh: MeshDTO | null
  plan: PlanSummary | null
  parse_err?: string
}

export interface ValidateMeshResponse {
  valid: boolean
  errors?: string[]
  agent_count?: number
  total_instances?: number
  yaml: string
  plan?: PlanSummary | null
}

export interface DiffMeshResponse {
  has_changes: boolean
  current_generation: number
  unified_diff: string
  affected_agents: number
  yaml: string
}

export interface ApplyMeshResponse {
  receipt?: MutationReceipt
  changed: boolean
  affected_agents: number
  yaml: string
}

// --- Inventory ---

export interface InventoryDTO {
  kind: string
  schema_version: number
  agents: Record<
    string,
    {
      labels?: Record<string, string>
      advertised_endpoints?: Record<string, AdvertisedEndpoint>
      disabled?: boolean
    }
  >
}

export interface InventoryResponse {
  generation: number
  sources: Array<{
    name: string
    agent_count: number
    yaml: string
    inventory: InventoryDTO | null
  }>
  merged_yaml: string
  merged: InventoryDTO | null
}

// --- Egress, Host Policy, Audit, Telemetry ---

export interface EgressExplainResponse {
  results: Array<{
    address: string
    decision?: {
      allowed?: boolean
      layer?: number
      rule?: string
      matched_prefix?: string
      embedded_ipv4?: string
      reason?: string
    }
    error?: string
  }>
  builtin_deny_sets: Record<string, string[]>
}

export interface HostPolicyResponse {
  serial: number
  sha256: string
  yaml: string
  policy?: {
    Serial?: number
    AgentAllowlist?: string[]
    WriterCertMaxLifetime?: { Duration?: number }
    CRLPaths?: string[]
    HostAdminUIDs?: number[]
    Principals?: {
      Operators?: string[]
      Inventory?: string[]
      Admins?: string[]
      Agents?: string[]
    }
    ClusterPeers?: Array<{ NodeID: string; Address: string; SAN: string }>
  }
}

export interface AuditRecord {
  seq?: number
  time?: string
  rpc?: string
  principal?: string
  role?: string
  allowed?: boolean
  outcome?: string
  mutation_seq?: number
  audit_request_hash?: string
  msg?: string
}

export interface AuditResponse {
  available: boolean
  records: AuditRecord[]
  note?: string
}

export interface VMVectorResponse {
  data?: {
    result?: Array<{
      metric: Record<string, string>
      value: [number, string]
    }>
  }
}

export interface TelemetryResponse {
  vm_configured: boolean
  vl_configured: boolean
  vm_endpoint?: string
  vl_endpoint?: string
  vm_error?: string
  vl_error?: string
  loss_matrix?: VMVectorResponse
  rtt_p95_matrix?: VMVectorResponse
  sample_rate_matrix?: VMVectorResponse
  trigger_fires?: VMVectorResponse
  recent_events?: Array<Record<string, unknown>>
}
