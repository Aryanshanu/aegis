export interface GatewayStats {
  total_requests: number
  allowed_requests: number
  blocked_requests: number
  redactions_total: number
  ipi_detections: number
  council_vetoes: number
  kill_switches_fired: number
  avg_latency_ms: number
  active_revoked_count: number
}

export interface AgentStatus {
  agent_id: string
  revoked: boolean
  revoked_reason?: string
  revoked_at?: string
  requests_in_window: number
  total_requests: number
  tokens_used: number
  last_tool?: string
  last_seen: string
}

export interface CouncilVote {
  member: string
  provider: string
  approve: boolean
  confidence: number
  rationale: string
  latency_ms: number
}

export interface AuditEvent {
  event_id: string
  timestamp: string
  agent_id: string
  session_id?: string
  tool: string
  target?: string
  risk_level: string
  verdict: string
  status_code: number
  latency_ms: number
  sanitized: boolean
  redactions_count: number
  ipi_detected: boolean
  policy_allowed: boolean
  anomaly_flagged: boolean
  council_invoked: boolean
  council_vetoed: boolean
  kill_switch_triggered: boolean
  reasons?: string[]
  council_votes?: CouncilVote[]
  payload_hash: string
  prev_hash: string
  record_hash: string
}

const API_BASE = import.meta.env.VITE_AEGIS_API_URL || ''

export async function fetchStats(): Promise<GatewayStats> {
  const res = await fetch(`${API_BASE}/v1/stats`)
  if (!res.ok) throw new Error('Failed to fetch stats')
  return res.json()
}

export async function fetchAgents(): Promise<AgentStatus[]> {
  const res = await fetch(`${API_BASE}/v1/agents`)
  if (!res.ok) throw new Error('Failed to fetch agents')
  return res.json()
}

export async function fetchAudit(): Promise<AuditEvent[]> {
  const res = await fetch(`${API_BASE}/v1/audit`)
  if (!res.ok) throw new Error('Failed to fetch audit log')
  return res.json()
}

export async function mintDemoToken(agentId: string): Promise<string> {
  const res = await fetch(`${API_BASE}/v1/tokens/mint`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: agentId,
      role: 'analyst',
      allowed_tools: ['execute_sql', 'http_get', 'read_webpage'],
      allowed_targets: ['analytics.', 'https://api.internal/', 'https://docs.example/'],
      scopes: ['sql:read', 'web:read'],
      max_risk: 'high',
      ttl_seconds: 3600,
    }),
  })
  const data = await res.json()
  return data.token
}

export async function sendIntercept(token: string, payload: Record<string, unknown>) {
  const res = await fetch(`${API_BASE}/v1/intercept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  })
  return res.json()
}

export async function triggerKillSwitch(agentId: string, reason: string) {
  const res = await fetch(`${API_BASE}/v1/killswitch/trigger`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent_id: agentId, reason }),
  })
  return res.json()
}

export async function restoreAgent(agentId: string) {
  const res = await fetch(`${API_BASE}/v1/killswitch/restore`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent_id: agentId }),
  })
  return res.json()
}
