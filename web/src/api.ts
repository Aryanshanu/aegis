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

// Control-plane routes need the operator admin token unless the gateway runs with
// AEGIS_DEV_MODE=true. It is kept for this browser tab only, never in the bundle.
const ADMIN_TOKEN_KEY = 'aegis_admin_token'

export class AdminTokenRequiredError extends Error {
  constructor() {
    super('Admin token required')
  }
}

export function setAdminToken(token: string) {
  try {
    sessionStorage.setItem(ADMIN_TOKEN_KEY, token.trim())
  } catch {
    // storage unavailable: the token simply is not remembered
  }
}

function adminHeaders(extra: Record<string, string> = {}): Record<string, string> {
  let token = ''
  try {
    token = sessionStorage.getItem(ADMIN_TOKEN_KEY) || ''
  } catch {
    token = ''
  }
  return token ? { ...extra, 'X-Aegis-Admin-Token': token } : extra
}

async function adminFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: adminHeaders((init.headers as Record<string, string>) || {}),
  })
  if (res.status === 401 || res.status === 503) throw new AdminTokenRequiredError()
  return res
}

export async function fetchStats(): Promise<GatewayStats> {
  const res = await adminFetch('/v1/stats')
  if (!res.ok) throw new Error('Failed to fetch stats')
  return res.json()
}

export async function fetchAgents(): Promise<AgentStatus[]> {
  const res = await adminFetch('/v1/agents')
  if (!res.ok) throw new Error('Failed to fetch agents')
  return res.json()
}

export async function fetchAudit(): Promise<AuditEvent[]> {
  const res = await adminFetch('/v1/audit')
  if (!res.ok) throw new Error('Failed to fetch audit log')
  return res.json()
}

export async function mintDemoToken(agentId: string): Promise<string> {
  const res = await adminFetch('/v1/tokens/mint', {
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
  const res = await adminFetch('/v1/killswitch/trigger', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent_id: agentId, reason }),
  })
  return res.json()
}

export async function restoreAgent(agentId: string) {
  const res = await adminFetch('/v1/killswitch/restore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent_id: agentId }),
  })
  return res.json()
}

// streamAudit follows /v1/stream with fetch so the admin token can be sent as a header
// (EventSource cannot set headers). It reconnects until the signal is aborted.
export async function streamAudit(onEvent: (ev: AuditEvent) => void, signal: AbortSignal): Promise<void> {
  while (!signal.aborted) {
    try {
      const res = await adminFetch('/v1/stream', { signal })
      if (!res.ok || !res.body) throw new Error(`stream HTTP ${res.status}`)
      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''
      for (;;) {
        const { value, done } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        let sep: number
        while ((sep = buffer.indexOf('\n\n')) >= 0) {
          const frame = buffer.slice(0, sep)
          buffer = buffer.slice(sep + 2)
          const data = frame
            .split('\n')
            .filter((line) => line.startsWith('data:'))
            .map((line) => line.slice(5).trim())
            .join('')
          if (!data) continue
          try {
            onEvent(JSON.parse(data) as AuditEvent)
          } catch {
            // ignore malformed frame
          }
        }
      }
    } catch (err) {
      if (signal.aborted) return
      if (err instanceof AdminTokenRequiredError) throw err
    }
    await new Promise((resolve) => setTimeout(resolve, 2000))
  }
}
