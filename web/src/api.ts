export type Scope = 'read' | 'apply'

export interface Session {
  name: string
  scope: Scope
  csrf: string
}

export interface ReadinessCheck {
  ok: boolean
  error?: string
  problems?: string[]
}

export interface Readiness {
  status: 'ready' | 'not ready'
  checks: Record<string, ReadinessCheck>
}

export interface ChangeField {
  field: string
  before: string
  after: string
}

export interface Change {
  kind: 'add' | 'update' | 'delete'
  object: string
  fields?: ChangeField[]
}

export interface HealthEntry {
  name: string
  loaded: boolean
  state: 'installed' | 'established' | 'absent'
}

export interface Drift {
  device: string
  baseline: boolean
  plan_id?: string
  applied_at?: string
  drift: boolean
  config_matches: boolean
  changes: Change[]
  health?: HealthEntry[]
  daemon_deviations?: string[]
  health_error?: string
}

export interface Plan {
  plan_id: string
  device: string
  summary: string
  changes: Change[]
  secret_hashes?: Record<string, string>
}

export interface Tunnel {
  name: string
  config_state: string
  daemon_state: string
  loaded: boolean
  state: 'installed' | 'established' | 'absent'
  children: number
  local: string
  remote: string
  unmanaged?: boolean
}

export interface Overview {
  device: string
  readiness: Readiness
  ready: boolean
  loaded: number
  total: number
  tunnels: Tunnel[]
  health_error?: string
  intent_error?: string
  drift: Drift
  drift_error?: string
  drift_count: number
  plan: Plan
  plan_error?: string
}

export interface TunnelsResponse {
  device: string
  rows: Tunnel[]
  health_error?: string
  intent_error?: string
}

export interface Prefix {
  name: string
  cidr: string
  site: string
  tags?: string[]
}

export interface Group {
  name: string
  owner: string
  selector: string
  description?: string
  members: Prefix[]
}

export interface GroupsResponse {
  groups: Group[]
  error?: string
}

export interface AuditEntry {
  id: number
  at: string
  actor: string
  action: string
  object: string
  plan_id: string
  summary: string
  reason: string
  result: string
}

export interface AuditResponse {
  rows: AuditEntry[]
}

export interface WebPlan {
  device: string
  plan: Plan
  problems?: string[]
  error?: string
  apply_allowed: boolean
  apply_blocked_reason?: string
}

export interface ApplyResult {
  plan_id: string
  result: 'applied' | 'noop'
  summary: string
  audit_id: number
}

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function requestJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
  })
  if (!response.ok) {
    let message = `request failed with ${response.status}`
    try {
      const payload = (await response.json()) as { error?: string }
      if (payload.error) message = payload.error
    } catch {
      // Keep the status message when the body is not JSON.
    }
    throw new ApiError(response.status, message)
  }
  return (await response.json()) as T
}

export function getSession(): Promise<Session> {
  return requestJSON<Session>('/v1/session')
}

export function getOverview(refresh = false): Promise<Overview> {
  return requestJSON<Overview>(refresh ? '/v1/overview?refresh=1' : '/v1/overview')
}

export function getTunnels(): Promise<TunnelsResponse> {
  return requestJSON<TunnelsResponse>('/v1/tunnels')
}

export function getGroups(): Promise<GroupsResponse> {
  return requestJSON<GroupsResponse>('/v1/groups')
}

export function getPlan(): Promise<WebPlan> {
  return requestJSON<WebPlan>('/v1/plan')
}

export function getAudit(): Promise<AuditResponse> {
  return requestJSON<AuditResponse>('/v1/audit')
}

export function applyPlan(planID: string, reason: string, csrf: string): Promise<ApplyResult> {
  return requestJSON<ApplyResult>('/v1/apply', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf,
    },
    body: JSON.stringify({ plan_id: planID, reason }),
  })
}
