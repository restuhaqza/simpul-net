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

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function getJSON<T>(path: string): Promise<T> {
  const response = await fetch(path, {
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  })
  if (!response.ok) {
    throw new ApiError(response.status, `request failed with ${response.status}`)
  }
  return (await response.json()) as T
}

export function getSession(): Promise<Session> {
  return getJSON<Session>('/v1/session')
}

export function getOverview(): Promise<Overview> {
  return getJSON<Overview>('/v1/overview')
}
