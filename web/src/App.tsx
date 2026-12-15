import { useCallback, useEffect, useState } from 'react'
import { ApiError, getOverview, getSession } from './api'
import type { Overview, ReadinessCheck, Session, Tunnel } from './api'
import { Card } from './components/Card'
import { DataTable } from './components/DataTable'
import type { Column } from './components/DataTable'
import { StatusPill } from './components/StatusPill'
import type { StatusTone } from './components/StatusPill'

type LoadState =
  | { kind: 'loading' }
  | { kind: 'unauthorized' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; session: Session; overview: Overview }

function shortID(value: string | undefined): string {
  if (!value) return 'none'
  return value.length > 12 ? value.slice(0, 12) : value
}

function checkTone(check: ReadinessCheck): StatusTone {
  return check.ok ? 'ok' : 'bad'
}

function tunnelTone(tunnel: Tunnel): StatusTone {
  if (!tunnel.loaded) return 'bad'
  if (tunnel.state === 'absent') return 'warn'
  return 'ok'
}

function driftTone(overview: Overview): StatusTone {
  if (overview.drift_error) return 'bad'
  if (!overview.drift.baseline) return 'neutral'
  return overview.drift.drift ? 'bad' : 'ok'
}

function driftLabel(overview: Overview): string {
  if (overview.drift_error) return 'unavailable'
  if (!overview.drift.baseline) return 'no baseline'
  if (!overview.drift.drift) return 'clean'
  return `${overview.drift_count} deviation${overview.drift_count === 1 ? '' : 's'}`
}

function planTone(overview: Overview): StatusTone {
  if (overview.plan_error) return 'bad'
  return overview.plan.changes.length === 0 ? 'ok' : 'warn'
}

function planLabel(overview: Overview): string {
  if (overview.plan_error) return 'unavailable'
  if (overview.plan.changes.length === 0) return 'no changes'
  return `${overview.plan.changes.length} change${overview.plan.changes.length === 1 ? '' : 's'}`
}

const tunnelColumns: Column<Tunnel>[] = [
  {
    key: 'name',
    label: 'Tunnel',
    render: (tunnel) => <span className="mono">{tunnel.name}</span>,
  },
  {
    key: 'config',
    label: 'Config state',
    render: (tunnel) => <span className="muted">{tunnel.config_state}</span>,
  },
  {
    key: 'daemon',
    label: 'Daemon state',
    render: (tunnel) => (
      <span className="muted">
        {tunnel.daemon_state}
        {tunnel.unmanaged ? ' · unmanaged' : ''}
      </span>
    ),
  },
  {
    key: 'state',
    label: 'SA state',
    render: (tunnel) => (
      <StatusPill tone={tunnelTone(tunnel)}>{tunnel.state}</StatusPill>
    ),
  },
  {
    key: 'addresses',
    label: 'Addresses',
    render: (tunnel) => (
      <span className="mono small">
        {tunnel.local || '—'} → {tunnel.remote || '—'}
      </span>
    ),
  },
]

function Header({ session }: { session: Session }) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <a className="wordmark" href="/app/">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path
              d="M7.2 7.4c-2.6 0-4.7 2.1-4.7 4.6s2.1 4.6 4.7 4.6c3.6 0 6.1-5.6 9.6-5.6 2.6 0 4.7 2.1 4.7 4.6s-2.1 4.6-4.7 4.6c-3.6 0-6.1-5.6-9.6-5.6Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <span>simpul</span>
        </a>
        <nav className="primary-nav" aria-label="Primary">
          <a href="/app/" aria-current="page">
            Overview
          </a>
          <a href="/tunnels" title="Legacy server-rendered screen">
            Tunnels
          </a>
          <a href="/groups" title="Legacy server-rendered screen">
            Groups
          </a>
          <a href="/plan" title="Legacy server-rendered screen">
            Plan
          </a>
          <a href="/audit" title="Legacy server-rendered screen">
            Audit
          </a>
        </nav>
        <div className="session">
          <span className="muted">{session.name}</span>
          <span className="scope">{session.scope}</span>
          <form method="post" action="/logout" className="inline-form">
            <input type="hidden" name="csrf" value={session.csrf} />
            <button className="link-button" type="submit">
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  )
}

function Unauthorized() {
  return (
    <main className="page">
      <section className="card signin">
        <p className="eyebrow">Control panel</p>
        <h1>Sign in to Simpul</h1>
        <p className="muted">
          The React panel uses the same signed browser session as the existing control panel.
        </p>
        <a className="button" href="/login?next=/app/">
          Sign in
        </a>
      </section>
    </main>
  )
}

function OverviewScreen({ session, overview }: { session: Session; overview: Overview }) {
  const checks = Object.entries(overview.readiness.checks).sort(([left], [right]) =>
    left.localeCompare(right),
  )
  const deviations = overview.drift.daemon_deviations ?? []
  const trouble =
    overview.intent_error ??
    overview.health_error ??
    overview.drift_error ??
    overview.plan_error

  return (
    <>
      <Header session={session} />
      <main className="page" id="main" tabIndex={-1}>
        <div className="page-head">
          <div>
            <p className="eyebrow">Observe</p>
            <h1>Overview</h1>
            <p className="muted">Device {overview.device}</p>
          </div>
        </div>

        {trouble ? (
          <div className="notice" role="alert">
            <strong>Some live data is unavailable.</strong>
            <span className="muted">{trouble}</span>
          </div>
        ) : null}

        <div className="summary-grid">
          <Card title="Readiness">
            <div className="metric">
              <StatusPill tone={overview.ready ? 'ok' : 'bad'}>
                {overview.readiness.status}
              </StatusPill>
            </div>
            <ul className="check-list">
              {checks.map(([name, check]) => (
                <li key={name}>
                  <StatusPill tone={checkTone(check)}>{check.ok ? 'ok' : 'failed'}</StatusPill>
                  <span className="mono">{name}</span>
                  {!check.ok && check.error ? <span className="muted">{check.error}</span> : null}
                </li>
              ))}
            </ul>
          </Card>

          <Card title="Tunnels">
            <p className="metric">
              {overview.loaded} / {overview.total} <span className="muted">loaded</span>
            </p>
            <p className="muted small metric-detail">
              Managed connections currently loaded by vici.
            </p>
          </Card>

          <Card title="Drift">
            <div className="metric">
              <StatusPill tone={driftTone(overview)}>{driftLabel(overview)}</StatusPill>
            </div>
            <p className="muted small metric-detail">
              Baseline <span className="mono">{shortID(overview.drift.plan_id)}</span>
            </p>
            {deviations.length > 0 ? (
              <ul className="deviation-list">
                {deviations.map((deviation) => (
                  <li key={deviation}>
                    <span aria-hidden="true">!</span>
                    <span className="muted small">{deviation}</span>
                  </li>
                ))}
              </ul>
            ) : null}
          </Card>

          <Card title="Pending plan">
            <div className="metric">
              <StatusPill tone={planTone(overview)}>{planLabel(overview)}</StatusPill>
            </div>
            <p className="muted small metric-detail">{overview.plan.summary}</p>
            <p className="small">
              <a href="/plan">Review plan</a>
            </p>
          </Card>
        </div>

        <Card
          title="Managed tunnels"
          className="tunnel-card"
          action={<a href="/tunnels">All tunnels</a>}
        >
          <DataTable
            caption="Managed tunnels and daemon state"
            columns={tunnelColumns}
            rows={overview.tunnels}
            rowKey={(tunnel) => tunnel.name}
            empty="No managed tunnels."
          />
        </Card>
      </main>
      <footer className="foot">
        <span>Simpul control panel</span>
        <span>Read-only unless your session has apply scope.</span>
      </footer>
    </>
  )
}

export function App() {
  const [state, setState] = useState<LoadState>({ kind: 'loading' })

  const load = useCallback(async () => {
    setState({ kind: 'loading' })
    try {
      const [session, overview] = await Promise.all([getSession(), getOverview()])
      setState({ kind: 'ready', session, overview })
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setState({ kind: 'unauthorized' })
        return
      }
      setState({
        kind: 'error',
        message: error instanceof Error ? error.message : 'The panel could not load.',
      })
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  if (state.kind === 'loading') {
    return (
      <div className="loading" role="status">
        Loading live panel data…
      </div>
    )
  }

  if (state.kind === 'unauthorized') {
    return <Unauthorized />
  }

  if (state.kind === 'error') {
    return (
      <main className="page">
        <section className="card signin">
          <p className="eyebrow">Control panel</p>
          <h1>Overview unavailable</h1>
          <p className="muted">{state.message}</p>
          <button className="button" type="button" onClick={() => void load()}>
            Retry
          </button>
        </section>
      </main>
    )
  }

  return <OverviewScreen session={state.session} overview={state.overview} />
}
