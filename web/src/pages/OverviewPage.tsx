import { Link } from 'react-router-dom'
import { getOverview } from '../api'
import type { Overview, ReadinessCheck, Tunnel } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState } from '../components/Feedback'
import { StatusPill } from '../components/StatusPill'
import type { StatusTone } from '../components/StatusPill'
import { shortID } from '../format'
import { useResource } from '../useResource'

function checkTone(check: ReadinessCheck): StatusTone {
  return check.ok ? 'ok' : 'bad'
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
    key: 'addresses',
    label: 'Addresses',
    render: (tunnel) => (
      <span className="mono small">
        {tunnel.local || '—'} → {tunnel.remote || '—'}
      </span>
    ),
  },
]

export function OverviewPage() {
  const overview = useResource(getOverview)

  if (overview.loading && !overview.data) return <LoadingState />
  if (overview.error && !overview.data) {
    return (
      <main className="page">
        <ErrorNotice message={overview.error} />
      </main>
    )
  }
  if (!overview.data) return <LoadingState />

  const data = overview.data
  const checks = Object.entries(data.readiness.checks).sort(([left], [right]) =>
    left.localeCompare(right),
  )
  const deviations = data.drift.daemon_deviations ?? []
  const trouble = data.intent_error ?? data.health_error ?? data.drift_error ?? data.plan_error

  return (
    <main className="page" id="main" tabIndex={-1}>
      <div className="page-head">
        <div>
          <p className="eyebrow">Observe</p>
          <h1>Overview</h1>
          <p className="muted">Device {data.device}</p>
        </div>
      </div>

      {trouble ? <ErrorNotice title="Some live data is unavailable." message={trouble} /> : null}

      <div className="summary-grid">
        <Card title="Readiness">
          <div className="metric">
            <StatusPill tone={data.ready ? 'ok' : 'bad'}>{data.readiness.status}</StatusPill>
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
            {data.loaded} / {data.total} <span className="muted">loaded</span>
          </p>
          <p className="muted small metric-detail">Managed connections currently loaded by vici.</p>
        </Card>

        <Card title="Drift">
          <div className="metric">
            <StatusPill tone={driftTone(data)}>{driftLabel(data)}</StatusPill>
          </div>
          <p className="muted small metric-detail">
            Baseline <span className="mono">{shortID(data.drift.plan_id)}</span>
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
            <StatusPill tone={planTone(data)}>{planLabel(data)}</StatusPill>
          </div>
          <p className="muted small metric-detail">{data.plan.summary}</p>
          <p className="small">
            <Link to="/plan">Review plan</Link>
          </p>
        </Card>
      </div>

      <Card
        title="Managed tunnels"
        className="tunnel-card"
        action={<Link to="/tunnels">All tunnels</Link>}
      >
        <DataTable
          caption="Managed tunnels and daemon state"
          columns={tunnelColumns}
          rows={data.tunnels}
          rowKey={(tunnel) => tunnel.name}
          empty="No managed tunnels."
        />
      </Card>
    </main>
  )
}
