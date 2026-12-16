import { Link } from 'react-router-dom'
import { getAudit, getOverview } from '../api'
import type { AuditEntry, Change, Overview, ReadinessCheck } from '../api'
import { auditResultTone } from '../auditTone'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState, PageError, PageLoading } from '../components/Feedback'
import { PageHead } from '../components/PageHead'
import { StatusPill } from '../components/StatusPill'
import type { StatusTone } from '../components/StatusPill'
import { formatTime, shortID } from '../format'
import { screenFor } from '../screens'
import { tunnelColumns } from '../tunnelColumns'
import { useResource } from '../useResource'

interface Issue {
  key: string
  tone: StatusTone
  label: string
  title: string
  detail?: string
  action?: { to: string; label: string }
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1)
}

function checkDetail(check: ReadinessCheck): string {
  const parts: string[] = []
  if (check.error) parts.push(check.error)
  if (check.problems?.length) parts.push(check.problems.join('; '))
  return parts.join(' — ')
}

function changeTitle(change: Change): string {
  return `${capitalize(change.kind)} ${change.object}`
}

function changeDetail(change: Change): string | undefined {
  if (!change.fields?.length) return undefined
  return change.fields
    .map((field) => `${field.field}: ${field.before || '—'} → ${field.after || '—'}`)
    .join(' · ')
}

function issuesFor(data: Overview): Issue[] {
  const issues: Issue[] = []
  const checks = Object.entries(data.readiness.checks).sort(([left], [right]) =>
    left.localeCompare(right),
  )
  const failedNames = new Set<string>()

  for (const [name, check] of checks) {
    if (check.ok) continue
    failedNames.add(name)
    issues.push({
      key: `readiness-${name}`,
      tone: 'bad',
      label: 'Readiness',
      title: `Readiness check ${name} failed`,
      detail: checkDetail(check) || undefined,
    })
  }
  if (data.intent_error && !failedNames.has('intent')) {
    issues.push({
      key: 'intent-error',
      tone: 'bad',
      label: 'Intent',
      title: 'The intent is unavailable',
      detail: data.intent_error,
    })
  }
  if (data.health_error && !failedNames.has('vici')) {
    issues.push({
      key: 'health-error',
      tone: 'bad',
      label: 'Daemon',
      title: 'Daemon health is unavailable',
      detail: data.health_error,
    })
  }
  if (data.drift_error) {
    issues.push({
      key: 'drift-error',
      tone: 'bad',
      label: 'Drift',
      title: 'The drift report is unavailable',
      detail: data.drift_error,
    })
  }
  if (data.plan_error) {
    issues.push({
      key: 'plan-error',
      tone: 'bad',
      label: 'Plan',
      title: 'The pending plan is unavailable',
      detail: data.plan_error,
    })
  }

  if (!data.drift_error) {
    if (!data.drift.baseline) {
      issues.push({
        key: 'drift-baseline',
        tone: 'warn',
        label: 'Baseline',
        title: 'No drift baseline is recorded yet',
        detail: 'Apply a plan to record the baseline used for drift checks.',
        action: { to: '/plan', label: 'Review plan' },
      })
    } else if (data.drift.drift) {
      data.drift.changes.forEach((change, index) => {
        issues.push({
          key: `drift-change-${index}`,
          tone: 'bad',
          label: 'Drift',
          title: changeTitle(change),
          detail: changeDetail(change),
        })
      })
      for (const [index, deviation] of (data.drift.daemon_deviations ?? []).entries()) {
        issues.push({
          key: `drift-daemon-${index}`,
          tone: 'bad',
          label: 'Drift',
          title: capitalize(deviation),
        })
      }
      if (
        issues.every((issue) => !issue.key.startsWith('drift-')) &&
        !data.drift.health_error &&
        !data.health_error
      ) {
        issues.push({
          key: 'drift-generic',
          tone: 'bad',
          label: 'Drift',
          title: 'The device drifted from the baseline plan',
          detail: `${data.drift_count} deviation${data.drift_count === 1 ? '' : 's'} reported.`,
        })
      }
    }
  }

  const healthAvailable = !data.health_error && data.readiness.checks.vici?.ok !== false
  const driftText = [
    ...(data.drift.changes ?? []).map((change) => change.object),
    ...(data.drift.daemon_deviations ?? []),
  ]
    .join(' ')
    .toLowerCase()
  if (healthAvailable) {
    for (const tunnel of data.tunnels) {
      if (tunnel.loaded || driftText.includes(tunnel.name.toLowerCase())) continue
      issues.push({
        key: `tunnel-${tunnel.name}`,
        tone: 'bad',
        label: 'Tunnel',
        title: `Tunnel ${tunnel.name} is not loaded`,
        detail: 'The daemon has not loaded this connection. Review the plan and device health.',
        action: { to: '/tunnels', label: 'View tunnels' },
      })
    }
  }

  return issues
}

function statusCopy(
  data: Overview,
  issues: Issue[],
): { tone: StatusTone; mark: string; title: string; detail: string } {
  if (issues.length === 0) {
    const parts = ['Readiness checks pass']
    if (data.total > 0) {
      parts.push(
        `all ${data.total} managed tunnel${data.total === 1 ? '' : 's'} ${
          data.total === 1 ? 'is' : 'are'
        } loaded`,
      )
    }
    parts.push(`the device matches baseline plan ${shortID(data.drift.plan_id)}`)
    return {
      tone: 'ok',
      mark: '✓',
      title: 'Everything is healthy',
      detail: `${parts.map(capitalize).join('. ')}.`,
    }
  }

  const tone: StatusTone = issues.some((issue) => issue.tone === 'bad') ? 'bad' : 'warn'
  const count = issues.length
  return {
    tone,
    mark: tone === 'bad' ? '✕' : '!',
    title: `${count} thing${count === 1 ? '' : 's'} need${count === 1 ? 's' : ''} attention`,
    detail: `Device ${data.device}. Resolve the items below.`,
  }
}

const recentAuditColumns: Column<AuditEntry>[] = [
  {
    key: 'time',
    label: 'Time',
    className: 'nowrap',
    render: (entry) => <span className="mono small">{formatTime(entry.at)}</span>,
  },
  { key: 'actor', label: 'Actor', render: (entry) => entry.actor || '—' },
  { key: 'action', label: 'Action', render: (entry) => entry.action },
  {
    key: 'result',
    label: 'Result',
    render: (entry) => (
      <StatusPill tone={auditResultTone(entry.result)}>{entry.result}</StatusPill>
    ),
  },
  {
    key: 'summary',
    label: 'Summary',
    render: (entry) => <span className="muted wrap">{entry.summary || '—'}</span>,
  },
]

export function OverviewPage() {
  const overview = useResource(getOverview)
  const audit = useResource(getAudit)
  const eyebrow = screenFor('/').eyebrow

  if (overview.loading && !overview.data) {
    return <PageLoading eyebrow={eyebrow} title="Overview" />
  }
  if (overview.error && !overview.data) {
    return (
      <PageError
        eyebrow={eyebrow}
        title="Overview"
        message={overview.error}
        hint="Check that the Simpul server and device connection are reachable, then retry."
        retry={overview.reload}
      />
    )
  }
  if (!overview.data) {
    return <PageLoading eyebrow={eyebrow} title="Overview" />
  }

  const data = overview.data
  const checks = Object.entries(data.readiness.checks).sort(([left], [right]) =>
    left.localeCompare(right),
  )
  const issues = issuesFor(data)
  const status = statusCopy(data, issues)
  const pending = !data.plan_error && data.plan.changes.length > 0
  const changeCount = data.plan.changes.length

  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead
        eyebrow={eyebrow}
        title="Overview"
        description={
          <>
            Device <span className="mono">{data.device}</span>
          </>
        }
      />

      <section className={`status-banner ${status.tone}`} aria-label="Device status">
        <span className="status-mark" aria-hidden="true">
          {status.mark}
        </span>
        <div className="status-copy">
          <p className="status-title">{status.title}</p>
          <p className="status-detail">{status.detail}</p>
        </div>
      </section>

      {issues.length > 0 ? (
        <Card title="Needs attention">
          <ul className="issue-list">
            {issues.map((issue) => (
              <li key={issue.key} className="issue-item">
                <StatusPill tone={issue.tone}>{issue.label}</StatusPill>
                <div className="issue-copy">
                  <span className="issue-title">{issue.title}</span>
                  {issue.detail ? <span className="issue-detail">{issue.detail}</span> : null}
                  {issue.action ? <Link to={issue.action.to}>{issue.action.label}</Link> : null}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}

      <section className="readiness-strip" aria-label="Readiness checks">
        <div className="readiness-status">
          <span className="readiness-label">Readiness</span>
          <StatusPill tone={data.ready ? 'ok' : 'bad'}>
            {data.ready ? 'ready' : 'not ready'}
          </StatusPill>
        </div>
        <ul className="readiness-checks">
          {checks.map(([name, check]) => (
            <li key={name} className={`readiness-check ${check.ok ? 'ok' : 'bad'}`}>
              <span className="check-mark" aria-hidden="true">
                {check.ok ? '✓' : '✕'}
              </span>
              <span className="mono">{name}</span>
              <span className="check-state">{check.ok ? 'ok' : 'failed'}</span>
            </li>
          ))}
        </ul>
      </section>

      {pending ? (
        <section className="plan-action" aria-label="Pending plan">
          <div className="plan-action-copy">
            <span className="plan-action-kicker">Pending plan</span>
            <span className="plan-action-title">
              {changeCount} change{changeCount === 1 ? '' : 's'} ready to apply to {data.device}
            </span>
            <span className="plan-action-detail">
              {data.plan.summary || 'Review the diff before applying.'}
            </span>
          </div>
          <Link className="button" to="/plan">
            Review {changeCount} change{changeCount === 1 ? '' : 's'}
          </Link>
        </section>
      ) : null}

      <Card title="Managed tunnels" action={<Link to="/tunnels">All tunnels</Link>}>
        <DataTable
          caption="Managed tunnels and daemon state"
          columns={tunnelColumns}
          rows={data.tunnels}
          rowKey={(tunnel) => tunnel.name}
          empty="No managed tunnels are listed in the intent."
        />
      </Card>

      <Card title="Recent activity" action={<Link to="/audit">All audit</Link>}>
        {audit.loading && !audit.data ? (
          <LoadingState label="Loading recent activity…">
            <div className="skeleton-bar skeleton-table" aria-hidden="true" />
          </LoadingState>
        ) : audit.error && !audit.data ? (
          <ErrorNotice
            title="Recent activity is unavailable."
            message={audit.error}
            hint="Check the server connection, then retry."
            retry={audit.reload}
          />
        ) : audit.data ? (
          <DataTable
            caption="Recent audit entries"
            columns={recentAuditColumns}
            rows={audit.data.rows.slice(0, 5)}
            rowKey={(entry) => String(entry.id)}
            empty="No activity yet. Applies, no-ops, and reconcile rounds appear here."
          />
        ) : null}
      </Card>
    </main>
  )
}
