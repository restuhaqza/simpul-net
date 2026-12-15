import { getAudit } from '../api'
import type { AuditEntry } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState } from '../components/Feedback'
import { StatusPill } from '../components/StatusPill'
import type { StatusTone } from '../components/StatusPill'
import { formatTime, shortID } from '../format'
import { useResource } from '../useResource'

function resultTone(result: string): StatusTone {
  if (result === 'applied' || result === 'repaired' || result === 'clean' || result === 'noop') {
    return 'ok'
  }
  if (result === 'repairing') return 'warn'
  return 'bad'
}

const columns: Column<AuditEntry>[] = [
  {
    key: 'time',
    label: 'Time',
    className: 'nowrap',
    render: (entry) => <span className="mono small">{formatTime(entry.at)}</span>,
  },
  { key: 'actor', label: 'Actor', render: (entry) => entry.actor || '—' },
  { key: 'action', label: 'Action', render: (entry) => entry.action },
  {
    key: 'plan',
    label: 'Plan',
    render: (entry) => <span className="mono small">{shortID(entry.plan_id)}</span>,
  },
  {
    key: 'result',
    label: 'Result',
    render: (entry) => <StatusPill tone={resultTone(entry.result)}>{entry.result}</StatusPill>,
  },
  {
    key: 'reason',
    label: 'Reason',
    render: (entry) => (
      <div className="audit-reason">
        <span>{entry.reason || '—'}</span>
        {entry.object ? <span className="muted small wrap">{entry.object}</span> : null}
        {entry.summary ? <span className="muted small">{entry.summary}</span> : null}
      </div>
    ),
  },
]

export function AuditPage() {
  const audit = useResource(getAudit)

  if (audit.loading && !audit.data) return <LoadingState />
  if (audit.error && !audit.data) {
    return (
      <main className="page">
        <ErrorNotice message={audit.error} />
      </main>
    )
  }
  if (!audit.data) return <LoadingState />

  return (
    <main className="page" id="main" tabIndex={-1}>
      <div className="page-head">
        <div>
          <p className="eyebrow">Observe</p>
          <h1>Audit</h1>
          <p className="muted">Newest first. Reasons are operator supplied; results include failures.</p>
        </div>
      </div>
      <Card title="Recent audit entries">
        <DataTable
          caption="Recent audit entries"
          columns={columns}
          rows={audit.data.rows}
          rowKey={(entry) => String(entry.id)}
          empty="No audit rows yet."
        />
      </Card>
    </main>
  )
}
