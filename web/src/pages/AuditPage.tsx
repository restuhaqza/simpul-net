import { getAudit } from '../api'
import type { AuditEntry } from '../api'
import { auditResultTone } from '../auditTone'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { PageError, PageLoading } from '../components/Feedback'
import { PageHead } from '../components/PageHead'
import { StatusPill } from '../components/StatusPill'
import { formatTime, shortID } from '../format'
import { screenFor } from '../screens'
import { useResource } from '../useResource'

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
    render: (entry) => (
      <StatusPill tone={auditResultTone(entry.result)}>{entry.result}</StatusPill>
    ),
  },
  {
    key: 'reason',
    label: 'Reason',
    render: (entry) => (
      <dl className="audit-reason">
        <div className="audit-reason-row">
          <dt>Reason</dt>
          <dd>{entry.reason || '—'}</dd>
        </div>
        {entry.object ? (
          <div className="audit-reason-row">
            <dt>Intent</dt>
            <dd className="mono wrap">{entry.object}</dd>
          </div>
        ) : null}
        {entry.summary ? (
          <div className="audit-reason-row">
            <dt>Summary</dt>
            <dd className="muted wrap">{entry.summary}</dd>
          </div>
        ) : null}
      </dl>
    ),
  },
]

export function AuditPage() {
  const audit = useResource(getAudit)
  const eyebrow = screenFor('/audit').eyebrow

  if (audit.loading && !audit.data) {
    return <PageLoading eyebrow={eyebrow} title="Audit" />
  }
  if (audit.error && !audit.data) {
    return (
      <PageError
        eyebrow={eyebrow}
        title="Audit"
        message={audit.error}
        hint="Check that the Simpul server is reachable, then retry."
        retry={audit.reload}
      />
    )
  }
  if (!audit.data) {
    return <PageLoading eyebrow={eyebrow} title="Audit" />
  }

  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead
        eyebrow={eyebrow}
        title="Audit"
        description="Newest first. Reasons are operator supplied; results include failures."
      />
      <Card title="Recent audit entries">
        <DataTable
          caption="Recent audit entries"
          columns={columns}
          rows={audit.data.rows}
          rowKey={(entry) => String(entry.id)}
          empty="No audit entries yet. Applies, no-ops, and reconcile rounds appear here."
        />
      </Card>
    </main>
  )
}
