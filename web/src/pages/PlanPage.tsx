import { useState } from 'react'
import type { FormEvent } from 'react'
import { ApiError, applyPlan, getPlan } from '../api'
import type { Change, Session } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState } from '../components/Feedback'
import { useResource } from '../useResource'

interface PlanRow {
  key: string
  kind: string
  object: string
  field: string
  before: string
  after: string
}

const planColumns: Column<PlanRow>[] = [
  { key: 'kind', label: 'Change', render: (row) => row.kind },
  { key: 'object', label: 'Object', render: (row) => <span className="mono">{row.object}</span> },
  { key: 'field', label: 'Field', render: (row) => row.field },
  { key: 'before', label: 'Before', render: (row) => <span className="mono">{row.before}</span> },
  { key: 'after', label: 'After', render: (row) => <span className="mono">{row.after}</span> },
]

function planRows(changes: Change[]): PlanRow[] {
  const rows: PlanRow[] = []
  changes.forEach((change, changeIndex) => {
    if (!change.fields || change.fields.length === 0) {
      rows.push({
        key: `${changeIndex}-${change.kind}-${change.object}`,
        kind: change.kind,
        object: change.object,
        field: 'whole object',
        before: '',
        after: '',
      })
      return
    }
    change.fields.forEach((field, fieldIndex) => {
      rows.push({
        key: `${changeIndex}-${fieldIndex}-${field.field}`,
        kind: change.kind,
        object: change.object,
        field: field.field,
        before: field.before,
        after: field.after,
      })
    })
  })
  return rows
}

export function PlanPage({ session }: { session: Session }) {
  const plan = useResource(getPlan)
  const [reason, setReason] = useState('')
  const [applying, setApplying] = useState(false)
  const [flash, setFlash] = useState('')
  const [applyError, setApplyError] = useState('')

  if (plan.loading && !plan.data) return <LoadingState />
  if (plan.error && !plan.data) {
    return (
      <main className="page">
        <ErrorNotice message={plan.error} />
      </main>
    )
  }
  if (!plan.data) return <LoadingState />

  const data = plan.data
  const changes = data.plan.changes.length
  const label =
    changes === 0
      ? 'No changes to apply'
      : `Apply ${changes} change${changes === 1 ? '' : 's'} to ${data.device}`
  const applyBlocked = !data.apply_allowed
  const buttonDisabled = applyBlocked || applying || reason.trim() === ''

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (buttonDisabled) return
    setApplying(true)
    setApplyError('')
    setFlash('')
    try {
      const result = await applyPlan(data.plan.plan_id, reason.trim(), session.csrf)
      setFlash(
        `Applied plan ${result.plan_id}: ${result.result}. Audit row ${result.audit_id}.`,
      )
      setReason('')
      plan.reload()
    } catch (error) {
      if (error instanceof ApiError) {
        setApplyError(error.message)
      } else {
        setApplyError(error instanceof Error ? error.message : 'Apply failed.')
      }
    } finally {
      setApplying(false)
    }
  }

  return (
    <main className="page" id="main" tabIndex={-1}>
      <div className="page-head">
        <div>
          <p className="eyebrow">Change</p>
          <h1>Plan</h1>
          <p className="muted">
            Device <span className="mono">{data.device}</span> · plan{' '}
            <span className="mono">{data.plan.plan_id || 'unavailable'}</span>
          </p>
        </div>
      </div>

      {data.error ? <ErrorNotice title="Plan unavailable." message={data.error} /> : null}
      {data.problems?.length ? (
        <ErrorNotice
          title="Intent is not valid."
          message={data.problems.join('; ')}
        />
      ) : null}
      {applyError ? <ErrorNotice title="Apply failed." message={applyError} /> : null}
      {flash ? (
        <div className="notice success" role="status">
          <strong>Applied.</strong>
          <span className="muted">{flash}</span>
        </div>
      ) : null}

      <Card title="Changes">
        <p className="muted">{data.plan.summary || 'No plan summary.'}</p>
        <DataTable
          caption="Plan changes"
          columns={planColumns}
          rows={planRows(data.plan.changes)}
          rowKey={(row) => row.key}
          empty="No changes; the device matches the intent."
        />
      </Card>

      <Card title="Apply" className="apply-card">
        <div className="apply-copy">
          <p className="muted small">
            The plan id binds the desired configuration and the current device state.
          </p>
          {applyBlocked ? (
            <p className="blocked-reason" role="status">
              {data.apply_blocked_reason || 'Apply is unavailable for this plan.'}
            </p>
          ) : (
            <form className="apply-form" onSubmit={(event) => void submit(event)}>
              <label htmlFor="apply-reason">Reason</label>
              <textarea
                id="apply-reason"
                name="reason"
                rows={3}
                required
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder="Ticket, change window, or why this apply is happening"
              />
              <p className="muted small">
                Required. The reason is written to the audit log.
              </p>
              <button className="button" type="submit" disabled={buttonDisabled}>
                {applying ? 'Applying…' : label}
              </button>
            </form>
          )}
          {applyBlocked ? (
            <button className="button" type="button" disabled>
              {label}
            </button>
          ) : null}
        </div>
      </Card>
    </main>
  )
}
