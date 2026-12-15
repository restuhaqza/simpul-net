import { getGroups } from '../api'
import type { Group, Prefix } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState } from '../components/Feedback'
import { useResource } from '../useResource'

const memberColumns: Column<Prefix>[] = [
  {
    key: 'name',
    label: 'Prefix',
    render: (prefix) => <span className="mono">{prefix.name}</span>,
  },
  {
    key: 'cidr',
    label: 'CIDR',
    render: (prefix) => <span className="mono">{prefix.cidr}</span>,
  },
  {
    key: 'site',
    label: 'Site',
    render: (prefix) => prefix.site,
  },
  {
    key: 'tags',
    label: 'Tags',
    render: (prefix) => (
      <span className="tag-list">
        {(prefix.tags ?? []).map((tag) => (
          <span className="tag" key={tag}>
            {tag}
          </span>
        ))}
      </span>
    ),
  },
]

function GroupCard({ group }: { group: Group }) {
  return (
    <Card title={group.name}>
      <p className="muted small">
        Owner <span className="mono">{group.owner}</span> · selector{' '}
        <span className="mono">{group.selector}</span>
      </p>
      {group.description ? <p className="muted small">{group.description}</p> : null}
      <div className="group-table">
        <DataTable
          caption={`Members of ${group.name}`}
          columns={memberColumns}
          rows={group.members}
          rowKey={(prefix) => prefix.name}
          empty="This group has no resolved members."
        />
      </div>
    </Card>
  )
}

export function GroupsPage() {
  const groups = useResource(getGroups)

  if (groups.loading && !groups.data) return <LoadingState />
  if (groups.error && !groups.data) {
    return (
      <main className="page">
        <ErrorNotice message={groups.error} />
      </main>
    )
  }
  if (!groups.data) return <LoadingState />

  return (
    <main className="page" id="main" tabIndex={-1}>
      <div className="page-head">
        <div>
          <p className="eyebrow">Observe</p>
          <h1>Groups</h1>
          <p className="muted">Resolved selectors and prefix membership.</p>
        </div>
      </div>
      {groups.data.error ? (
        <ErrorNotice title="Groups are unavailable." message={groups.data.error} />
      ) : null}
      <div className="group-grid">
        {groups.data.groups.map((group) => (
          <GroupCard key={group.name} group={group} />
        ))}
      </div>
      {groups.data.groups.length === 0 ? (
        <Card title="Groups">
          <p className="muted">No groups are defined in the intent.</p>
        </Card>
      ) : null}
    </main>
  )
}
