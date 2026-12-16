import { getGroups } from '../api'
import type { Group, Prefix } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, PageError, PageLoading } from '../components/Feedback'
import { PageHead } from '../components/PageHead'
import { screenFor } from '../screens'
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
    render: (prefix) =>
      prefix.tags?.length ? (
        <span className="tag-list">
          {prefix.tags.map((tag) => (
            <span className="tag" key={tag}>
              {tag}
            </span>
          ))}
        </span>
      ) : (
        <span className="muted">—</span>
      ),
  },
]

function GroupCard({ group }: { group: Group }) {
  return (
    <Card title={<span className="mono">{group.name}</span>}>
      <div className="group-meta">
        <span className="group-meta-item">
          <span className="group-meta-label">Owner</span>
          <span className="mono">{group.owner || '—'}</span>
        </span>
        <span className="group-meta-item">
          <span className="group-meta-label">Selector</span>
          <span className="mono">{group.selector}</span>
        </span>
      </div>
      {group.description ? <p className="group-desc">{group.description}</p> : null}
      <div className="group-table">
        <DataTable
          caption={`Members of ${group.name}`}
          columns={memberColumns}
          rows={group.members}
          rowKey={(prefix) => prefix.name}
          empty="No prefixes match this selector."
        />
      </div>
    </Card>
  )
}

export function GroupsPage() {
  const groups = useResource(getGroups)
  const eyebrow = screenFor('/groups').eyebrow

  if (groups.loading && !groups.data) {
    return <PageLoading eyebrow={eyebrow} title="Groups" />
  }
  if (groups.error && !groups.data) {
    return (
      <PageError
        eyebrow={eyebrow}
        title="Groups"
        message={groups.error}
        hint="Check that the Simpul server is reachable, then retry."
        retry={groups.reload}
      />
    )
  }
  if (!groups.data) {
    return <PageLoading eyebrow={eyebrow} title="Groups" />
  }

  const data = groups.data

  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead
        eyebrow={eyebrow}
        title="Groups"
        description="Resolved selectors and prefix membership from the intent."
      />

      {data.error ? (
        <ErrorNotice
          title="Groups are unavailable."
          message={data.error}
          hint="Fix the intent file, then retry."
          retry={groups.reload}
        />
      ) : data.groups.length === 0 ? (
        <Card title="Groups">
          <p className="empty-copy">
            No groups are defined in the intent. Add a <span className="mono">groups</span> section
            to the intent and retry.
          </p>
        </Card>
      ) : (
        <div className="group-grid">
          {data.groups.map((group) => (
            <GroupCard key={group.name} group={group} />
          ))}
        </div>
      )}
    </main>
  )
}
