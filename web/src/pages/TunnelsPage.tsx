import { useState } from 'react'
import { getTunnels } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import { ErrorNotice, PageError, PageLoading } from '../components/Feedback'
import { PageHead } from '../components/PageHead'
import { screenFor } from '../screens'
import { tunnelColumns } from '../tunnelColumns'
import { useResource } from '../useResource'

type TunnelView = 'all' | 'idle' | 'not-loaded'

const tabs: { key: TunnelView; label: string; empty: string }[] = [
  {
    key: 'all',
    label: 'All tunnels',
    empty: 'No managed tunnels are configured in the intent.',
  },
  {
    key: 'idle',
    label: 'Loaded, idle',
    empty:
      'No loaded tunnels are idle. Idle means loaded by the daemon with no installed child SA.',
  },
  {
    key: 'not-loaded',
    label: 'Not loaded',
    empty: 'Every configured tunnel is loaded by the daemon.',
  },
]

export function TunnelsPage() {
  const tunnels = useResource(getTunnels)
  const [view, setView] = useState<TunnelView>('all')
  const eyebrow = screenFor('/tunnels').eyebrow

  if (tunnels.loading && !tunnels.data) {
    return <PageLoading eyebrow={eyebrow} title="Tunnels" />
  }
  if (tunnels.error && !tunnels.data) {
    return (
      <PageError
        eyebrow={eyebrow}
        title="Tunnels"
        message={tunnels.error}
        hint="Check that the Simpul server and daemon connection are reachable, then retry."
        retry={tunnels.reload}
      />
    )
  }
  if (!tunnels.data) {
    return <PageLoading eyebrow={eyebrow} title="Tunnels" />
  }

  const data = tunnels.data
  const rows = data.rows.filter((tunnel) => {
    if (view === 'idle') return tunnel.loaded && tunnel.state === 'absent'
    if (view === 'not-loaded') return !tunnel.loaded
    return true
  })
  const trouble = data.intent_error ?? data.health_error
  const activeTab = tabs.find((tab) => tab.key === view) ?? tabs[0]

  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead
        eyebrow={eyebrow}
        title="Tunnels"
        description={
          <>
            Device <span className="mono">{data.device}</span> · managed connections and daemon
            state
          </>
        }
      />

      {trouble ? (
        <ErrorNotice
          title="Some tunnel data is unavailable."
          message={trouble}
          hint="Check the intent file and vici access, then retry."
          retry={tunnels.reload}
        />
      ) : null}

      {data.intent_error ? null : (
        <Card title="Tunnel state">
          <div className="tabs" role="tablist" aria-label="Tunnel views">
            {tabs.map((tab) => (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={view === tab.key}
                className={`tab ${view === tab.key ? 'selected' : ''}`}
                onClick={() => setView(tab.key)}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <div role="tabpanel" aria-label={activeTab.label}>
            <DataTable
              caption="Tunnel config and daemon state"
              columns={tunnelColumns}
              rows={rows}
              rowKey={(tunnel) => tunnel.name}
              empty={activeTab.empty}
            />
          </div>
        </Card>
      )}
    </main>
  )
}
