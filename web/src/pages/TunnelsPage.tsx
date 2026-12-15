import { useState } from 'react'
import { getTunnels } from '../api'
import type { Tunnel } from '../api'
import { Card } from '../components/Card'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { ErrorNotice, LoadingState } from '../components/Feedback'
import { useResource } from '../useResource'

type TunnelView = 'all' | 'idle' | 'not-loaded'

const columns: Column<Tunnel>[] = [
  {
    key: 'name',
    label: 'Tunnel',
    render: (tunnel) => (
      <span className="mono">
        {tunnel.name}
        {tunnel.unmanaged ? <span className="muted small"> · unmanaged</span> : null}
      </span>
    ),
  },
  {
    key: 'config',
    label: 'Config state',
    render: (tunnel) => <span className="muted">{tunnel.config_state}</span>,
  },
  {
    key: 'daemon',
    label: 'Daemon state',
    render: (tunnel) => <span className="muted">{tunnel.daemon_state}</span>,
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

const tabs: { key: TunnelView; label: string }[] = [
  { key: 'all', label: 'All tunnels' },
  { key: 'idle', label: 'Loaded, idle' },
  { key: 'not-loaded', label: 'Not loaded' },
]

export function TunnelsPage() {
  const tunnels = useResource(getTunnels)
  const [view, setView] = useState<TunnelView>('all')

  if (tunnels.loading && !tunnels.data) return <LoadingState />
  if (tunnels.error && !tunnels.data) {
    return (
      <main className="page">
        <ErrorNotice message={tunnels.error} />
      </main>
    )
  }
  if (!tunnels.data) return <LoadingState />

  const data = tunnels.data
  const rows = data.rows.filter((tunnel) => {
    if (view === 'idle') return tunnel.loaded && tunnel.state === 'absent'
    if (view === 'not-loaded') return !tunnel.loaded
    return true
  })
  const trouble = data.intent_error ?? data.health_error

  return (
    <main className="page" id="main" tabIndex={-1}>
      <div className="page-head">
        <div>
          <p className="eyebrow">Observe</p>
          <h1>Tunnels</h1>
          <p className="muted">Device {data.device}</p>
        </div>
      </div>

      {trouble ? <ErrorNotice title="Some tunnel data is unavailable." message={trouble} /> : null}

      <Card title="Tunnels">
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
        <div role="tabpanel" aria-label={tabs.find((tab) => tab.key === view)?.label}>
          <DataTable
            caption="Tunnel config and daemon state"
            columns={columns}
            rows={rows}
            rowKey={(tunnel) => tunnel.name}
            empty="No tunnels in this view."
          />
        </div>
      </Card>
    </main>
  )
}
