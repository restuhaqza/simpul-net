import type { Tunnel } from './api'
import type { Column } from './components/DataTable'
import { StatusPill } from './components/StatusPill'
import type { StatusTone } from './components/StatusPill'

function tunnelTone(tunnel: Tunnel): StatusTone {
  if (!tunnel.loaded) return 'neutral'
  if (tunnel.state === 'installed') return 'ok'
  if (tunnel.state === 'established') return 'warn'
  return 'neutral'
}

export const tunnelColumns: Column<Tunnel>[] = [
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
    render: (tunnel) => <StatusPill tone={tunnelTone(tunnel)}>{tunnel.daemon_state}</StatusPill>,
  },
  {
    key: 'addresses',
    label: 'Addresses',
    className: 'mono nowrap',
    render: (tunnel) => `${tunnel.local || '—'} → ${tunnel.remote || '—'}`,
  },
]
