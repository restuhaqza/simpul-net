import type { StatusTone } from './components/StatusPill'

export function auditResultTone(result: string): StatusTone {
  if (result === 'applied' || result === 'repaired' || result === 'clean' || result === 'noop') {
    return 'ok'
  }
  if (result === 'repairing' || result === 'drift' || result === 'no-baseline') return 'warn'
  return 'bad'
}
