import type { ReactNode } from 'react'

export type StatusTone = 'ok' | 'warn' | 'bad' | 'neutral'

interface StatusPillProps {
  tone: StatusTone
  children: ReactNode
}

const marks: Record<StatusTone, string> = {
  ok: '✓',
  warn: '!',
  bad: '✕',
  neutral: '○',
}

export function StatusPill({ tone, children }: StatusPillProps) {
  return (
    <span className={`status-pill ${tone}`}>
      <span aria-hidden="true">{marks[tone]}</span>
      {children}
    </span>
  )
}
