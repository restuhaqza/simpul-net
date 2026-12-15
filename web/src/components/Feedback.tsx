import type { ReactNode } from 'react'

export function LoadingState({ children = 'Loading live panel data…' }: { children?: ReactNode }) {
  return (
    <div className="loading" role="status">
      {children}
    </div>
  )
}

export function ErrorNotice({
  title = 'Some live data is unavailable.',
  message,
  action,
}: {
  title?: string
  message?: string
  action?: ReactNode
}) {
  return (
    <div className="notice" role="alert">
      <strong>{title}</strong>
      {message ? <span className="muted">{message}</span> : null}
      {action}
    </div>
  )
}
