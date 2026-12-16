import type { ReactNode } from 'react'
import { PageHead } from './PageHead'

export function LoadingState({
  label = 'Loading panel data…',
  children,
}: {
  label?: string
  children?: ReactNode
}) {
  return (
    <div className="skeleton" role="status" aria-live="polite">
      <span className="sr-only">{label}</span>
      {children ?? (
        <div className="skeleton-page" aria-hidden="true">
          <div className="skeleton-bar skeleton-title" />
          <div className="skeleton-bar skeleton-lead" />
          <div className="skeleton-row">
            <div className="skeleton-bar skeleton-card" />
            <div className="skeleton-bar skeleton-card" />
            <div className="skeleton-bar skeleton-card" />
          </div>
          <div className="skeleton-bar skeleton-table" />
        </div>
      )}
    </div>
  )
}

export function PageLoading({ eyebrow, title }: { eyebrow: string; title: string }) {
  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead eyebrow={eyebrow} title={title} />
      <LoadingState label={`Loading ${title.toLowerCase()}…`}>
        <div className="skeleton-page" aria-hidden="true">
          <div className="skeleton-bar skeleton-lead" />
          <div className="skeleton-bar skeleton-strip" />
          <div className="skeleton-bar skeleton-table" />
        </div>
      </LoadingState>
    </main>
  )
}

export function ErrorNotice({
  title,
  message,
  hint,
  action,
  retry,
  retryLabel = 'Retry',
}: {
  title: string
  message?: string
  hint: string
  action?: ReactNode
  retry?: () => void
  retryLabel?: string
}) {
  return (
    <div className="notice" role="alert">
      <div className="notice-copy">
        <strong>{title}</strong>
        {message ? <span className="notice-detail">{message}</span> : null}
        <span className="notice-hint">{hint}</span>
      </div>
      {action || retry ? (
        <div className="notice-actions">
          {action}
          {retry ? (
            <button className="button secondary" type="button" onClick={retry}>
              {retryLabel}
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

export function PageError({
  eyebrow,
  title,
  message,
  hint,
  retry,
}: {
  eyebrow: string
  title: string
  message: string
  hint: string
  retry: () => void
}) {
  return (
    <main className="page" id="main" tabIndex={-1}>
      <PageHead eyebrow={eyebrow} title={title} />
      <ErrorNotice
        title={`${title} is unavailable.`}
        message={message}
        hint={hint}
        retry={retry}
      />
    </main>
  )
}
