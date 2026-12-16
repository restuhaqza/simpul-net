import { useCallback, useEffect, useState } from 'react'
import { Link, NavLink, Route, Routes } from 'react-router-dom'
import { ApiError, getSession } from './api'
import type { Session } from './api'
import { ErrorNotice, LoadingState } from './components/Feedback'
import { AuditPage } from './pages/AuditPage'
import { GroupsPage } from './pages/GroupsPage'
import { NotFoundPage } from './pages/NotFoundPage'
import { OverviewPage } from './pages/OverviewPage'
import { PlanPage } from './pages/PlanPage'
import { TunnelsPage } from './pages/TunnelsPage'
import { screens } from './screens'

type SessionState =
  | { kind: 'loading' }
  | { kind: 'unauthorized' }
  | { kind: 'error'; message: string }
  | { kind: 'ready'; session: Session }

function Header({ session }: { session: Session }) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <Link className="wordmark" to="/">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <path
              d="M7.2 7.4c-2.6 0-4.7 2.1-4.7 4.6s2.1 4.6 4.7 4.6c3.6 0 6.1-5.6 9.6-5.6 2.6 0 4.7 2.1 4.7 4.6s-2.1 4.6-4.7 4.6c-3.6 0-6.1-5.6-9.6-5.6Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <span>simpul</span>
        </Link>
        <nav className="primary-nav" aria-label="Primary">
          {screens.map((screen) => (
            <NavLink key={screen.path} to={screen.path} end={screen.end}>
              {screen.label}
            </NavLink>
          ))}
        </nav>
        <div className="session">
          <span className="session-name">{session.name}</span>
          <span className="scope">
            {session.scope === 'apply' ? 'apply scope' : 'read-only'}
          </span>
          <form method="post" action="/logout" className="inline-form">
            <input type="hidden" name="csrf" value={session.csrf} />
            <button className="link-button" type="submit">
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  )
}

function Unauthorized() {
  return (
    <main className="page">
      <section className="card signin">
        <p className="eyebrow">Control panel</p>
        <h1>Sign in to Simpul</h1>
        <p className="muted">
          The React panel uses the same signed browser session as the API.
        </p>
        <a className="button" href="/login?next=/app/">
          Sign in
        </a>
      </section>
    </main>
  )
}

export function App() {
  const [state, setState] = useState<SessionState>({ kind: 'loading' })

  const loadSession = useCallback(async () => {
    setState({ kind: 'loading' })
    try {
      const session = await getSession()
      setState({ kind: 'ready', session })
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setState({ kind: 'unauthorized' })
        return
      }
      setState({
        kind: 'error',
        message: error instanceof Error ? error.message : 'The panel could not load.',
      })
    }
  }, [])

  useEffect(() => {
    void loadSession()
  }, [loadSession])

  if (state.kind === 'loading') {
    return (
      <main className="page page-centered">
        <LoadingState label="Loading your session…" />
      </main>
    )
  }

  if (state.kind === 'unauthorized') {
    return <Unauthorized />
  }

  if (state.kind === 'error') {
    return (
      <main className="page page-centered">
        <section className="card signin">
          <p className="eyebrow">Control panel</p>
          <h1>Panel unavailable</h1>
          <ErrorNotice
            title="The panel could not load."
            message={state.message}
            hint="Check the Simpul server connection, then retry."
            retry={() => void loadSession()}
          />
        </section>
      </main>
    )
  }

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <Header session={state.session} />
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/tunnels" element={<TunnelsPage />} />
        <Route path="/groups" element={<GroupsPage />} />
        <Route path="/plan" element={<PlanPage session={state.session} />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </>
  )
}
