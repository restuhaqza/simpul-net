import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <main className="page" id="main" tabIndex={-1}>
      <section className="card signin">
        <p className="eyebrow">Control panel</p>
        <h1>Page not found</h1>
        <p className="muted">That screen does not exist.</p>
        <Link className="button" to="/">
          Back to Overview
        </Link>
      </section>
    </main>
  )
}
