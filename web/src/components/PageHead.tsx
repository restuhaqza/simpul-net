import type { ReactNode } from 'react'

interface PageHeadProps {
  eyebrow: string
  title: string
  description?: ReactNode
  aside?: ReactNode
}

export function PageHead({ eyebrow, title, description, aside }: PageHeadProps) {
  return (
    <header className="page-head">
      <div>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        {description ? <p className="page-desc">{description}</p> : null}
      </div>
      {aside}
    </header>
  )
}
