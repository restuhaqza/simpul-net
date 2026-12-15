import { useEffect, useState } from 'react'
import type { DependencyList } from 'react'

interface ResourceState<T> {
  data?: T
  error?: string
  loading: boolean
}

export function useResource<T>(load: () => Promise<T>, deps: DependencyList = []) {
  const [version, setVersion] = useState(0)
  const [state, setState] = useState<ResourceState<T>>({ loading: true })

  useEffect(() => {
    let cancelled = false
    setState((current) => ({ ...current, loading: true, error: undefined }))
    load()
      .then((data) => {
        if (!cancelled) setState({ data, loading: false })
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setState({
            loading: false,
            error: error instanceof Error ? error.message : 'The request failed.',
          })
        }
      })
    return () => {
      cancelled = true
    }
    // load is intentionally represented by deps at the call site.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, version])

  return {
    ...state,
    reload: () => setVersion((current) => current + 1),
  }
}
