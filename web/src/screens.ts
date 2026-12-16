export type Eyebrow = 'Observe' | 'Change' | 'Audit'

export interface ScreenMeta {
  path: string
  label: string
  eyebrow: Eyebrow
  end?: boolean
}

// The screen taxonomy is a single source of truth for navigation and page
// eyebrows: Observe for read-only device views, Change for the plan that can
// alter a device, Audit for the record of what changed.
export const screens: readonly ScreenMeta[] = [
  { path: '/', label: 'Overview', eyebrow: 'Observe', end: true },
  { path: '/tunnels', label: 'Tunnels', eyebrow: 'Observe' },
  { path: '/groups', label: 'Groups', eyebrow: 'Observe' },
  { path: '/plan', label: 'Plan', eyebrow: 'Change' },
  { path: '/audit', label: 'Audit', eyebrow: 'Audit' },
]

export function screenFor(path: string): ScreenMeta {
  const screen = screens.find((entry) => entry.path === path)
  if (!screen) {
    throw new Error(`unknown screen path: ${path}`)
  }
  return screen
}
