import { test } from 'node:test'
import assert from 'node:assert/strict'
import { screenFor, screens } from './screens.ts'

test('screen eyebrows follow the Observe, Change, Audit taxonomy', () => {
  const expected = new Map<string, string>([
    ['/', 'Observe'],
    ['/tunnels', 'Observe'],
    ['/groups', 'Observe'],
    ['/plan', 'Change'],
    ['/audit', 'Audit'],
  ])

  assert.equal(screens.length, expected.size)
  for (const screen of screens) {
    assert.equal(screen.eyebrow, expected.get(screen.path), screen.path)
    assert.equal(screenFor(screen.path).eyebrow, screen.eyebrow)
  }

  assert.throws(() => screenFor('/missing'))
})
