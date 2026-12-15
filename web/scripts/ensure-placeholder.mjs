import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
mkdirSync(resolve(root, 'dist'), { recursive: true })
writeFileSync(
  resolve(root, 'dist', 'placeholder'),
  'This committed placeholder keeps web/dist present so go:embed compiles from a\n' +
    'clean checkout before npm has run. A frontend build replaces the placeholder\n' +
    'assets and recreates this file through scripts/ensure-placeholder.mjs.\n',
)
