/**
 * Coordinated version bumper for Chronolog's publishable packages.
 *
 * Usage:
 *   node tools/bump-versions.mjs patch
 *   node tools/bump-versions.mjs minor
 *   node tools/bump-versions.mjs 0.2.0
 *   node tools/bump-versions.mjs patch --only peer-session,pack
 */

import { readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..')
const ALL_MANIFESTS = {
  root: 'package.json',
  'peer-session': 'packages/peer-session/package.json',
  pack: 'packages/pack/package.json',
  authority: 'packages/authority/package.json',
  signals: 'packages/signals/package.json',
  protocol: 'packages/protocol/package.json',
  crypto: 'packages/crypto/package.json',
  records: 'packages/records/package.json',
  prolly: 'packages/prolly/package.json',
  datalog: 'packages/datalog/package.json',
  kernel: 'packages/kernel/package.json',
  'sqlite-cas': 'packages/sqlite-cas/package.json',
  materializer: 'packages/materializer/package.json',
  derivations: 'packages/derivations/package.json',
}

function nextVersion(current, spec) {
  if (/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(spec)) return spec
  const m = /^(\d+)\.(\d+)\.(\d+)/u.exec(current)
  if (!m) throw new Error(`INVALID_SEMVER:${current}`)
  const [major, minor, patch] = [Number(m[1]), Number(m[2]), Number(m[3])]
  if (spec === 'major') return `${major + 1}.0.0`
  if (spec === 'minor') return `${major}.${minor + 1}.0`
  if (spec === 'patch') return `${major}.${minor}.${patch + 1}`
  throw new Error(`INVALID_BUMP_SPEC:${spec} (expected patch, minor, major, or x.y.z)`)
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    only: { type: 'string' },
    'dry-run': { type: 'boolean', default: false },
  },
})

const spec = positionals[0]
if (!spec) {
  process.stderr.write('Usage: node tools/bump-versions.mjs <patch|minor|major|x.y.z> [--only a,b] [--dry-run]\n')
  process.exit(1)
}

const selectedKeys = values.only
  ? values.only.split(',').map(s => s.trim()).filter(Boolean)
  : Object.keys(ALL_MANIFESTS)

for (const key of selectedKeys) {
  const relPath = ALL_MANIFESTS[key]
  if (!relPath) throw new Error(`UNKNOWN_PACKAGE_KEY:${key} (available: ${Object.keys(ALL_MANIFESTS).join(', ')})`)
  const fullPath = join(root, relPath)
  const raw = await readFile(fullPath, 'utf8')
  const pkg = JSON.parse(raw)
  const prev = pkg.version
  const next = nextVersion(prev, spec)
  pkg.version = next
  if (!values['dry-run']) {
    await writeFile(fullPath, `${JSON.stringify(pkg, null, 2)}\n`, 'utf8')
  }
  process.stdout.write(`${values['dry-run'] ? '[dry-run] ' : ''}${relPath}: ${prev} -> ${next}\n`)
  if (key === 'root') {
    const versionTsPath = join(root, 'packages/protocol/src/version.ts')
    const src = await readFile(versionTsPath, 'utf8')
    const updated = src.replace(/export const CHRONOLOG_VERSION = '[^']+'/u, `export const CHRONOLOG_VERSION = '${next}'`)
    if (updated === src && prev !== next) throw new Error('CHRONOLOG_VERSION_REPLACE_FAILED')
    if (!values['dry-run'] && updated !== src) {
      await writeFile(versionTsPath, updated, 'utf8')
    }
    process.stdout.write(`${values['dry-run'] ? '[dry-run] ' : ''}packages/protocol/src/version.ts: ${prev} -> ${next}\n`)
  }
}
