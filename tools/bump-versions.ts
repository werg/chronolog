/**
 * Coordinated version bumper for Chronolog's coordinated package manifests,
 * `CHRONOLOG_VERSION`, and `CHANGELOG.md` (Outer Shell vs On-Log split).
 *
 * Usage:
 *   node tools/bump-versions.ts patch
 *   node tools/bump-versions.ts minor
 *   node tools/bump-versions.ts 0.2.1
 *   node tools/bump-versions.ts patch --only peer-session,pack
 *   node tools/bump-versions.ts patch --no-changelog --dry-run
 */

import { readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { ALL_MANIFESTS } from './lib/packages.ts'

const root = resolve(import.meta.dirname, '..')
export { ALL_MANIFESTS }

export function nextVersion(current: string, spec: string): string {
  if (/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(spec)) return spec
  const m = /^(\d+)\.(\d+)\.(\d+)/u.exec(current)
  if (!m) throw new Error(`INVALID_SEMVER:${current}`)
  const [major, minor, patch] = [Number(m[1]), Number(m[2]), Number(m[3])]
  if (spec === 'major') return `${major + 1}.0.0`
  if (spec === 'minor') return `${major}.${minor + 1}.0`
  if (spec === 'patch') return `${major}.${minor}.${patch + 1}`
  throw new Error(`INVALID_BUMP_SPEC:${spec} (expected patch, minor, major, or x.y.z)`)
}

/**
 * Promote `## Unreleased` in `CHANGELOG.md` into `## [<version>] - <date>` while
 * restoring a clean empty `## Unreleased` template (Outer shell / On-log modules)
 * at the top. Idempotent if `## [<version>]` already exists.
 */
export function cutChangelog(
  markdown: string,
  version: string,
  dateStr = new Date().toISOString().slice(0, 10),
): { readonly updated: string; readonly changed: boolean } {
  if (new RegExp(`^## \\[${version.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}\\]`, 'mu').test(markdown)) {
    return { updated: markdown, changed: false }
  }
  const unreleasedRe = /^## Unreleased\r?\n([\s\S]*?)(?=^## \[|(?![\s\S]))/mu
  const match = unreleasedRe.exec(markdown)
  const freshUnreleased = [
    '## Unreleased',
    '',
    '### Outer shell',
    '',
    '### On-log modules',
    '',
  ].join('\n')

  if (!match) {
    const insertAt = markdown.indexOf('\n## [')
    const section = `${freshUnreleased}\n## [${version}] - ${dateStr}\n\n### Outer shell\n\n### On-log modules\n\n`
    if (insertAt === -1) return { updated: `${markdown.trimEnd()}\n\n${section}`, changed: true }
    return {
      updated: `${markdown.slice(0, insertAt + 1)}${section}${markdown.slice(insertAt + 1)}`,
      changed: true,
    }
  }

  const rawBody = (match[1] ?? '').trim()
  const releaseBody = rawBody.length > 0
    ? `${rawBody}\n`
    : '### Outer shell\n\n### On-log modules\n'
  const replacement = `${freshUnreleased}\n## [${version}] - ${dateStr}\n\n${releaseBody}\n`
  const updated = `${markdown.slice(0, match.index)}${replacement}${markdown.slice(match.index + match[0].length)}`
  return { updated, changed: true }
}

const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
if (isMain) {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      only: { type: 'string' },
      'dry-run': { type: 'boolean', default: false },
      'no-changelog': { type: 'boolean', default: false },
      date: { type: 'string' },
    },
  })

  const spec = positionals[0]
  if (!spec) {
    process.stderr.write('Usage: node tools/bump-versions.ts <patch|minor|major|x.y.z> [--only a,b] [--no-changelog] [--date YYYY-MM-DD] [--dry-run]\n')
    process.exit(1)
  }

  const selectedKeys = values.only
    ? values.only.split(',').map(s => s.trim()).filter(Boolean)
    : Object.keys(ALL_MANIFESTS)

  let rootNext: string | null = null
  const rootManifest = ALL_MANIFESTS.root!
  const rootPkg = JSON.parse(await readFile(join(root, rootManifest), 'utf8')) as { version: string }
  const coordinatedTarget = !values.only ? nextVersion(rootPkg.version, spec) : null
  for (const key of selectedKeys) {
    const relPath = ALL_MANIFESTS[key]
    if (!relPath) throw new Error(`UNKNOWN_PACKAGE_KEY:${key} (available: ${Object.keys(ALL_MANIFESTS).join(', ')})`)
    const fullPath = join(root, relPath)
    const raw = await readFile(fullPath, 'utf8')
    const pkg = JSON.parse(raw) as { version: string; [field: string]: unknown }
    const prev = pkg.version
    const next = coordinatedTarget ?? nextVersion(prev, spec)
    pkg.version = next
    if (!values['dry-run']) {
      await writeFile(fullPath, `${JSON.stringify(pkg, null, 2)}\n`, 'utf8')
    }
    process.stdout.write(`${values['dry-run'] ? '[dry-run] ' : ''}${relPath}: ${prev} -> ${next}\n`)
    if (key === 'root') {
      rootNext = next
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

  if (rootNext !== null && !values['no-changelog']) {
    const changelogPath = join(root, 'CHANGELOG.md')
    const current = await readFile(changelogPath, 'utf8')
    const { updated, changed } = cutChangelog(current, rootNext, values.date)
    if (changed) {
      if (!values['dry-run']) await writeFile(changelogPath, updated, 'utf8')
      process.stdout.write(`${values['dry-run'] ? '[dry-run] ' : ''}CHANGELOG.md: cut section [${rootNext}]\n`)
    } else {
      process.stdout.write(`CHANGELOG.md: section [${rootNext}] already exists\n`)
    }
  }
}
