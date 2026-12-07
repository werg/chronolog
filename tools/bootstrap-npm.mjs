/**
 * One-time npm bootstrap helper for Chronolog's 14 publishable packages.
 *
 * npm OIDC Trusted Publishing can only be attached after a package name exists on
 * npmjs.com. Run this script once from a logged-in `npm login` session (after
 * building clean `--release` archives) to publish any not-yet-published packages,
 * then attach `werg/chronolog` -> `release.yml` as the Trusted Publisher on each.
 *
 * Usage:
 *   node tools/bootstrap-npm.mjs --dry-run
 *   node tools/bootstrap-npm.mjs
 */

import { execNpmSync } from './lib/npm-cli.mjs'
import { execFileSync } from 'node:child_process'
import { readdir, stat } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

const root = resolve(import.meta.dirname, '..')
const { values } = parseArgs({
  options: {
    'dry-run': { type: 'boolean', default: false },
    'skip-build': { type: 'boolean', default: false },
    'allow-dirty': { type: 'boolean', default: false },
    registry: { type: 'string', default: 'https://registry.npmjs.org' },
  },
})

const buildFlags = values['allow-dirty'] ? ['--allow-dirty'] : ['--release']
if (!values['skip-build']) {
  process.stdout.write('Building all 14 package archives...\n')
  execFileSync(process.execPath, ['tools/package-peer-session.mjs', ...buildFlags, '--output', 'artifacts/peer-session'], { cwd: root, stdio: 'inherit' })
  execFileSync(process.execPath, ['tools/package-pack.mjs', ...buildFlags, '--output', 'artifacts/pack'], { cwd: root, stdio: 'inherit' })
  execFileSync(process.execPath, ['tools/package-authority.mjs', ...buildFlags, '--output', 'artifacts/authority'], { cwd: root, stdio: 'inherit' })
  execFileSync(process.execPath, ['tools/package-signals.mjs', ...buildFlags, '--output', 'artifacts/signals'], { cwd: root, stdio: 'inherit' })
  execFileSync(process.execPath, ['tools/package-consensus-engines.mjs', ...buildFlags, '--output', 'artifacts/consensus-engines'], { cwd: root, stdio: 'inherit' })
  execFileSync(process.execPath, ['tools/package-standalone.mjs', '--all', ...buildFlags, '--output', 'artifacts/standalone'], { cwd: root, stdio: 'inherit' })
}

const dirs = [
  'artifacts/peer-session',
  'artifacts/standalone/protocol',
  'artifacts/standalone/crypto',
  'artifacts/standalone/records',
  'artifacts/standalone/prolly',
  'artifacts/standalone/datalog',
  'artifacts/standalone/kernel',
  'artifacts/signals',
  'artifacts/authority',
  'artifacts/consensus-engines',
  'artifacts/standalone/sqlite-cas',
  'artifacts/standalone/materializer',
  'artifacts/standalone/derivations',
  'artifacts/pack',
]

const newlyPublished = []
for (const relDir of dirs) {
  const fullDir = join(root, relDir)
  const files = (await readdir(fullDir)).filter(f => f.endsWith('.tgz'))
  if (files.length === 0) throw new Error(`BOOTSTRAP_ARCHIVE_MISSING:${relDir}`)
  const withMtime = await Promise.all(files.map(async f => ({ path: join(fullDir, f), mtimeMs: (await stat(join(fullDir, f))).mtimeMs })))
  withMtime.sort((a, b) => b.mtimeMs - a.mtimeMs)
  const archive = withMtime[0].path
  const pkgJson = JSON.parse(execFileSync('tar', ['-xOzf', archive, 'package/package.json'], { encoding: 'utf8' }))
  const { name, version } = pkgJson
  const encoded = name.replaceAll('/', '%2f')
  const res = await globalThis.fetch(`${values.registry}/${encoded}/${encodeURIComponent(version)}`)
  if (res.status === 200) {
    process.stdout.write(`  [skip]    ${name}@${version} (already on registry)\n`)
    continue
  }
  if (res.status !== 404) {
    throw new Error(`REGISTRY_CHECK_FAILED:${name}@${version}: HTTP ${res.status}`)
  }
  const tagArgs = version.includes('-') ? ['--tag', 'next'] : []
  if (values['dry-run']) {
    process.stdout.write(`  [dry-run] npm publish ${archive} --access public ${tagArgs.join(' ')} --registry ${values.registry}\n`)
    newlyPublished.push(name)
  } else {
    process.stdout.write(`  [publish] ${name}@${version}\n`)
    execNpmSync(['publish', archive, '--access', 'public', ...tagArgs, '--registry', values.registry], { cwd: root, stdio: 'inherit' })
    newlyPublished.push(name)
  }
}

if (newlyPublished.length > 0) {
  process.stdout.write('\nAttach GitHub OIDC Trusted Publisher (owner: werg, repo: chronolog, workflow: release.yml) on:\n')
  for (const name of newlyPublished) {
    process.stdout.write(`  https://www.npmjs.com/package/${name}/access\n`)
  }
} else {
  process.stdout.write('\nAll 14 packages are already published at their current manifest versions.\n')
}
