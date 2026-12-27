/**
 * Local-dev downstream sync helper: builds local Chronolog tarballs and installs/pins
 * them into a downstream checkout (such as `../tendriller` or an app repo) in one command.
 *
 * Usage:
 *   pnpm dev:sync-downstream ../tendriller
 *   pnpm dev:sync-downstream ../tendriller --packages peer-session,kernel,pack --allow-dirty
 *   pnpm dev:sync-downstream ../my-app --release --prune
 */

// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { execNpmSync } from './lib/npm-cli.ts'
import { execFileSync } from 'node:child_process'
import { copyFile, mkdir, readdir, readFile, stat, unlink, writeFile } from 'node:fs/promises'
import { basename, join, relative, resolve } from 'node:path'
import process from 'node:process'
import { parseArgs } from 'node:util'

interface PackageBuilderSpec {
  readonly npmName: string
  readonly script: string
  readonly outDir: string
  readonly prefix: string
}

interface TargetPackageJson {
  dependencies?: Record<string, string>
  devDependencies?: Record<string, string>
  [key: string]: unknown
}

const root = resolve(import.meta.dirname, '..')

const PACKAGE_BUILDERS: Readonly<Record<string, PackageBuilderSpec>> = {
  'peer-session': { npmName: '@chronolog/peer-session', script: 'tools/package-peer-session.ts', outDir: 'artifacts/peer-session', prefix: 'chronolog-peer-session-' },
  pack: { npmName: '@chronolog/pack', script: 'tools/package-pack.ts', outDir: 'artifacts/pack', prefix: 'chronolog-pack-' },
}

const STANDALONE_SLUGS: Readonly<Record<string, string>> = {
  protocol: '@chronolog/protocol',
  crypto: '@chronolog/crypto',
  records: '@chronolog/records',
  prolly: '@chronolog/prolly',
  datalog: '@chronolog/datalog',
  kernel: '@chronolog/kernel',
  'sqlite-cas': 'chronolog-db',
  materializer: '@chronolog/materializer',
  derivations: '@chronolog/derivations',
  ui: '@chronolog/ui',
}

async function latestTarball(dir: string): Promise<string> {
  const full = resolve(root, dir)
  const files = (await readdir(full)).filter(f => f.endsWith('.tgz'))
  if (files.length === 0) throw new Error(`NO_TARBALL_FOUND:${full}`)
  const withTime = await Promise.all(files.map(async f => ({ path: join(full, f), mtimeMs: (await stat(join(full, f))).mtimeMs })))
  withTime.sort((a, b) => b.mtimeMs - a.mtimeMs)
  return withTime[0]!.path
}

function detectArtifactDir(targetPkg: TargetPackageJson): string {
  const allDeps = { ...(targetPkg.dependencies ?? {}), ...(targetPkg.devDependencies ?? {}) }
  for (const val of Object.values(allDeps)) {
    if (typeof val === 'string' && val.startsWith('file:') && /chronolog-.*\.tgz$/u.test(val)) {
      const rel = val.slice(5)
      const slash = rel.lastIndexOf('/')
      if (slash > 0) return rel.slice(0, slash)
    }
  }
  return 'test/artifacts/external'
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    packages: { type: 'string', default: 'peer-session,pack' },
    'artifact-dir': { type: 'string' },
    release: { type: 'boolean', default: false },
    'allow-dirty': { type: 'boolean', default: false },
    'skip-build': { type: 'boolean', default: false },
    'no-install': { type: 'boolean', default: false },
    prune: { type: 'boolean', default: false },
    'dry-run': { type: 'boolean', default: false },
  },
})

const targetArg = positionals[0]
if (!targetArg) {
  process.stderr.write('Usage: node tools/sync-local-downstream.ts <target-repo-dir> [--packages peer-session,pack] [--allow-dirty|--release] [--artifact-dir dir] [--prune] [--no-install] [--dry-run]\n')
  process.exit(1)
}
if (values.release && values['allow-dirty']) {
  throw new Error('Cannot combine --release and --allow-dirty')
}

const targetDir = resolve(process.cwd(), targetArg)
const targetPkgPath = join(targetDir, 'package.json')
const targetPkg = JSON.parse(await readFile(targetPkgPath, 'utf8')) as TargetPackageJson
const artifactRelDir = values['artifact-dir'] ?? detectArtifactDir(targetPkg)
const artifactAbsDir = join(targetDir, artifactRelDir)
const requested = values.packages.split(',').map(s => s.trim()).filter(Boolean)
const buildFlags = values.release ? ['--release'] : (values['allow-dirty'] ? ['--allow-dirty'] : [])

const built: { readonly key: string; readonly npmName: string; readonly prefix: string; readonly tarball: string }[] = []
for (const key of requested) {
  if (Object.hasOwn(PACKAGE_BUILDERS, key)) {
    const cfg = PACKAGE_BUILDERS[key]!
    if (!values['skip-build'] && !values['dry-run']) {
      process.stdout.write(`Building ${cfg.npmName}...\n`)
      execFileSync(process.execPath, [cfg.script, ...buildFlags, '--output', cfg.outDir], { cwd: root, stdio: 'inherit' })
    }
    const tarball = values['dry-run'] && !values['skip-build']
      ? join(root, cfg.outDir, `${cfg.prefix}<built>.tgz`)
      : await latestTarball(cfg.outDir)
    built.push({ key, npmName: cfg.npmName, prefix: cfg.prefix, tarball })
  } else if (Object.hasOwn(STANDALONE_SLUGS, key)) {
    const npmName = STANDALONE_SLUGS[key]!
    const outDir = join('artifacts/standalone', key)
    const slug = key === 'sqlite-cas' ? 'chronolog-db' : `chronolog-${key}`
    if (!values['skip-build'] && !values['dry-run']) {
      process.stdout.write(`Building ${npmName}...\n`)
      execFileSync(process.execPath, ['tools/package-standalone.ts', key, ...buildFlags, '--output', outDir], { cwd: root, stdio: 'inherit' })
    }
    const tarball = values['dry-run'] && !values['skip-build']
      ? join(root, outDir, `${slug}-<built>.tgz`)
      : await latestTarball(outDir)
    built.push({ key, npmName, prefix: `${slug}-`, tarball })
  } else {
    throw new Error(`UNKNOWN_PACKAGE:${key}`)
  }
}

if (!values['dry-run']) {
  await mkdir(artifactAbsDir, { recursive: true })
}

for (const item of built) {
  const destName = basename(item.tarball)
  const destAbs = join(artifactAbsDir, destName)
  const pinValue = `file:${relative(targetDir, destAbs).replaceAll('\\', '/')}`

  if (values.prune && !values['dry-run']) {
    const existing = await readdir(artifactAbsDir)
    for (const file of existing) {
      if (file.startsWith(item.prefix) && file.endsWith('.tgz') && file !== destName) {
        await unlink(join(artifactAbsDir, file))
        process.stdout.write(`  pruned ${join(artifactRelDir, file)}\n`)
      }
    }
  }

  if (!values['dry-run']) {
    await copyFile(item.tarball, destAbs)
  }

  // Update whichever dependency section already declares this package (preferring devDependencies if new).
  if (targetPkg.dependencies && Object.hasOwn(targetPkg.dependencies, item.npmName)) {
    targetPkg.dependencies[item.npmName] = pinValue
  } else {
    targetPkg.devDependencies ??= {}
    targetPkg.devDependencies[item.npmName] = pinValue
  }
  process.stdout.write(`${values['dry-run'] ? '[dry-run] ' : ''}pinned ${item.npmName} -> ${pinValue}\n`)
}

if (!values['dry-run']) {
  await writeFile(targetPkgPath, `${JSON.stringify(targetPkg, null, 2)}\n`, 'utf8')
  if (!values['no-install']) {
    process.stdout.write(`Refreshing lockfile & node_modules in ${targetDir}...\n`)
    execNpmSync(['install', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: targetDir, stdio: 'inherit' })
  }
}
