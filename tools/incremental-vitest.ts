#!/usr/bin/env node
/**
 * Cryptographically input-hashed incremental Vitest runner for Chronolog CI & releases.
 *
 * Each test file's cache key commits:
 *   - OS, CPU arch, Node version, cache format version
 *   - Root config & lockfile (`pnpm-lock.yaml`, `package.json`, `vitest.config.ts`, `tsconfig*.json`, Vitest setup files)
 *   - All non-test files in the test file's workspace package AND every transitive workspace dependency package
 *   - Extra native/proof/spec roots for packages that read them (`proofs/`, `specs/`, `rust/`)
 *   - The test file's own bytes plus any static relative imports it references
 *
 * Only files whose input digest changed (or have no valid pass < MAX_AGE_DAYS old) run under
 * `vitest run --no-file-parallelism`. Set `CHRONOLOG_TEST_CACHE_FULL=1` (weekly schedule or
 * manual dispatch) to run every file fresh, or `CHRONOLOG_TEST_CACHE=0` to disable caching.
 *
 * Usage:
 *   node tools/incremental-vitest.ts [--shard=I/N] [--cache-dir=.cache/chronolog-vitest]
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { ownedTempDir } from './lib/owned-temp.ts'

export const CACHE_VERSION = 'chronolog-vitest-v1'
export const DEFAULT_MAX_AGE_DAYS = 7

const IGNORED_DIRS = new Set(['node_modules', '.git', '.cache', 'dist', 'target', 'artifacts', '.lake'])

const GLOBAL_INPUT_FILES = [
  'pnpm-lock.yaml',
  'package.json',
  'vitest.config.ts',
  'tsconfig.json',
  'tsconfig.scripts.json',
  'tsconfig.programs.json',
  'tools/lib/vitest-owned-tmp.ts',
  'tools/lib/vitest-loud.ts',
  'tools/lib/vitest-asked-names.ts',
  'tools/incremental-vitest.ts',
] as const

/** Extra non-package directories that tests in a given package directory read from disk. */
const PACKAGE_EXTRA_DIRS: Readonly<Record<string, readonly string[]>> = {
  materializer: ['proofs/system', 'proofs/wasm-native'],
  protocol: ['rust'],
  'state-tree': ['rust/core'],
  'zk-seat': ['rust/zk-seat'],
  verify: ['proofs', 'specs'],
}

export interface CacheEntry {
  format: typeof CACHE_VERSION
  file: string
  digest: string
  commit: string
  recordedAt: string
}

interface PackageMeta {
  dirName: string
  name: string
  workspaceDeps: string[]
}

const IMPORT_RE = /(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]|import\(\s*['"](\.[^'"]+)['"]\s*\)/gu

function normRel(base: string, absPath: string): string {
  return relative(base, absPath).split('\\').join('/')
}

function hashFile(absPath: string): string {
  return createHash('sha256').update(readFileSync(absPath)).digest('hex')
}

function walkNonTestFiles(base: string, rootDir: string, out: string[]): void {
  if (!existsSync(rootDir)) return
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      if (IGNORED_DIRS.has(entry.name)) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
      } else if (entry.isSymbolicLink() || entry.isFile()) {
        if (!entry.name.endsWith('.test.ts')) out.push(full)
      }
    }
  }
  walk(rootDir)
  out.sort((a, b) => (normRel(base, a) < normRel(base, b) ? -1 : 1))
}

export function discoverTestFiles(base: string): string[] {
  const packagesDir = join(base, 'packages')
  if (!existsSync(packagesDir)) return []
  const files: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      if (IGNORED_DIRS.has(entry.name)) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.isFile() && entry.name.endsWith('.test.ts')) files.push(normRel(base, full))
    }
  }
  walk(packagesDir)
  return files.sort()
}

export function sliceShard(files: readonly string[], shardIndex: number, shardTotal: number): string[] {
  if (!Number.isInteger(shardIndex) || !Number.isInteger(shardTotal) || shardIndex < 1 || shardIndex > shardTotal) {
    throw new Error(`Invalid shard ${shardIndex}/${shardTotal}`)
  }
  // Modulo assignment spreads slow suites evenly across shards and stays stable when a file is added.
  return files.filter((_, i) => i % shardTotal === shardIndex - 1)
}

function loadWorkspacePackages(base: string): Map<string, PackageMeta> {
  const packagesDir = join(base, 'packages')
  const byDir = new Map<string, PackageMeta>()
  const nameToDir = new Map<string, string>()
  if (!existsSync(packagesDir)) return byDir

  const rawMetas: Array<{ dirName: string; name: string; rawDeps: string[] }> = []
  for (const entry of readdirSync(packagesDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (!entry.isDirectory()) continue
    const pkgJsonPath = join(packagesDir, entry.name, 'package.json')
    if (!existsSync(pkgJsonPath)) continue
    const parsed = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as {
      name?: string
      dependencies?: Record<string, string>
      devDependencies?: Record<string, string>
      peerDependencies?: Record<string, string>
    }
    const name = parsed.name ?? entry.name
    nameToDir.set(name, entry.name)
    const rawDeps = [
      ...Object.keys(parsed.dependencies ?? {}),
      ...Object.keys(parsed.devDependencies ?? {}),
      ...Object.keys(parsed.peerDependencies ?? {}),
    ]
    rawMetas.push({ dirName: entry.name, name, rawDeps })
  }

  for (const meta of rawMetas) {
    const workspaceDeps = [...new Set(meta.rawDeps.map(dep => nameToDir.get(dep)).filter((d): d is string => d !== undefined && d !== meta.dirName))].sort()
    byDir.set(meta.dirName, { dirName: meta.dirName, name: meta.name, workspaceDeps })
  }
  return byDir
}

function resolveRelativeImport(base: string, fromFile: string, specifier: string): string | null {
  const raw = resolve(dirname(fromFile), specifier)
  const candidates = [raw]
  if (raw.endsWith('.js')) {
    candidates.push(raw.slice(0, -3) + '.ts', raw.slice(0, -3) + '.mjs')
  } else if (!/\.[a-z0-9]+$/iu.test(raw)) {
    candidates.push(raw + '.ts', raw + '.mjs', raw + '.js', join(raw, 'index.ts'), join(raw, 'index.js'))
  }
  for (const candidate of candidates) {
    if (!candidate.startsWith(base)) continue
    if (existsSync(candidate) && lstatSync(candidate).isFile()) return candidate
  }
  return null
}

export interface InputHasher {
  digestOf(relTestFile: string): string
}

export function createInputHasher(
  base: string,
  { platform = process.platform, arch = process.arch, nodeVersion = process.versions.node }: {
    platform?: string
    arch?: string
    nodeVersion?: string
  } = {},
): InputHasher {
  const globalHash = createHash('sha256')
  globalHash.update(`${CACHE_VERSION}\0os:${platform}\0arch:${arch}\0node:${nodeVersion}\0`)
  for (const rel of GLOBAL_INPUT_FILES) {
    const abs = join(base, rel)
    if (existsSync(abs)) globalHash.update(`g:${rel}:${hashFile(abs)}\0`)
    else globalHash.update(`g-missing:${rel}\0`)
  }
  const globalDigest = globalHash.digest('hex')

  const packages = loadWorkspacePackages(base)
  const ownPkgHash = new Map<string, string>()
  const closurePkgHash = new Map<string, string>()
  const fileDigestCache = new Map<string, string>()

  const getFileDigest = (absPath: string): string => {
    const cached = fileDigestCache.get(absPath)
    if (cached !== undefined) return cached
    const stat = lstatSync(absPath)
    const digest = stat.isSymbolicLink() ? `link:${readlinkSync(absPath)}` : hashFile(absPath)
    fileDigestCache.set(absPath, digest)
    return digest
  }

  const getOwnPkgHash = (dirName: string): string => {
    const cached = ownPkgHash.get(dirName)
    if (cached !== undefined) return cached
    const h = createHash('sha256')
    h.update(`pkg:${dirName}\0`)
    const files: string[] = []
    walkNonTestFiles(base, join(base, 'packages', dirName), files)
    for (const extra of PACKAGE_EXTRA_DIRS[dirName] ?? []) {
      walkNonTestFiles(base, join(base, extra), files)
    }
    for (const abs of files) h.update(`f:${normRel(base, abs)}:${getFileDigest(abs)}\0`)
    const digest = h.digest('hex')
    ownPkgHash.set(dirName, digest)
    return digest
  }

  const getClosurePkgHash = (dirName: string): string => {
    const cached = closurePkgHash.get(dirName)
    if (cached !== undefined) return cached
    const visited = new Set<string>()
    const queue = [dirName]
    while (queue.length > 0) {
      const cur = queue.pop()!
      if (visited.has(cur)) continue
      visited.add(cur)
      const meta = packages.get(cur)
      if (meta) {
        for (const dep of meta.workspaceDeps) if (!visited.has(dep)) queue.push(dep)
      }
    }
    const h = createHash('sha256')
    for (const dep of [...visited].sort()) h.update(`${dep}:${getOwnPkgHash(dep)}\0`)
    const digest = h.digest('hex')
    closurePkgHash.set(dirName, digest)
    return digest
  }

  return {
    digestOf(relTestFile: string): string {
      const norm = relTestFile.split('\\').join('/')
      const absTest = join(base, norm)
      const pkgDir = norm.startsWith('packages/') ? norm.split('/')[1] ?? '' : ''
      const h = createHash('sha256')
      h.update(`global:${globalDigest}\0file:${norm}:${getFileDigest(absTest)}\0`)
      if (pkgDir) h.update(`closure:${getClosurePkgHash(pkgDir)}\0`)

      // Also hash any relative imports from the test file (e.g. shared test fixtures or another test helper).
      const visitedImports = new Set<string>([absTest])
      const pending = [absTest]
      const extraImports: string[] = []
      while (pending.length > 0) {
        const cur = pending.pop()!
        const src = readFileSync(cur, 'utf8')
        IMPORT_RE.lastIndex = 0
        for (let m = IMPORT_RE.exec(src); m !== null; m = IMPORT_RE.exec(src)) {
          const spec = m[1] ?? m[2]
          if (!spec) continue
          const target = resolveRelativeImport(base, cur, spec)
          if (!target || visitedImports.has(target)) continue
          visitedImports.add(target)
          // Non-test files inside the same package are already covered by closurePkgHash,
          // but hashing cross-package or .test.ts relative imports keeps everything 100% sound.
          const relTarget = normRel(base, target)
          if (relTarget.endsWith('.test.ts') || !relTarget.startsWith(`packages/${pkgDir}/`)) {
            extraImports.push(target)
            if (relTarget.endsWith('.ts') || relTarget.endsWith('.mjs') || relTarget.endsWith('.js')) pending.push(target)
          }
        }
      }
      extraImports.sort((a, b) => (normRel(base, a) < normRel(base, b) ? -1 : 1))
      for (const imp of extraImports) h.update(`imp:${normRel(base, imp)}:${getFileDigest(imp)}\0`)
      return h.digest('hex')
    },
  }
}

export function lookupEntry(
  cacheDir: string,
  relFile: string,
  digest: string,
  { maxAgeDays = DEFAULT_MAX_AGE_DAYS, nowMs = Date.now() }: { maxAgeDays?: number; nowMs?: number } = {},
): CacheEntry | null {
  const entryPath = join(cacheDir, 'entries', `${digest}.json`)
  if (!existsSync(entryPath)) return null
  try {
    const parsed = JSON.parse(readFileSync(entryPath, 'utf8')) as CacheEntry
    if (parsed.format !== CACHE_VERSION || parsed.file !== relFile || parsed.digest !== digest) return null
    const ageMs = nowMs - Date.parse(parsed.recordedAt)
    if (!Number.isFinite(ageMs) || ageMs < 0 || ageMs > maxAgeDays * 86_400_000) return null
    return parsed
  } catch {
    return null
  }
}

export function saveEntry(cacheDir: string, relFile: string, digest: string, commit: string, now = new Date()): void {
  const dir = join(cacheDir, 'entries')
  mkdirSync(dir, { recursive: true })
  const entry: CacheEntry = { format: CACHE_VERSION, file: relFile, digest, commit, recordedAt: now.toISOString() }
  writeFileSync(join(dir, `${digest}.json`), JSON.stringify(entry) + '\n')
}

function parseCli(argv: string[]): { shard: [number, number] | undefined; cacheDir: string; extraArgs: string[] } {
  let shard: [number, number] | undefined
  let cacheDir = '.cache/chronolog-vitest'
  const extraArgs: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg.startsWith('--shard=')) {
      const [a, b] = arg.slice('--shard='.length).split('/').map(Number)
      shard = [a!, b!]
    } else if (arg === '--shard') {
      const [a, b] = (argv[++i] ?? '').split('/').map(Number)
      shard = [a!, b!]
    } else if (arg.startsWith('--cache-dir=')) {
      cacheDir = arg.slice('--cache-dir='.length)
    } else if (arg === '--cache-dir') {
      cacheDir = argv[++i] ?? cacheDir
    } else {
      extraArgs.push(arg)
    }
  }
  return { shard, cacheDir, extraArgs }
}

function main(argv: string[]): number {
  const base = resolve(import.meta.dirname, '..')
  const { shard, cacheDir: rawCacheDir, extraArgs } = parseCli(argv)
  const cacheDir = resolve(base, rawCacheDir)
  const enabled = process.env.CHRONOLOG_TEST_CACHE !== '0' && process.env.CHRONOLOG_TEST_CACHE !== 'false'
  const full = process.env.CHRONOLOG_TEST_CACHE_FULL === '1' || process.env.CHRONOLOG_TEST_CACHE_FULL === 'true'
  const maxAgeDays = Number(process.env.CHRONOLOG_TEST_CACHE_MAX_AGE_DAYS || DEFAULT_MAX_AGE_DAYS)
  const commit = process.env.GITHUB_SHA || 'local'

  const allFiles = discoverTestFiles(base)
  const shardFiles = shard ? sliceShard(allFiles, shard[0], shard[1]) : allFiles
  const hasher = createInputHasher(base)

  const reused: Array<{ file: string; entry: CacheEntry }> = []
  const toRun: Array<{ file: string; digest: string }> = []
  for (const file of shardFiles) {
    const digest = hasher.digestOf(file)
    const hit = enabled && !full ? lookupEntry(cacheDir, file, digest, { maxAgeDays }) : null
    if (hit) reused.push({ file, entry: hit })
    else toRun.push({ file, digest })
  }

  const label = shard ? `shard ${shard[0]}/${shard[1]}` : 'all'
  console.log(`[incremental-vitest] ${label}: ${reused.length} reused, ${toRun.length} to run (total ${shardFiles.length}, full=${full})`)

  const summaryPath = process.env.GITHUB_STEP_SUMMARY
  if (toRun.length === 0) {
    if (summaryPath) {
      appendFileSync(summaryPath, `- **vitest (${label})**: reused all ${reused.length} test file(s) from cache (0 ran)\n`)
    }
    return 0
  }

  const tmp = ownedTempDir('chronolog-inc-vitest-')
  try {
    const vitestEntry = resolve(base, 'node_modules/vitest/vitest.mjs')
    const digestByFile = new Map(toRun.map(t => [t.file, t.digest]))
    // Chunk files so argv stays well below Windows CreateProcessW limits on every OS (no shell needed).
    const CHUNK_SIZE = 60
    let savedCount = 0
    let exitCode = 0
    for (let offset = 0; offset < toRun.length; offset += CHUNK_SIZE) {
      const chunk = toRun.slice(offset, offset + CHUNK_SIZE)
      const jsonOut = join(tmp, `vitest-results-${offset}.json`)
      const args = [vitestEntry, 'run', '--no-file-parallelism', '--reporter=default', '--reporter=json', `--outputFile=${jsonOut}`, ...extraArgs, ...chunk.map(t => t.file)]
      const res = spawnSync(process.execPath, args, { cwd: base, stdio: 'inherit', shell: false })
      if ((res.status ?? 1) !== 0) exitCode = res.status ?? 1
      if (enabled && existsSync(jsonOut)) {
        const report = JSON.parse(readFileSync(jsonOut, 'utf8')) as { testResults?: Array<{ name?: string; status?: string }> }
        for (const item of report.testResults ?? []) {
          if (item.status !== 'passed' || !item.name) continue
          const rel = normRel(base, item.name)
          const digest = digestByFile.get(rel)
          if (digest) {
            saveEntry(cacheDir, rel, digest, commit)
            savedCount += 1
          }
        }
      }
    }
    console.log(`[incremental-vitest] ${label}: saved ${savedCount}/${toRun.length} passing test file(s) to cache`)
    if (summaryPath) {
      appendFileSync(summaryPath, `- **vitest (${label})**: ran ${toRun.length}, reused ${reused.length}, cached ${savedCount} new pass(es)\n`)
    }
    return exitCode
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exitCode = main(process.argv.slice(2))
