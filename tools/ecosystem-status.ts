/**
 * Inspect the Chronolog ecosystem sibling repositories: branch, HEAD SHA, ahead/behind
 * `origin/main` (flagging DIVERGED), dirty file count, worktree count (warning if >10),
 * and pinned Chronolog / OS / Tendriller versions.
 *
 *   node tools/ecosystem-status.ts [--root <dir>] [--npm] [--json] [--strict]
 */
import './lib/contain-tmp.ts'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

const REPOS = [
  'chronolog',
  'chronolog-os',
  'chronolog-ledger',
  'tendriller',
  'tendriller-contrib',
  'namlu',
  'chronolog-rattle',
] as const

const NPM_PACKAGES = [
  '@chronolog/peer-session',
  '@chronolog/pack',
  '@chronolog/ledger',
  '@chronolog/wasm-os',
  '@chronolog/wasm-os-tools',
  '@chronolog/wasm-os-apps',
] as const

const WORKTREE_WARN_THRESHOLD = 10

interface PinEntry {
  readonly source: string
  readonly package: string
  readonly version: string
  readonly dirty?: boolean
  readonly commit?: string
}

interface RepoStatus {
  readonly name: string
  readonly path: string
  readonly present: boolean
  readonly branch: string | null
  readonly sha: string | null
  readonly shortSha: string | null
  readonly baseRef: string | null
  readonly ahead: number | null
  readonly behind: number | null
  readonly diverged: boolean
  readonly dirty: number | null
  readonly worktrees: number | null
  readonly worktreeWarning: boolean
  readonly version: string | null
  readonly wasmOsVersion: string | null
  readonly pins: PinEntry[]
  readonly mismatches: string[]
}

/** Run a git command inside `cwd`, returning trimmed stdout or `null` on failure. */
function git(cwd: string, args: readonly string[]): string | null {
  try {
    return execFileSync('git', [...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
  } catch {
    return null
  }
}

/** Read and parse a JSON file if it exists, returning `null` otherwise. */
function readJson(filePath: string): unknown {
  if (!existsSync(filePath)) return null
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'))
  } catch {
    return null
  }
}

/** Extract a semver-like version string from a dependency spec or tarball filename. */
function extractVersion(raw: string): string {
  const tgz = raw.match(/-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\.tgz$/u)
  if (tgz !== null && tgz[1] !== undefined) return tgz[1]
  return raw.replace(/^[~^]/u, '')
}

/** Collect pinned Chronolog / OS / Tendriller versions from known manifest and pin files. */
function readPins(repoDir: string): { version: string | null; wasmOsVersion: string | null; pins: PinEntry[] } {
  const pins: PinEntry[] = []
  let version: string | null = null
  let wasmOsVersion: string | null = null

  const pkg = readJson(join(repoDir, 'package.json')) as Record<string, unknown> | null
  if (pkg !== null && typeof pkg === 'object') {
    if (typeof pkg.version === 'string') version = pkg.version
    const sections: readonly [string, unknown][] = [
      ['package.json:dependencies', pkg.dependencies],
      ['package.json:devDependencies', pkg.devDependencies],
      ['package.json:pnpm.overrides', pkg.pnpm && typeof pkg.pnpm === 'object' ? (pkg.pnpm as Record<string, unknown>).overrides : null],
    ]
    for (const [source, section] of sections) {
      if (section === null || typeof section !== 'object') continue
      for (const [name, spec] of Object.entries(section as Record<string, unknown>)) {
        if (typeof spec !== 'string') continue
        if (name.startsWith('@chronolog/') || name.startsWith('tendriller')) {
          pins.push({ source, package: name, version: extractVersion(spec) })
        }
      }
    }
  }

  const wasmOsPkg = readJson(join(repoDir, 'packages/wasm-os/package.json')) as Record<string, unknown> | null
  if (wasmOsPkg !== null && typeof wasmOsPkg === 'object' && typeof wasmOsPkg.version === 'string') {
    wasmOsVersion = wasmOsPkg.version
  }

  const runtimePkg = readJson(join(repoDir, 'packages/runtime/package.json')) as Record<string, unknown> | null
  if (runtimePkg !== null && typeof runtimePkg === 'object') {
    for (const field of ['dependencies', 'devDependencies']) {
      const section = runtimePkg[field]
      if (section === null || typeof section !== 'object') continue
      for (const [name, spec] of Object.entries(section as Record<string, unknown>)) {
        if (typeof spec !== 'string') continue
        if (name.startsWith('@chronolog/')) {
          pins.push({ source: `packages/runtime/package.json:${field}`, package: name, version: extractVersion(spec) })
        }
      }
    }
  }

  const pinJson = readJson(join(repoDir, 'vendor/chronolog/PIN.json')) as Record<string, unknown> | null
  if (pinJson !== null && typeof pinJson === 'object' && pinJson.packages !== null && typeof pinJson.packages === 'object') {
    const pinDirty = pinJson.dirty === true
    const pinSource = typeof pinJson.source === 'string' ? pinJson.source : undefined
    for (const [name, entry] of Object.entries(pinJson.packages as Record<string, unknown>)) {
      if (entry === null || typeof entry !== 'object') continue
      const rec = entry as Record<string, unknown>
      if (typeof rec.version === 'string') {
        const entryDirty = rec.dirty === true || pinDirty
        const commit = typeof rec.source === 'string' ? rec.source : pinSource
        pins.push({
          source: 'vendor/chronolog/PIN.json',
          package: name,
          version: rec.version,
          ...(entryDirty ? { dirty: true } : {}),
          ...(commit !== undefined ? { commit } : {}),
        })
      }
    }
  }

  const externalJson = readJson(join(repoDir, 'test/artifacts/external.json'))
  if (Array.isArray(externalJson)) {
    for (const item of externalJson) {
      if (item === null || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      if (typeof rec.name === 'string' && typeof rec.file === 'string') {
        pins.push({
          source: 'test/artifacts/external.json',
          package: rec.name,
          version: extractVersion(rec.file),
        })
      }
    }
  }

  const tendrillerSourcePath = join(repoDir, 'TENDRILLER_SOURCE')
  if (existsSync(tendrillerSourcePath)) {
    try {
      const commit = readFileSync(tendrillerSourcePath, 'utf8').trim()
      if (commit.length > 0) {
        pins.push({ source: 'TENDRILLER_SOURCE', package: 'tendriller', version: commit.slice(0, 9), commit })
      }
    } catch {
      /* ignore unreadable pin */
    }
  }

  return { version, wasmOsVersion, pins }
}

/** Inspect a single sibling repository. */
function inspectRepo(rootDir: string, name: string): RepoStatus {
  const repoDir = join(rootDir, name)
  if (!existsSync(repoDir)) {
    return {
      name,
      path: repoDir,
      present: false,
      branch: null,
      sha: null,
      shortSha: null,
      baseRef: null,
      ahead: null,
      behind: null,
      diverged: false,
      dirty: null,
      worktrees: null,
      worktreeWarning: false,
      version: null,
      wasmOsVersion: null,
      pins: [],
      mismatches: [],
    }
  }

  const branch = git(repoDir, ['rev-parse', '--abbrev-ref', 'HEAD'])
  const sha = git(repoDir, ['rev-parse', 'HEAD'])
  const shortSha = sha === null ? null : sha.slice(0, 9)

  let baseRef: string | null = null
  for (const candidate of ['origin/main', 'origin/master']) {
    if (git(repoDir, ['rev-parse', '--verify', candidate]) !== null) {
      baseRef = candidate
      break
    }
  }

  let ahead: number | null = null
  let behind: number | null = null
  if (baseRef !== null) {
    const counts = git(repoDir, ['rev-list', '--left-right', '--count', `HEAD...${baseRef}`])
    if (counts !== null) {
      const parts = counts.split(/\s+/u)
      if (parts.length === 2) {
        const a = Number(parts[0])
        const b = Number(parts[1])
        if (Number.isFinite(a) && Number.isFinite(b)) {
          ahead = a
          behind = b
        }
      }
    }
  }
  const diverged = ahead !== null && behind !== null && ahead > 0 && behind > 0

  const porcelain = git(repoDir, ['status', '--porcelain'])
  const dirty = porcelain === null ? null : porcelain === '' ? 0 : porcelain.split('\n').filter(Boolean).length

  const wtOut = git(repoDir, ['worktree', 'list', '--porcelain'])
  const worktrees = wtOut === null ? null : wtOut.split('\n').filter(line => line.startsWith('worktree ')).length
  const worktreeWarning = worktrees !== null && worktrees > WORKTREE_WARN_THRESHOLD

  const { version, wasmOsVersion, pins } = readPins(repoDir)

  return {
    name,
    path: repoDir,
    present: true,
    branch,
    sha,
    shortSha,
    baseRef,
    ahead,
    behind,
    diverged,
    dirty,
    worktrees,
    worktreeWarning,
    version,
    wasmOsVersion,
    pins,
    mismatches: [],
  }
}

/** Evaluate cross-repo pin mismatches in place on `statuses`. */
function checkPinMismatches(statuses: readonly RepoStatus[]): void {
  const byName = new Map(statuses.map(s => [s.name, s]))
  const chronologVersion = byName.get('chronolog')?.version ?? null
  const wasmOsVersion = byName.get('chronolog-os')?.wasmOsVersion ?? null
  const tendrillerSha = byName.get('tendriller')?.sha ?? null

  for (const repo of statuses) {
    if (!repo.present) continue
    const seen = new Set<string>()
    const addMismatch = (msg: string): void => {
      if (!seen.has(msg)) {
        seen.add(msg)
        repo.mismatches.push(msg)
      }
    }

    for (const pin of repo.pins) {
      if (pin.dirty === true) {
        addMismatch(`${pin.source} marks ${pin.package} dirty`)
      }
      if (pin.version.startsWith('workspace:')) continue
      if (pin.package === '@chronolog/wasm-os') {
        if (wasmOsVersion !== null && pin.version !== wasmOsVersion) {
          addMismatch(`${pin.package} pinned at ${pin.version} (chronolog-os is ${wasmOsVersion})`)
        }
        continue
      }
      if (pin.package.startsWith('@chronolog/wasm-os-') || pin.package === '@chronolog/ledger') continue
      if (pin.package.startsWith('@chronolog/') && chronologVersion !== null && pin.version !== chronologVersion) {
        addMismatch(`${pin.package} pinned at ${pin.version} (chronolog is ${chronologVersion})`)
      }
      if (pin.package === 'tendriller' && pin.commit !== undefined && tendrillerSha !== null && !tendrillerSha.startsWith(pin.commit) && !pin.commit.startsWith(tendrillerSha)) {
        addMismatch(`TENDRILLER_SOURCE ${pin.commit.slice(0, 9)} != tendriller HEAD ${tendrillerSha.slice(0, 9)}`)
      }
    }
  }
}

/** Fetch latest published versions from the npm registry. */
async function fetchNpmVersions(): Promise<Record<string, string | null>> {
  const out: Record<string, string | null> = {}
  await Promise.all(NPM_PACKAGES.map(async pkg => {
    const url = new URL(`${pkg}/latest`, 'https://registry.npmjs.org/')
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(8_000) })
      if (!res.ok) {
        out[pkg] = null
        return
      }
      const data = (await res.json()) as { version?: unknown }
      out[pkg] = typeof data.version === 'string' ? data.version : null
    } catch {
      out[pkg] = null
    }
  }))
  return out
}

/** Build a compact one-line summary of a repo's version and pins for the table. */
function formatPins(repo: RepoStatus): string {
  const parts: string[] = []
  if (repo.name === 'chronolog' && repo.version !== null) parts.push(`self=${repo.version}`)
  if (repo.name === 'chronolog-os' && repo.wasmOsVersion !== null) parts.push(`wasm-os=${repo.wasmOsVersion}`)

  const grouped = new Map<string, Set<string>>()
  for (const pin of repo.pins) {
    const key = pin.package === '@chronolog/peer-session'
      ? 'chronolog'
      : pin.package === '@chronolog/wasm-os'
        ? 'wasm-os'
        : pin.package === 'tendriller'
          ? 'tendriller'
          : null
    if (key === null) continue
    let set = grouped.get(key)
    if (set === undefined) {
      set = new Set()
      grouped.set(key, set)
    }
    set.add(pin.dirty === true ? `${pin.version}(dirty)` : pin.version)
  }
  for (const [k, vals] of grouped) {
    parts.push(`${k}=${[...vals].join(',')}`)
  }
  return parts.length > 0 ? parts.join(' ') : '-'
}

/** Format ahead/behind column with explicit DIVERGED marker. */
function formatSync(repo: RepoStatus): string {
  if (!repo.present) return 'MISSING'
  if (repo.ahead === null || repo.behind === null) return 'no-remote'
  if (repo.diverged) return `+${repo.ahead}/-${repo.behind} DIVERGED`
  if (repo.ahead === 0 && repo.behind === 0) return '0/0'
  return `+${repo.ahead}/-${repo.behind}`
}

/** Render an ASCII table from header + rows. */
function renderTable(headers: readonly string[], rows: readonly (readonly string[])[]): string {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map(r => (r[i] ?? '').length)))
  const fmt = (cols: readonly string[]): string => cols.map((c, i) => c.padEnd(widths[i] ?? 0)).join('  ').trimEnd()
  const sep = widths.map(w => '-'.repeat(w)).join('  ')
  return [fmt(headers), sep, ...rows.map(fmt)].join('\n')
}

async function main(): Promise<void> {
  const { values } = parseArgs({
    options: {
      root: { type: 'string', default: resolve(import.meta.dirname, '..', '..') },
      npm: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      strict: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  })

  if (values.help) {
    console.log('Usage: node tools/ecosystem-status.ts [--root <dir>] [--npm] [--json] [--strict]')
    return
  }

  const rootDir = resolve(values.root ?? resolve(import.meta.dirname, '..', '..'))
  const statuses = REPOS.map(name => inspectRepo(rootDir, name))
  checkPinMismatches(statuses)
  const npm = values.npm ? await fetchNpmVersions() : null

  const hasDivergence = statuses.some(s => s.diverged)
  const hasMismatch = statuses.some(s => s.mismatches.length > 0)

  if (values.json) {
    console.log(JSON.stringify({
      root: rootDir,
      repos: statuses,
      ...(npm !== null ? { npm } : {}),
      ok: !hasDivergence && !hasMismatch,
    }, null, 2))
  } else {
    const headers = ['REPO', 'BRANCH', 'HEAD', 'ORIGIN/MAIN', 'DIRTY', 'WT', 'PINS']
    const rows = statuses.map(s => [
      s.name,
      s.branch ?? '-',
      s.shortSha ?? '-',
      formatSync(s),
      s.dirty === null ? '-' : String(s.dirty),
      s.worktrees === null ? '-' : s.worktreeWarning ? `${s.worktrees}!` : String(s.worktrees),
      formatPins(s),
    ])
    console.log(`Ecosystem root: ${rootDir}`)
    console.log(renderTable(headers, rows))

    const warnings = [
      ...statuses.filter(s => s.diverged).map(s => `DIVERGED: ${s.name} (${s.branch} +${s.ahead}/-${s.behind} vs ${s.baseRef})`),
      ...statuses.filter(s => s.worktreeWarning).map(s => `WORKTREES: ${s.name} has ${s.worktrees} worktrees (>${WORKTREE_WARN_THRESHOLD})`),
      ...statuses.flatMap(s => s.mismatches.map(m => `PIN MISMATCH: ${s.name}: ${m}`)),
    ]
    if (warnings.length > 0) {
      console.log('\nWarnings:')
      for (const w of warnings) console.log(`  - ${w}`)
    }
    if (npm !== null) {
      console.log('\nnpm registry (latest):')
      for (const pkg of NPM_PACKAGES) {
        console.log(`  ${pkg.padEnd(28)} ${npm[pkg] ?? 'unavailable'}`)
      }
    }
  }

  if (values.strict && (hasDivergence || hasMismatch)) {
    process.exitCode = 1
  }
}

await main()
