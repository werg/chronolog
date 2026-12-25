/* global console, process, URL, fetch, AbortSignal */
/**
 * Inspect the Chronolog ecosystem sibling repositories: branch, HEAD SHA, ahead/behind
 * `origin/main` (flagging DIVERGED), dirty file count, worktree count (warning if >10),
 * and pinned Chronolog / OS / Tendriller versions.
 *
 *   node tools/ecosystem-status.mjs [--root <dir>] [--npm] [--json] [--strict]
 */
import './lib/contain-tmp.mjs'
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
]

const NPM_PACKAGES = [
  '@chronolog/peer-session',
  '@chronolog/pack',
  '@chronolog/ledger',
  '@chronolog/wasm-os',
  '@chronolog/wasm-os-tools',
  '@chronolog/wasm-os-apps',
]

const WORKTREE_WARN_THRESHOLD = 10

/**
 * @typedef {{
 *   source: string,
 *   package: string,
 *   version: string,
 *   dirty?: boolean,
 *   commit?: string,
 * }} PinEntry
 *
 * @typedef {{
 *   name: string,
 *   path: string,
 *   present: boolean,
 *   branch: string | null,
 *   sha: string | null,
 *   shortSha: string | null,
 *   baseRef: string | null,
 *   ahead: number | null,
 *   behind: number | null,
 *   diverged: boolean,
 *   dirty: number | null,
 *   worktrees: number | null,
 *   worktreeWarning: boolean,
 *   version: string | null,
 *   wasmOsVersion: string | null,
 *   pins: PinEntry[],
 *   mismatches: string[],
 * }} RepoStatus
 */

/**
 * Run a git command inside `cwd`, returning trimmed stdout or `null` on failure.
 * @param {string} cwd
 * @param {readonly string[]} args
 * @returns {string | null}
 */
function git(cwd, args) {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
  } catch {
    return null
  }
}

/**
 * Read and parse a JSON file if it exists, returning `null` otherwise.
 * @param {string} filePath
 * @returns {unknown}
 */
function readJson(filePath) {
  if (!existsSync(filePath)) return null
  try {
    return JSON.parse(readFileSync(filePath, 'utf8'))
  } catch {
    return null
  }
}

/**
 * Extract a semver-like version string from a dependency spec or tarball filename.
 * @param {string} raw
 * @returns {string}
 */
function extractVersion(raw) {
  const tgz = raw.match(/-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\.tgz$/u)
  if (tgz !== null) return tgz[1]
  return raw.replace(/^[~^]/u, '')
}

/**
 * Collect pinned Chronolog / OS / Tendriller versions from known manifest and pin files.
 * @param {string} repoDir
 * @returns {{ version: string | null, wasmOsVersion: string | null, pins: PinEntry[] }}
 */
function readPins(repoDir) {
  /** @type {PinEntry[]} */
  const pins = []
  /** @type {string | null} */
  let version = null
  /** @type {string | null} */
  let wasmOsVersion = null

  const pkg = /** @type {Record<string, unknown> | null} */ (readJson(join(repoDir, 'package.json')))
  if (pkg !== null && typeof pkg === 'object') {
    if (typeof pkg.version === 'string') version = pkg.version
    /** @type {readonly [string, unknown][]} */
    const sections = [
      ['package.json:dependencies', pkg.dependencies],
      ['package.json:devDependencies', pkg.devDependencies],
      ['package.json:pnpm.overrides', pkg.pnpm && typeof pkg.pnpm === 'object' ? /** @type {Record<string, unknown>} */ (pkg.pnpm).overrides : null],
    ]
    for (const [source, section] of sections) {
      if (section === null || typeof section !== 'object') continue
      for (const [name, spec] of Object.entries(/** @type {Record<string, unknown>} */ (section))) {
        if (typeof spec !== 'string') continue
        if (name.startsWith('@chronolog/') || name.startsWith('tendriller')) {
          pins.push({ source, package: name, version: extractVersion(spec) })
        }
      }
    }
  }

  const wasmOsPkg = /** @type {Record<string, unknown> | null} */ (readJson(join(repoDir, 'packages/wasm-os/package.json')))
  if (wasmOsPkg !== null && typeof wasmOsPkg === 'object' && typeof wasmOsPkg.version === 'string') {
    wasmOsVersion = wasmOsPkg.version
  }

  const runtimePkg = /** @type {Record<string, unknown> | null} */ (readJson(join(repoDir, 'packages/runtime/package.json')))
  if (runtimePkg !== null && typeof runtimePkg === 'object') {
    for (const field of ['dependencies', 'devDependencies']) {
      const section = runtimePkg[field]
      if (section === null || typeof section !== 'object') continue
      for (const [name, spec] of Object.entries(/** @type {Record<string, unknown>} */ (section))) {
        if (typeof spec !== 'string') continue
        if (name.startsWith('@chronolog/')) {
          pins.push({ source: `packages/runtime/package.json:${field}`, package: name, version: extractVersion(spec) })
        }
      }
    }
  }

  const pinJson = /** @type {Record<string, unknown> | null} */ (readJson(join(repoDir, 'vendor/chronolog/PIN.json')))
  if (pinJson !== null && typeof pinJson === 'object' && pinJson.packages !== null && typeof pinJson.packages === 'object') {
    const pinDirty = pinJson.dirty === true
    const pinSource = typeof pinJson.source === 'string' ? pinJson.source : undefined
    for (const [name, entry] of Object.entries(/** @type {Record<string, unknown>} */ (pinJson.packages))) {
      if (entry === null || typeof entry !== 'object') continue
      const rec = /** @type {Record<string, unknown>} */ (entry)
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
      const rec = /** @type {Record<string, unknown>} */ (item)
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

/**
 * Inspect a single sibling repository.
 * @param {string} rootDir
 * @param {string} name
 * @returns {RepoStatus}
 */
function inspectRepo(rootDir, name) {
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

  /** @type {string | null} */
  let baseRef = null
  for (const candidate of ['origin/main', 'origin/master']) {
    if (git(repoDir, ['rev-parse', '--verify', candidate]) !== null) {
      baseRef = candidate
      break
    }
  }

  /** @type {number | null} */
  let ahead = null
  /** @type {number | null} */
  let behind = null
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

/**
 * Evaluate cross-repo pin mismatches in place on `statuses`.
 * @param {readonly RepoStatus[]} statuses
 */
function checkPinMismatches(statuses) {
  const byName = new Map(statuses.map(s => [s.name, s]))
  const chronologVersion = byName.get('chronolog')?.version ?? null
  const wasmOsVersion = byName.get('chronolog-os')?.wasmOsVersion ?? null
  const tendrillerSha = byName.get('tendriller')?.sha ?? null

  for (const repo of statuses) {
    if (!repo.present) continue
    /** @type {Set<string>} */
    const seen = new Set()
    const addMismatch = (/** @type {string} */ msg) => {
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

/**
 * Fetch latest published versions from the npm registry.
 * @returns {Promise<Record<string, string | null>>}
 */
async function fetchNpmVersions() {
  /** @type {Record<string, string | null>} */
  const out = {}
  await Promise.all(NPM_PACKAGES.map(async pkg => {
    const url = new URL(`${pkg}/latest`, 'https://registry.npmjs.org/')
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(8_000) })
      if (!res.ok) {
        out[pkg] = null
        return
      }
      const data = /** @type {{ version?: unknown }} */ (await res.json())
      out[pkg] = typeof data.version === 'string' ? data.version : null
    } catch {
      out[pkg] = null
    }
  }))
  return out
}

/**
 * Build a compact one-line summary of a repo's version and pins for the table.
 * @param {RepoStatus} repo
 * @returns {string}
 */
function formatPins(repo) {
  /** @type {string[]} */
  const parts = []
  if (repo.name === 'chronolog' && repo.version !== null) parts.push(`self=${repo.version}`)
  if (repo.name === 'chronolog-os' && repo.wasmOsVersion !== null) parts.push(`wasm-os=${repo.wasmOsVersion}`)

  /** @type {Map<string, Set<string>>} */
  const grouped = new Map()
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

/**
 * Format ahead/behind column with explicit DIVERGED marker.
 * @param {RepoStatus} repo
 * @returns {string}
 */
function formatSync(repo) {
  if (!repo.present) return 'MISSING'
  if (repo.ahead === null || repo.behind === null) return 'no-remote'
  if (repo.diverged) return `+${repo.ahead}/-${repo.behind} DIVERGED`
  if (repo.ahead === 0 && repo.behind === 0) return '0/0'
  return `+${repo.ahead}/-${repo.behind}`
}

/**
 * Render an ASCII table from header + rows.
 * @param {readonly string[]} headers
 * @param {readonly (readonly string[])[]} rows
 * @returns {string}
 */
function renderTable(headers, rows) {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map(r => (r[i] ?? '').length)))
  const fmt = (/** @type {readonly string[]} */ cols) => cols.map((c, i) => c.padEnd(widths[i] ?? 0)).join('  ').trimEnd()
  const sep = widths.map(w => '-'.repeat(w)).join('  ')
  return [fmt(headers), sep, ...rows.map(fmt)].join('\n')
}

async function main() {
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
    console.log('Usage: node tools/ecosystem-status.mjs [--root <dir>] [--npm] [--json] [--strict]')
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
