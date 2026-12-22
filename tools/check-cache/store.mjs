// The check result store: passes only, each with every input it had.
//
//   <dir>/results.json   { version, records, entries, durations }
//   <dir>/blobs/<sha>    what an entry carries besides (a coverage report)
//
// `records` lists each distinct input record once and an entry names its own by position, so the
// thousands of entries that share a source file cost a number each. An entry's `digest` covers its
// key, inputs and value: one that does not match is ignored, as is a file that cannot be read. An
// absent, damaged or evicted store therefore holds nothing, and everything runs.
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { canonical, sha256 } from './inputs.mjs'

/** Raise it to stop using every stored result (one that proved wrong, say). */
export const STORE_VERSION = 1
/** A pass older than this is run again whatever its inputs say. */
export const MAX_AGE_DAYS = 14
const DAY_MS = 86_400_000

/**
 * @typedef {{ digest: string, key: string, unit: string, inputs: import('./inputs.mjs').InputRecord[], value: any,
 *   commit: string | null, at: string }} Entry
 */

// The environment a check runs with is these variables and nothing else. The first list is part of
// every key; the second says where things are on this machine, and what a check reads there is traced.
const KEYED_ENV = /^(?:CI|TZ|LANG|LANGUAGE|LC_\w+|NODE_ENV|NODE_EXTRA_CA_CERTS|NODE_OPTIONS|FORCE_COLOR|NO_COLOR|RUSTFLAGS|CHRONOLOG_\w+|VITEST\w*|VITE_\w+)$/u
const PLACE_ENV = /^(?:PATH|HOME|USER|LOGNAME|SHELL|TMPDIR|TMP|TEMP|XDG_\w+|CARGO_HOME|RUSTUP_HOME)$/u
const RUN_ENV = /^CHRONOLOG_(?:TRACE_\w+|RUN_TMPDIR|MUTATION_PLAN)$/u

/** @returns {Record<string, string>} */
export function checkEnv(env = process.env) {
  return Object.fromEntries(Object.entries(env).filter(([name]) => KEYED_ENV.test(name) || PLACE_ENV.test(name)))
}

function osRelease() {
  try {
    const text = readFileSync('/etc/os-release', 'utf8')
    return ['ID', 'VERSION_ID'].map(name => new RegExp(`^${name}="?([^"\n]*)`, 'mu').exec(text)?.[1] ?? '').join('-')
  } catch { return '' }
}

const digestOf = path => existsSync(path) ? sha256(readFileSync(path)) : null

/** What every key holds besides the check itself: the machine, the toolchain, the installed packages, the environment and this code. */
export function runKey(root, env = process.env) {
  const own = readdirSync(import.meta.dirname).filter(name => name.endsWith('.mjs')).sort()
  const report = /** @type {any} */ (process.report?.getReport?.())
  return {
    store: STORE_VERSION,
    runner: sha256(own.map(name => name + ':' + digestOf(join(import.meta.dirname, name))).join('\n')),
    node: process.version, platform: process.platform, arch: process.arch,
    os: osRelease() || (report?.header?.osRelease ?? ''), libc: report?.header?.glibcVersionRuntime ?? '',
    cpus: availableParallelism(),
    lockfile: digestOf(join(root, 'pnpm-lock.yaml')), installed: digestOf(join(root, 'node_modules/.pnpm/lock.yaml')),
    env: Object.fromEntries(Object.entries(env).filter(([name]) => KEYED_ENV.test(name) && !RUN_ENV.test(name)).sort()),
  }
}

/** @param {object} run {@link runKey}'s @param {object} check */
export const keyOf = (run, check) => sha256(canonical({ run, check }))

const entryDigest = ({ key, inputs, value, at }) =>
  sha256(canonical({ key, inputs: inputs.map(record => record.join('\0')).sort(), value: value ?? null, at }))

export class ResultStore {
  /** @type {Map<string, Entry[]>} */
  #entries = new Map()
  /** @type {Record<string, number>} */
  durations = {}
  added = 0

  /** @param {string} dir */
  constructor(dir, { now = Date.now(), maxAgeDays = MAX_AGE_DAYS } = {}) {
    this.dir = resolve(dir)
    this.now = now
    this.maxAgeMs = maxAgeDays * DAY_MS
    this.#read(this.dir, false)
  }

  get size() { return [...this.#entries.values()].reduce((n, list) => n + list.length, 0) }

  /** Takes the entries of another store, as the ones a shard wrote. */
  absorb(dir) { return this.#read(resolve(dir), true) }

  #read(dir, adding) {
    let data
    try { data = JSON.parse(readFileSync(join(dir, 'results.json'), 'utf8')) } catch { return 0 }
    if (data?.version !== STORE_VERSION || !Array.isArray(data.records) || !Array.isArray(data.entries)) return 0
    let taken = 0
    for (const stored of data.entries) {
      try {
        const entry = { ...stored, inputs: stored.inputs.map(i => data.records[i]) }
        if (entryDigest(entry) !== entry.digest || !this.#fresh(entry)) continue
        if (entry.value?.blob !== undefined) {
          const blob = readFileSync(join(dir, 'blobs', entry.value.blob))
          if (sha256(blob) !== entry.value.blob) continue
          if (adding) this.#writeBlob(blob)
        }
        this.#insert(entry)
        taken += 1
      } catch { /* a damaged entry is no entry */ }
    }
    for (const [unit, ms] of Object.entries(data.durations ?? {})) if (Number.isFinite(ms) && ms >= 0) this.durations[unit] = ms
    if (adding) this.added += taken
    return taken
  }

  #fresh(entry) {
    const age = this.now - Date.parse(entry.at)
    return age <= this.maxAgeMs && age > -DAY_MS // not dated in the future either; an unreadable date is neither
  }

  #insert(entry) {
    const list = (this.#entries.get(entry.key) ?? []).filter(other => other.digest !== entry.digest)
    // Two, so that a change and its revert both find their results
    this.#entries.set(entry.key, [...list, entry].sort((a, b) => a.at < b.at ? 1 : -1).slice(0, 2))
  }

  /**
   * A stored pass of this check whose every input is unchanged, or why there is none.
   * @param {string} key
   * @param {import('./inputs.mjs').InputReader} reader
   * @returns {{ entry: Entry, why: null } | { entry: null, why: string }}
   */
  lookup(key, reader) {
    let why = 'no stored pass'
    for (const entry of this.#entries.get(key) ?? []) {
      const changed = entry.inputs.find(record => !reader.holds(record))
      if (changed === undefined) return { entry, why: null }
      why = 'changed: ' + changed[1]
    }
    return { entry: null, why }
  }

  /**
   * Stores a pass. The caller vouches that it passed; its inputs come from a complete trace.
   * @param {{ key: string, unit: string, inputs: Entry['inputs'], value?: any, blob?: Buffer, commit: string | null }} pass
   */
  add({ key, unit, inputs, value = null, blob, commit }) {
    if (inputs.length === 0) throw new Error('A pass without inputs was not traced: ' + unit)
    const kept = blob === undefined ? value : { ...value, blob: this.#writeBlob(blob) }
    const entry = { digest: '', key, unit, inputs, value: kept, commit, at: new Date(this.now).toISOString() }
    entry.digest = entryDigest(entry)
    this.#insert(entry)
    this.added += 1
    return entry
  }

  #writeBlob(bytes) {
    const name = sha256(bytes)
    mkdirSync(join(this.dir, 'blobs'), { recursive: true })
    const path = join(this.dir, 'blobs', name)
    if (!existsSync(path)) replaceFile(path, bytes)
    return name
  }

  /** @param {Entry} entry */
  blob(entry) { return readFileSync(join(this.dir, 'blobs', entry.value.blob)) }

  save() {
    const records = [], index = new Map(), entries = []
    for (const entry of [...this.#entries.values()].flat()) {
      entries.push({ ...entry, inputs: entry.inputs.map(record => {
        const id = record.join('\0')
        let at = index.get(id)
        if (at === undefined) { index.set(id, at = records.length); records.push(record) }
        return at
      }) })
    }
    mkdirSync(this.dir, { recursive: true })
    replaceFile(join(this.dir, 'results.json'), JSON.stringify({ version: STORE_VERSION, records, entries, durations: this.durations }))
    // Beside the store: whether there is anything new to keep (the workflows' save steps ask)
    if (this.added > 0) writeFileSync(this.dir + '.new', this.added + '\n')
    const used = new Set(entries.map(entry => entry.value?.blob))
    if (existsSync(join(this.dir, 'blobs'))) {
      for (const name of readdirSync(join(this.dir, 'blobs'))) if (!used.has(name)) rmSync(join(this.dir, 'blobs', name), { force: true })
    }
  }
}

function replaceFile(path, bytes) {
  const temporary = `${path}.${process.pid}.tmp`
  writeFileSync(temporary, bytes)
  renameSync(temporary, path)
}
