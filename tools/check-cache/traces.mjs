// Turns the tracer's files (./tracer.mjs) into the inputs of each check.
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, resolve, sep } from 'node:path'
import { storedPath } from './inputs.mjs'

/** @typedef {{ start: any, records: any[], children: any[], file: string | null }} TracedProcess */

/** @returns {TracedProcess[]} every traced process and thread, linked to the ones it started */
export function readTraces(dir) {
  const processes = []
  for (const name of readdirSync(dir).filter(name => name.endsWith('.jsonl'))) {
    const records = []
    for (const line of readFileSync(join(dir, name), 'utf8').split('\n')) {
      if (line === '') continue
      try { records.push(JSON.parse(line)) } catch { records.push({ t: 'u', reason: 'a trace was cut off' }) }
    }
    const start = records.shift()
    if (start?.t === 'start') processes.push({ start, records, children: [], file: null })
  }
  const bySpawn = new Map(processes.filter(p => p.start.spawn !== null).map(p => [p.start.spawn, p]))
  for (const p of processes) {
    const never = new Set(p.records.filter(r => r.t === 'n').map(r => r.id))
    for (const r of p.records) if (r.t === 's' && !never.has(r.id)) p.children.push(bySpawn.get(r.id) ?? { missing: r.cmd })
  }
  return processes
}

/**
 * Packages pnpm installed are covered by the lockfiles in every key (./store.mjs), so what is read
 * from them is not listed. A workspace package reached through node_modules is listed at its source.
 * @returns {(path: string) => string | null}
 */
export function pathMapper(root) {
  const installed = join(root, 'node_modules', '.pnpm') + sep
  const packages = new Map()
  return path => {
    if (path.startsWith(installed) || path + sep === installed) return null
    const match = /^(.*[/\\]node_modules[/\\](?:@[^/\\]+[/\\])?[^/\\@.][^/\\]*)(.*)$/u.exec(path)
    if (match === null || !path.startsWith(root + sep)) return path
    const [, dir, rest] = match
    let real = packages.get(dir)
    if (real === undefined) {
      try { real = realpathSync(dir) } catch { real = dir }
      packages.set(dir, real)
    }
    return (real + sep).startsWith(installed) ? null : real + rest
  }
}

/** Every record of `p` and everything it started, with the reasons it cannot be stored. */
function gather(p, into) {
  for (const r of p.records) {
    if (r.t === 'u') into.reasons.add(r.reason)
    else if ('fdrp'.includes(r.t)) into.records.push(r)
  }
  for (const child of p.children) {
    if ('missing' in child) into.reasons.add('starts a process the tracer cannot follow: ' + child.missing)
    else gather(child, into)
  }
  return into
}

/** The file behind a module id a worker asked Vitest's main process for, or null for a virtual one. */
function moduleFile(root, id) {
  const path = id.replace(/^\/@fs\//u, '/').replace(/^file:\/\//u, '').replace(/[?#].*$/u, '')
  if (path.includes('\0') || path.startsWith('/@') || !/^(?:\/|[A-Za-z]:[/\\])/u.test(path)) return null
  try { if (statSync(path).isFile()) return resolve(path) } catch { /* maybe relative to the root */ }
  return join(root, path)
}

/**
 * The inputs of every test file one Vitest run (forks pool, a process per file) executed. A file's
 * are what its own worker and the processes that worker started read, the modules it asked the main
 * process for, and everything else the main process read: configuration, setup, resolution. Two
 * things the main process does are not inputs of a file: listing directories before any worker
 * starts, which is how test files are found, and reading a module only other files asked for.
 * @param {string} root
 * @param {string} dir the trace directory
 * @returns {Map<string, { reasons: string[], records: { t: string, p: string, size?: number, mtime?: number }[] }>}
 */
export function vitestInputs(root, dir) {
  const map = pathMapper(root)
  const processes = readTraces(dir)
  const roots = processes.filter(p => p.start.spawn === null)
  const files = new Map()
  if (roots.length !== 1) return files
  const [main] = roots
  const shared = { reasons: new Set(), records: [] }
  const workers = []
  for (const child of main.children) {
    const owners = 'missing' in child ? [] : child.records.filter(r => r.t === 'o')
    if (owners.length === 1) workers.push({ file: storedPath(root, owners[0].p), process: child })
    else if ('missing' in child) shared.reasons.add('the run starts a process the tracer cannot follow: ' + child.missing)
    else if (owners.length > 1) shared.reasons.add('a worker ran several test files')
    else gather(child, shared)
  }
  const modules = new Map(workers.map(w => [w, new Set(w.process.records.filter(r => r.t === 'm').map(r => moduleFile(root, r.id)).filter(path => path !== null))]))
  const requested = new Set([...modules.values()].flatMap(set => [...set]))
  let started = false
  const read = new Map()
  for (const r of main.records) {
    if (r.t === 's') started = true
    if (r.t === 'u') shared.reasons.add(r.reason)
    if (!'fdrp'.includes(r.t) || (r.t === 'd' && !started)) continue
    if (r.t === 'f') read.set(r.p, r)
    if (r.t !== 'f' || !requested.has(r.p)) shared.records.push(r)
  }
  for (const w of workers) {
    const own = gather(w.process, { reasons: new Set(shared.reasons), records: [...shared.records] })
    const mine = modules.get(w)
    // The channel this reads is Vitest's own: without the test file itself on it, it is not understood
    if (!mine.has(join(root, w.file))) own.reasons.add('its module requests were not seen')
    for (const path of mine) {
      const seen = read.get(path)
      if (seen !== undefined) own.records.push(seen)
      // An external module: the worker loaded it itself
      else if (map(path) !== null && !own.records.some(r => r.t === 'f' && r.p === path)) {
        own.reasons.add('a module was read where no tracer runs: ' + storedPath(root, path))
      }
    }
    if (files.has(w.file)) own.reasons.add('it ran more than once')
    files.set(w.file, { reasons: [...own.reasons].sort(), records: own.records })
  }
  return files
}

/**
 * Digests what was read, as it is now. A file that is no longer as the run saw it (size or time
 * differ) gives a reason instead, as nothing says what the run read.
 * @param {import('./inputs.mjs').InputReader} reader
 * @returns {{ reasons: string[], inputs: import('./inputs.mjs').InputRecord[] }}
 */
export function digestInputs(reader, { reasons, records }, map = pathMapper(reader.root)) {
  const why = new Set(reasons)
  const inputs = new Map()
  for (const r of records) {
    const path = map(r.p)
    if (path === null) continue
    if (r.t === 'f') {
      let now = null
      try { now = statSync(r.p) } catch { /* missing */ }
      if ((now?.size ?? null) !== r.size || (now?.mtimeMs ?? null) !== r.mtime) why.add('an input changed while it ran: ' + storedPath(reader.root, r.p))
    }
    const stored = storedPath(reader.root, path)
    inputs.set(r.t + stored, [r.t, stored, reader.value(r.t, stored)])
  }
  return { reasons: [...why].sort(), inputs: [...inputs.values()] }
}
