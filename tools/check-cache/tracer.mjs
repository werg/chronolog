// Records what a check's processes actually depend on, for the check result store (./store.mjs).
//
// Loaded with `--require` through NODE_OPTIONS (./trace-run.mjs sets it), so it runs in the traced
// command, in every Node process that starts and in every worker thread. It is active only where
// CHRONOLOG_TRACE_DIR is set. Each process or thread appends JSON lines to its own file in that
// directory as it goes, so a killed process still leaves what it read:
//   start   pid, the spawn id its parent gave it (null: the traced command itself), its arguments
//   f       a file it loaded as a module, read, or asked the size or time of
//   d       a directory it listed
//   r       a tree it copied or listed recursively
//   p       a path whose existence, kind or target it checked
//   s       a child process or worker thread it started; one that leaves no trace under that id
//           (a program that is not Node) makes the check unstorable
//   n       a worker thread that ended before it ran anything
//   m       a module a Vitest worker asked its main process for (read there, on its behalf)
//   o       the test file a Vitest worker runs
//   u       a reason the check can never be stored
// Nothing here changes what the check sees: every wrapper calls the original with the same arguments
// and returns its result, and a failure in the tracer makes the check unstorable.
import { Buffer } from 'node:buffer'
import childProcess from 'node:child_process'
import { randomUUID } from 'node:crypto'
import dgram from 'node:dgram'
import dns from 'node:dns'
import fs from 'node:fs'
import module from 'node:module'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join, resolve, sep } from 'node:path'
import process from 'node:process'
import { URL, fileURLToPath } from 'node:url'
import v8 from 'node:v8'
import workerThreads from 'node:worker_threads'

const DIR = 'CHRONOLOG_TRACE_DIR'
const ROOT = 'CHRONOLOG_TRACE_ROOT'
const SPAWN = 'CHRONOLOG_TRACE_SPAWN'
const ESBUILD = Symbol.for('chronolog.check-cache.esbuild')

const traceDir = process.env[DIR]
const root = process.env[ROOT]
if (traceDir && root) activate(traceDir, root)

/**
 * @param {string} traceDir
 * @param {string} root
 */
function activate(traceDir, root) {
  const original = { statSync: fs.statSync, writeSync: fs.writeSync, readFileSync: fs.readFileSync, realpathSync: fs.realpathSync }
  const spawnId = process.env[SPAWN] ?? null
  delete process.env[SPAWN] // this process's children get ids of their own
  const real = path => { try { return original.realpathSync(path) } catch { return path } }
  const under = (path, base) => path === base || path.startsWith(base.endsWith(sep) ? base : base + sep)
  const nodePrefix = dirname(dirname(process.execPath))
  // What a run makes for itself (its temporary directory, Vite's bundled config, Vitest's timing
  // cache, its coverage report) and the Node installation (its version is in every key)
  const runOwn = [join(root, 'node_modules/.vite-temp'), join(root, 'node_modules/.vite'), join(root, 'coverage')]
  const ignored = [tmpdir(), real(tmpdir()), traceDir, real(traceDir), '/proc', '/sys', '/dev',
    join(nodePrefix, 'lib/node_modules'), join(nodePrefix, 'include/node')]
  // The repository is never exempt, wherever it is: a checkout may lie in the temporary directory
  const isIgnored = path => under(path, root) ? runOwn.some(base => under(path, base))
    : path === process.execPath || ignored.some(base => under(path, base))

  const fd = fs.openSync(join(traceDir, `${process.pid}-${workerThreads.threadId}-${randomUUID()}.jsonl`), 'a')
  const write = record => { original.writeSync(fd, JSON.stringify(record) + '\n') }
  const seen = new Set()
  const once = (key, record) => { if (!seen.has(key)) { seen.add(key); write(record) } }
  write({ t: 'start', pid: process.pid, thread: workerThreads.threadId, spawn: spawnId, argv: process.argv.slice(1, 3) })
  const unstorable = reason => once('u' + reason, { t: 'u', reason })
  const guard = fn => { try { fn() } catch (error) { unstorable(`tracer error: ${error?.message ?? error}`) } }

  const toPath = value => {
    if (typeof value === 'string') return value.startsWith('file:') ? fileURLToPath(value) : resolve(value)
    if (value instanceof URL) return value.protocol === 'file:' ? fileURLToPath(value) : null
    if (value instanceof Uint8Array) return resolve(Buffer.from(value).toString())
    return null // a descriptor: opening it was recorded
  }
  const record = (type, value) => guard(() => {
    const path = toPath(value)
    if (path && !isIgnored(path)) once(type + path, { t: type, p: path })
  })
  const read = value => guard(() => {
    const path = toPath(value)
    if (!path || isIgnored(path) || seen.has('f' + path)) return
    let stat = null
    try { stat = original.statSync(path) } catch { /* missing: recorded as such */ }
    if (stat !== null && !stat.isFile()) return record('p', path)
    once('f' + path, { t: 'f', p: path, size: stat?.size ?? null, mtime: stat?.mtimeMs ?? null })
  })
  const probe = value => record('p', value)
  const wrote = value => guard(() => {
    const path = toPath(value)
    if (path && under(path, root) && !isIgnored(path)) unstorable(`writes inside the repository: ${path.slice(root.length + 1)}`)
  })
  const { O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND } = fs.constants
  const writes = flags => typeof flags === 'number' ? (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) !== 0
    : typeof flags === 'string' && /[wa+]/u.test(flags)

  const wrap = (object, name, before) => {
    const fn = object?.[name]
    if (typeof fn !== 'function') return
    const wrapped = function (...args) { before(...args); return fn.apply(this, args) }
    Object.defineProperties(wrapped, Object.getOwnPropertyDescriptors(fn))
    if (typeof fn.native === 'function') wrapped.native = function (...args) { before(...args); return fn.native.apply(this, args) }
    object[name] = wrapped
  }
  const both = (names, before) => {
    for (const object of [fs, fs.promises]) for (const name of names) { wrap(object, name, before); wrap(object, name + 'Sync', before) }
  }
  both(['readFile'], read)
  // A size or time read this way is an input as the contents are
  both(['stat', 'lstat'], read)
  both(['access', 'exists', 'realpath', 'readlink', 'statfs'], probe)
  both(['open'], (path, flags) => { if (writes(flags)) wrote(path); else read(path) })
  both(['readdir', 'opendir'], (path, options) => record(options?.recursive ? 'r' : 'd', path))
  both(['copyFile'], (from, to) => { read(from); wrote(to) })
  both(['cp'], (from, to) => { record('r', from); wrote(to) })
  both(['glob'], () => unstorable('expands a glob through node:fs'))
  both(['writeFile', 'appendFile', 'mkdir', 'mkdtemp', 'rm', 'rmdir', 'unlink', 'truncate', 'utimes', 'lutimes', 'chmod', 'chown'], wrote)
  both(['rename', 'symlink', 'link'], (from, to) => { wrote(from); wrote(to) })
  wrap(fs, 'createReadStream', read)
  wrap(fs, 'openAsBlob', read)
  wrap(fs, 'createWriteStream', wrote)
  for (const object of [fs, fs.promises]) for (const name of ['watch', 'watchFile']) wrap(object, name, () => unstorable('watches the file system'))

  // Modules: each file one is loaded from and, for a bare import, what decided its resolution
  const nearestPackage = dir => {
    for (let at = dir; ; at = dirname(at)) {
      const path = join(at, 'package.json')
      read(path)
      if (seen.has('f' + path) && original.statSync(path, { throwIfNoEntry: false })) return
      if (dirname(at) === at || !under(at, root)) return
    }
  }
  // A database file is opened natively: only ones in the run's temporary directory can be followed
  let sqliteWrapped = false
  const wrapSqlite = () => {
    if (sqliteWrapped) return
    sqliteWrapped = true
    const sqlite = process.getBuiltinModule('node:sqlite')
    sqlite.DatabaseSync = new Proxy(sqlite.DatabaseSync, {
      construct(target, args, self) {
        guard(() => {
          const path = args[0] === ':memory:' || args[0] === '' ? null : toPath(args[0])
          if (path !== null && !isIgnored(path)) unstorable('opens a database outside its temporary directory')
        })
        return Reflect.construct(target, args, self)
      },
    })
    module.syncBuiltinESMExports()
  }
  if (typeof module.registerHooks === 'function') {
    module.registerHooks({
      resolve(specifier, context, next) {
        const result = next(specifier, context)
        guard(() => {
          if (specifier === 'node:sqlite') return wrapSqlite()
          if (!result.url?.startsWith('file:') || /^(?:\.|\/|[a-z]{2,}:)/u.test(specifier) || isAbsolute(specifier)) return
          const target = fileURLToPath(result.url)
          const parent = context.parentURL?.startsWith('file:') ? dirname(fileURLToPath(context.parentURL)) : process.cwd()
          if (specifier.startsWith('#')) return nearestPackage(parent)
          const name = specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/')
          for (let dir = parent; ; dir = dirname(dir)) {
            const candidate = join(dir, 'node_modules', name)
            probe(candidate) // every nearer candidate must stay absent
            if (under(target, real(candidate)) || dirname(dir) === dir || !under(dir, root)) break
          }
          nearestPackage(dirname(target))
        })
        return result
      },
      load(url, context, next) {
        const result = next(url, context)
        guard(() => {
          if (!url.startsWith('file:')) return
          const path = fileURLToPath(url)
          read(path)
          if (!/\.(?:mjs|cjs|mts|cts|json|node|wasm)$/u.test(path)) nearestPackage(dirname(path))
          if (esbuildMain(path)) {
            result.source = String(result.source ?? original.readFileSync(path, 'utf8')) +
              `\n;module.exports = globalThis[Symbol.for('chronolog.check-cache.esbuild')]?.(module.exports) ?? module.exports;\n`
          }
        })
        return result
      },
    })
  } else unstorable('this Node has no module.registerHooks, so module loads cannot be followed')
  // Hooks on a loader thread read files where no tracer runs
  wrap(module, 'register', () => unstorable('registers module hooks on another thread'))

  // esbuild's own process reads what it bundles, so each build reports its inputs through a metafile
  let esbuildWrapped = false
  globalThis[ESBUILD] = exports => {
    const api = {}
    guard(() => {
      for (const name of Object.getOwnPropertyNames(exports)) {
        Object.defineProperty(api, name, { value: exports[name], enumerable: true, writable: true, configurable: true })
      }
      const inputs = (result, options) => guard(() => {
        const cwd = options?.absWorkingDir ?? process.cwd()
        if (options?.nodePaths?.length) unstorable('an esbuild build with nodePaths')
        if (typeof options?.tsconfig === 'string') read(resolve(cwd, options.tsconfig))
        for (const input of Object.keys(result.metafile.inputs)) {
          if (/^[\w-]{2,}:/u.test(input) || input === '<stdin>') continue // a plugin's namespace: its code is traced
          const path = resolve(cwd, input.replace(/[?#].*$/u, ''))
          read(path)
          if (path.split(sep).includes('node_modules')) continue
          // A new sibling can shadow an extensionless import, and these files steer every import
          record('d', dirname(path))
          for (let dir = dirname(path); under(dir, root); dir = dirname(dir)) {
            for (const name of ['package.json', 'tsconfig.json', 'jsconfig.json']) read(join(dir, name))
          }
        }
      })
      const failed = error => { unstorable('an esbuild build failed: its inputs are unknown'); throw error }
      const finish = (result, options) => {
        inputs(result, options)
        if (!options?.metafile) delete result.metafile
        return result
      }
      const { build, buildSync, context } = exports
      api.build = options => build({ ...options, metafile: true }).then(result => finish(result, options), failed)
      api.buildSync = options => {
        let result
        try { result = buildSync({ ...options, metafile: true }) } catch (error) { failed(error) }
        return finish(result, options)
      }
      api.context = (...args) => { unstorable('an esbuild context'); return context(...args) }
      esbuildWrapped = true
    })
    return esbuildWrapped ? api : exports
  }
  const esbuildService = file => /[/\\](?:esbuild|@esbuild[/\\][^/\\]+)[/\\](?:bin[/\\])?esbuild(?:\.exe)?$/u.test(file)
  const esbuildMain = file => /[/\\]node_modules[/\\]esbuild[/\\]lib[/\\]main\.js$/u.test(file)
  // Its synchronous calls go through a thread of its own, which serves only the wrapped exports
  // (asked when it spawns: a thread's argv is not set yet while it preloads this)
  const inEsbuildThread = () => !workerThreads.isMainThread && esbuildMain(process.argv[1] ?? '')

  // Child processes and worker threads: each gets the tracer and an id it must report under
  // (--require runs in every worker thread too, where --import skips those started from source text)
  const flag = `--require="${fileURLToPath(import.meta.url)}"`
  const childEnv = (env, id) => {
    if (env[DIR] && env[DIR] !== traceDir) { unstorable('starts a traced run of its own'); return env }
    const options = env.NODE_OPTIONS ?? ''
    return { ...env, [DIR]: traceDir, [ROOT]: root, [SPAWN]: id, NODE_OPTIONS: options.includes(flag) ? options : [options, flag].filter(Boolean).join(' ') }
  }
  // Tinypool (Vitest's pool) counts the processor's cores through a shell; the count is in every key
  const coreCount = /^(?:cat \/proc\/cpuinfo \| grep "(?:core|physical) id" \| sort ?\| ?uniq ?\| wc -l|sysctl -n hw\.physicalcpu(?:_max)?)$/u
  const started = (file, args = []) => {
    const id = randomUUID()
    if (args.length === 0 && coreCount.test(file)) return id
    write({ t: 's', id, cmd: [file, ...args].join(' ').slice(0, 200) })
    return id
  }
  const { ChildProcess } = childProcess
  const spawn = ChildProcess.prototype.spawn
  ChildProcess.prototype.spawn = function (options) {
    guard(() => {
      if ((esbuildWrapped || inEsbuildThread()) && esbuildService(options.file)) return
      const id = started(options.file, options.args?.slice(1))
      const env = Object.fromEntries((options.envPairs ?? []).map(pair => { const at = pair.indexOf('=', 1); return [pair.slice(0, at), pair.slice(at + 1)] }))
      options.envPairs = Object.entries(childEnv(env, id)).map(([key, value]) => `${key}=${value}`)
    })
    return spawn.call(this, options)
  }
  for (const name of ['spawnSync', 'execFileSync', 'execSync']) {
    const fn = childProcess[name]
    childProcess[name] = function (file, ...rest) {
      const args = Array.isArray(rest[0]) ? rest[0] : null
      const options = (args === null ? rest.find(value => value && typeof value === 'object') : rest[1]) ?? {}
      let env = options.env
      guard(() => { env = childEnv(options.env ?? process.env, started(String(file), args ?? [])) })
      const next = env === undefined ? options : { ...options, env }
      return args === null ? fn.call(this, file, next) : fn.call(this, file, args, next)
    }
  }
  wrap(process, 'execve', () => unstorable('replaces its process'))
  const { Worker, SHARE_ENV } = workerThreads
  workerThreads.Worker = class extends Worker {
    constructor(filename, options = {}) {
      let next = options, id = null
      guard(() => {
        if (options.env === SHARE_ENV) return unstorable('a worker thread sharing its parent’s environment')
        if (esbuildMain(String(filename)) && !esbuildWrapped) unstorable('starts esbuild’s thread unseen')
        id = started('worker thread', [String(filename).slice(0, 120)])
        next = { ...options, env: childEnv(options.env ?? process.env, id) }
      })
      super(filename, next)
      let online = false
      this.once('online', () => { online = true })
      this.once('exit', () => { if (!online) write({ t: 'n', id }) })
    }
  }
  Object.defineProperty(workerThreads.Worker, 'name', { value: 'Worker' })

  // Network beyond this machine
  const loopback = host => host == null || host === '' || host === 'localhost' || String(host).endsWith('.localhost') ||
    /^(?:::ffff:)?127\./u.test(host) || ['::1', '0.0.0.0', '::'].includes(host)
  const connect = net.Socket.prototype.connect
  net.Socket.prototype.connect = function (...args) {
    guard(() => {
      const first = Array.isArray(args[0]) ? args[0][0] : args[0]
      const host = first && typeof first === 'object' ? first.host : typeof args[1] === 'string' ? args[1] : null
      if (!loopback(host)) unstorable(`connects to ${host}`)
    })
    return connect.apply(this, args)
  }
  for (const name of ['send', 'connect']) {
    wrap(dgram.Socket.prototype, name, (...args) => guard(() => {
      const host = args.find((value, i) => i > 0 && typeof value === 'string')
      if (!loopback(host)) unstorable(`sends UDP to ${host}`)
    }))
  }
  for (const object of [dns, dns.promises]) {
    for (const name of Object.keys(object).filter(name => /^(?:lookup|resolve|reverse)/u.test(name))) {
      wrap(object, name, host => { if (!loopback(host)) unstorable(`resolves ${host}`) })
    }
  }

  // A Vitest worker (forks pool) names its test file and asks for each module over this channel
  if (typeof process.send === 'function') {
    const send = process.send
    process.send = function (...args) {
      guard(() => {
        if (!(args[0] instanceof Uint8Array)) return
        const message = v8.deserialize(args[0])
        if (message?.m === 'fetch') once('m' + message.a[0], { t: 'm', id: message.a[0] })
        else if (message?.m === 'onQueued') once('o' + message.a[0].filepath, { t: 'o', p: resolve(message.a[0].filepath) })
      })
      return send.apply(process, args)
    }
  }
  module.syncBuiltinESMExports()
}
