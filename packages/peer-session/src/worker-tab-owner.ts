import type { ReducerHost, ReducerSandbox, WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import type { QuickJsSandboxOptions } from '@chronolog/materializer/quickjs-sandbox'
import { isReducerWorkerScope } from './reducer-worker-scope.js'
import { setDefaultReducerHost } from './reducer-host-registry.js'
import type { ReducerWorkerScope } from './reducer-worker-serve.js'
import type { LogApplicationSession, LogChange } from './log-application.js'
import type { LogOwnerAccess, LogOwnerExtensions } from './log-owner-protocol.js'
import { serveLogApplication } from './log-owner-server.js'
import type { PictureSet } from './picture.js'
import { TAB_OWNER_PROTOCOL } from './browser-tab-owner.js'
import { otherBuild } from './port-protocol.js'

/** The Worker's served session, as the tab owner keeps it. */
export interface TabWorkerSessionOwner {
  readonly ownerInstanceId: string
  close(): void
}

export interface TabWorkerOwnedSession {
  readonly session: LogApplicationSession
  /** What the tab may call (default: everything). */
  readonly access?: LogOwnerAccess
  /** Application-defined owner methods served beside the session. */
  readonly extensions?: LogOwnerExtensions
  /** Called after the Worker wakes (network change, tab resume, `wake()`), after a store sync was started. */
  onWake?(): void | Promise<void>
  close?(): void | Promise<void>
}

export interface TabWorkerScope {
  postMessage(message: unknown): void
  addEventListener(type: 'message', listener: (event: Event) => void): void
  removeEventListener(type: 'message', listener: (event: Event) => void): void
}

/**
 * Context passed to `openSession`: owner basics plus whatever `services` contributed.
 * `reducerHost` is the owner's reducer worker pool (absent where nested Workers cannot start); page
 * logs opened without a `reducerHost` use it by default (`defaultReducerHost`). Pass `onPictures`
 * straight to `LogApplicationSession.open({ onPictures })` so the tab can draw early while the log opens.
 */
export type TabWorkerOpenContext<C extends object = object> = C & {
  readonly signal: AbortSignal
  readonly reducerHost?: ReducerHost
  /** Posts published pictures to the owning tab (`ConnectTabWorkerOwnerOptions.onPictures`). */
  readonly onPictures: (set: PictureSet) => void
}

interface DeferredOwnerReducerHost extends ReducerHost {
  start(): void
}

/**
 * The owner's reducer worker pool (docs/KERNEL_WORKER.md): nested dedicated Workers started from
 * this script. Deferred: neither the worker pool code nor any nested worker loads before the first
 * reducer call or post-open `start()`, so their module loads never compete with session boot.
 */
function ownerReducerHost(scope: unknown): DeferredOwnerReducerHost | undefined {
  const href = (scope as { readonly location?: { readonly href?: unknown } } | null)?.location?.href
  if (typeof (globalThis as { readonly Worker?: unknown }).Worker !== 'function' || typeof href !== 'string') return undefined
  let started = false
  let closed = false
  let sqliteWasm: WebAssembly.Module | undefined
  /** What the pool was given before its code was asked for. Afterwards it goes straight there: a program's memory is big, and only the pool may keep it. */
  const early: ((host: WorkerReducerHost) => void)[] = []
  let loading: Promise<WorkerReducerHost> | null = null
  const give = (to: (host: WorkerReducerHost) => void): void => {
    if (closed) return
    if (loading === null) early.push(to)
    else void loading.then(to, () => undefined)
  }
  const ensure = (): Promise<WorkerReducerHost> => {
    if (loading !== null) return loading
    loading = import('./reducer-host-browser.js').then(({ createBrowserReducerHost }) => {
      const host = createBrowserReducerHost({ url: href, deferStart: true })
      if (sqliteWasm !== undefined) host.useSqliteWasm(sqliteWasm)
      for (const to of early.splice(0)) to(host)
      if (closed) { void host.close(); return host }
      if (started) host.start()
      return host
    })
    // A chunk that didn't load (offline, say) is asked for again by the next call
    loading.catch(() => { loading = null })
    return loading
  }
  return {
    sandbox(options: QuickJsSandboxOptions): ReducerSandbox {
      let inner: Promise<ReducerSandbox> | null = null
      let disposed = false
      let aborted = false
      const open = (): Promise<ReducerSandbox> => inner ??= ensure().then(host => {
        const sb = host.sandbox(options)
        if (aborted) sb.abort?.()
        if (disposed) sb.dispose()
        return sb
      }).catch((error: unknown) => { inner = null; throw error })
      return {
        get sqliteBuiltinId() { return options.sqliteDriver?.builtinId ?? options.builtins?.ready('chronolog:sqlite')?.builtinId ?? null },
        get disposed() { return disposed },
        invoke: input => open().then(sb => sb.invoke(input)),
        runJob: (job, env) => open().then(sb => sb.runJob(job, env)),
        useWasmContinuation: (hash, mod) => { give(host => { host.useWasmContinuation(hash, mod) }) },
        useMerkleMemory: (hash, bytes, pages) => { give(host => { host.useMerkleMemory(hash, bytes, pages) }) },
        abort: () => { aborted = true; inner?.then(sb => sb.abort?.(), () => undefined) },
        dispose: () => { disposed = true; inner?.then(sb => sb.dispose(), () => undefined) },
      }
    },
    useSqliteWasm(module) { sqliteWasm = module; loading?.then(h => h.useSqliteWasm(module), () => undefined) },
    useWasmContinuation(hash, mod) { give(host => { host.useWasmContinuation(hash, mod) }) },
    useMerkleMemory(hash, bytes, pages) { give(host => { host.useMerkleMemory(hash, bytes, pages) }) },
    start() { started = true; if (!closed) void ensure().then(h => { if (!closed) h.start() }, () => undefined) },
    close() { closed = true; early.length = 0; return loading === null ? Promise.resolve() : loading.then(h => h.close(), () => undefined) },
  }
}


/**
 * Worker-scope services started before the session opens (for example a WebRTC opener that
 * relays to an in-tab RTC host). `context` is merged into the `openSession` context;
 * `close` runs when the owner closes.
 */
export type TabWorkerServices<C extends object> = (ctx: {
  readonly scope: TabWorkerScope
  readonly signal: AbortSignal
  /** Resync from the shared store and run `onWake` (call on network changes). */
  readonly wake: () => void
}) => { readonly context: C; close?(): void }

export interface TabWorkerConfiguration<C extends object = object> {
  readonly profileId: string
  readonly openSession: (ctx: TabWorkerOpenContext<C>) => Promise<TabWorkerOwnedSession>
  /** Answers a tab's `createTabWorkerIdentity` request with the device public key. */
  readonly createIdentity?: (ctx: { readonly signal: AbortSignal }) => Promise<string>
}

export interface ServeTabWorkerOwnerOptions<C extends object = object> extends Partial<TabWorkerConfiguration<C>> {
  readonly scope?: TabWorkerScope
  readonly protocol?: string
  readonly namespace?: string
  readonly services?: TabWorkerServices<C>
  /** Lazily resolve the configuration from the tab's `boot`/`identity` message. */
  readonly load?: (ctx: { readonly signal: AbortSignal; readonly configuration: unknown }) => Promise<TabWorkerConfiguration<C>>
}

export interface TabWorkerOwnerHandle {
  readonly owner: TabWorkerSessionOwner | undefined
  /** Resync from the shared store and run `onWake`. */
  wake(): void
  close(): Promise<void>
}

const errorCode = (error: unknown): string => {
  const code = (error as { code?: unknown } | null)?.code
  if (typeof code === 'string' && code.length > 0) return code
  return error instanceof Error ? error.message : String(error)
}

/**
 * Serve one dedicated Worker owned by a browser tab over lock-free multi-tab IndexedDB.
 * - Serves the session (`serveLogApplication`) on the tab's transferred `MessagePort`.
 * - Broadcasts `facts-updated` to sibling tabs' Workers on `BroadcastChannel` after each local
 *   change it did not take from the shared store, and calls `session.syncFromStore()` on receipt.
 * - Answers `identity` requests through `createIdentity` without opening a session.
 * - Started under a reducer worker name (`createBrowserReducerHost`), serves reducer calls instead.
 */
export function serveTabWorkerOwner<C extends object = object>(options: ServeTabWorkerOwnerOptions<C>): TabWorkerOwnerHandle {
  const scope = options.scope ?? globalThis
  // A reducer worker the owner started from this same script (`createBrowserReducerHost`).
  if (isReducerWorkerScope(scope)) {
    // A failed load (a dropped or truncated chunk) is thrown from a task, so it reaches the owner as
    // the Worker's `error` event at once rather than as a startup timeout.
    void import('./reducer-worker-serve.js').then(m => { m.serveReducerWorkerScope(scope as unknown as ReducerWorkerScope) },
      (error: unknown) => { setTimeout(() => { throw error }, 0) })
    return { owner: undefined, wake: () => undefined, close: async () => undefined }
  }
  const protocol = options.protocol ?? TAB_OWNER_PROTOCOL
  const ns = options.namespace ?? 'chronolog'
  const lifetime = new AbortController()
  const workerId = typeof crypto.randomUUID === 'function' ? crypto.randomUUID() : String(Math.random())

  let configuration: TabWorkerConfiguration<C> | undefined
  let owner: TabWorkerSessionOwner | undefined
  let owned: TabWorkerOwnedSession | undefined
  let opening: Promise<TabWorkerSessionOwner> | undefined
  let appPort: MessagePort | undefined
  let syncChannel: BroadcastChannel | undefined
  let stopFacts: () => void = () => {}
  let closing: Promise<void> | undefined
  let closed = false
  // Store syncs coalesce: at most one running and one queued, so bursts of sibling notices
  // never pile up, and a notice that arrives mid-sync still gets a full pass afterwards.
  let syncRunning = false, syncQueued = false
  let broadcastQueued = false

  const post = (value: unknown): void => {
    try { scope.postMessage(value) } catch { /* tab closed */ }
  }

  const syncFromStore = (): void => {
    if (closed || owned === undefined) return
    if (syncRunning) { syncQueued = true; return }
    syncRunning = true
    void owned.session.syncFromStore().catch(() => false).finally(() => {
      syncRunning = false
      if (syncQueued) { syncQueued = false; syncFromStore() }
    })
  }

  const wake = (): void => {
    if (closed || owned === undefined) return
    syncFromStore()
    try { void Promise.resolve(owned.onWake?.()).catch(() => {}) } catch { /* ignore */ }
  }

  const services = options.services?.({ scope, signal: lifetime.signal, wake })
  // Page logs this Worker opens run their reducer calls on its reducer workers by default
  const reducerHost = ownerReducerHost(scope)
  if (reducerHost !== undefined) setDefaultReducerHost(reducerHost)

  // A change this Worker took from the shared store is already visible to siblings; anything
  // else (local writes, network deliveries) is announced.
  const broadcast = (change: LogChange): void => {
    if (closed || change.source === 'store') return
    if (broadcastQueued) return
    broadcastQueued = true
    queueMicrotask(() => {
      broadcastQueued = false
      if (closed) return
      try { syncChannel?.postMessage({ type: 'facts-updated', sender: workerId }) } catch { /* ignore */ }
    })
  }

  let configPromise: Promise<TabWorkerConfiguration<C>> | undefined
  const resolveConfig = (supplied: unknown): Promise<TabWorkerConfiguration<C>> => {
    if (configPromise !== undefined) return configPromise
    configPromise = (async () => {
      const loaded: Partial<TabWorkerConfiguration<C>> = options.load !== undefined
        ? await options.load({ signal: lifetime.signal, configuration: supplied })
        : options
      if (loaded.profileId === undefined || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u.test(loaded.profileId) || typeof loaded.openSession !== 'function') {
        throw new Error('OWNER_CONFIGURATION_INVALID')
      }
      return configuration = loaded as TabWorkerConfiguration<C>
    })()
    void configPromise.catch(() => {})
    return configPromise
  }
  if (options.load === undefined) void resolveConfig(undefined)

  const ensureOpen = (supplied: unknown, transferredPort: MessagePort | null): Promise<TabWorkerSessionOwner> => {
    if (opening !== undefined) return opening
    opening = (async () => {
      const config = await resolveConfig(supplied)
      lifetime.signal.throwIfAborted()
      try {
        owned = await config.openSession({
          ...(services?.context ?? {} as C),
          signal: lifetime.signal,
          onPictures: (set: PictureSet) => { post({ protocol, type: 'pictures', set }) },
          ...(reducerHost !== undefined ? { reducerHost } : {}),
        })
        lifetime.signal.throwIfAborted()
        reducerHost?.start()
        let stopServing: () => void = () => {}
        if (transferredPort !== null) {
          appPort = transferredPort
          stopServing = serveLogApplication(owned.session, appPort, {
            ...(owned.access !== undefined ? { access: owned.access } : {}),
            ...(owned.extensions !== undefined ? { extensions: owned.extensions } : {}),
          })
        }
        owner = { ownerInstanceId: workerId, close: () => stopServing() }
        if (typeof globalThis.BroadcastChannel === 'function') {
          syncChannel = new BroadcastChannel(`${ns}:sync:${config.profileId}`)
          syncChannel.addEventListener('message', (event: MessageEvent) => {
            const data = event.data as { sender?: string; type?: string } | null
            if (closed || data === null || data.sender === workerId || data.type !== 'facts-updated') return
            syncFromStore()
          })
          stopFacts = owned.session.onChange(broadcast)
        }
        return owner
      } catch (err) {
        try { await owned?.session.close() } finally { await owned?.close?.() }
        throw err
      }
    })().catch(err => { opening = undefined; owned = undefined; owner = undefined; throw err })
    return opening
  }

  const fail = (id: unknown, err: unknown): void =>
    post({ protocol, type: 'failure', id, code: errorCode(err), message: err instanceof Error ? err.message : String(err) })

  const handleControl = async (data: Record<string, unknown>, ports: readonly MessagePort[]): Promise<void> => {
    if (data.type === 'identity') {
      try {
        const config = await resolveConfig(data.configuration)
        if (data.profileId !== config.profileId) throw new Error('INVALID_PROFILE')
        if (config.createIdentity === undefined) throw new Error('OWNER_IDENTITY_UNAVAILABLE')
        const publicKey = await config.createIdentity({ signal: lifetime.signal })
        post({ protocol, type: 'identity', id: data.id, publicKey })
      } catch (err) { fail(data.id, err) }
      return
    }
    if (data.type === 'boot') {
      try {
        const config = await resolveConfig(data.configuration)
        if (data.profileId !== config.profileId) throw new Error('INVALID_PROFILE')
        const activeOwner = await ensureOpen(data.configuration, ports[0] ?? null)
        post({ protocol, type: 'ready', id: data.id, profileId: config.profileId, ownerInstanceId: activeOwner.ownerInstanceId })
      } catch (err) { fail(data.id, err) }
      return
    }
    if (data.type === 'wake') { wake(); return }
    if (data.type === 'retire') {
      try { await close() }
      finally { post({ protocol, type: 'retired', id: data.id, profileId: configuration?.profileId }) }
    }
  }

  const onMessage = (event: Event): void => {
    const me = event as MessageEvent
    const data = me.data as Record<string, unknown> | null
    if (closed || data === null) return
    const mismatch = otherBuild(data.protocol, protocol)
    if (mismatch !== null) { fail(data.id, mismatch); return }
    if (data.protocol !== protocol) return
    void handleControl(data, me.ports ?? [])
  }
  scope.addEventListener('message', onMessage)

  const close = (): Promise<void> => {
    if (closing !== undefined) return closing
    closed = true
    lifetime.abort(new Error('OWNER_CLOSED'))
    scope.removeEventListener('message', onMessage)
    closing = (async () => {
      try { stopFacts() } catch { /* ignore */ }
      try { syncChannel?.close() } catch { /* ignore */ }
      try { appPort?.close() } catch { /* ignore */ }
      try { services?.close?.() } catch { /* ignore */ }
      try { owner?.close() } catch { /* ignore */ }
      try { await owned?.close?.() } catch { /* ignore */ }
      try { await owned?.session.close() } catch { /* ignore */ }
      if (reducerHost !== undefined) {
        setDefaultReducerHost(null)
        try { await reducerHost.close() } catch { /* ignore */ }
      }
      owner = undefined; owned = undefined; syncChannel = undefined; appPort = undefined
    })()
    return closing
  }

  return Object.freeze({
    get owner() { return owner },
    wake,
    close,
  })
}
