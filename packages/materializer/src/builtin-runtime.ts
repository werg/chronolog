/**
 * Heavy reducer builtins, loaded lazily through one registry.
 *
 * Small builtins (`chronolog:crypto`, `cas`, `wasm`, `pages`, `prolly`) are part of the sandbox and
 * always present. Heavy ones (`chronolog:sqlite`: a multi-megabyte WebAssembly module;
 * `chronolog:machine`: a machine bridge whose emulator and disk images are tens of megabytes of
 * content) come from a `BuiltinProvider`. A `BuiltinRuntime` holds a device's providers and loads
 * each builtin at most once at a time (single-flight; a failed load is tried again on the next
 * request). A sandbox given the runtime loads a builtin when an invocation first needs it, and
 * hints (`prefetch`) start the same load earlier, at low priority.
 *
 * Loading is a host concern: an invocation that needs a builtin that is not loaded yet is
 * interrupted (uncatchable by the program) and run again from the start once it is, so results,
 * fuel and state roots never depend on when, or whether, a builtin was prefetched.
 *
 * This module imports no reducer runtime (only the option check of `@chronolog/canonical`):
 * passive entrypoints may construct a `BuiltinRuntime` without loading QuickJS or SQLite.
 */
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { SqliteBuiltinDriver } from './quickjs-sandbox.js'

/** Builtins that come from a provider (everything else is part of the sandbox). */
export type ProvidedBuiltin = 'chronolog:sqlite' | 'chronolog:machine'
export const PROVIDED_BUILTINS: readonly ProvidedBuiltin[] = Object.freeze(['chronolog:sqlite', 'chronolog:machine'])

export function isProvidedBuiltin(name: string): name is ProvidedBuiltin {
  return (PROVIDED_BUILTINS as readonly string[]).includes(name)
}

/**
 * The host half of `chronolog:machine` as a provider supplies it. Today the sandbox carries the
 * bridge itself and only needs the pinned id; the machine bridge's owner extends this when the
 * bridge moves behind the provider's lazy import.
 */
export interface MachineBuiltinDriver {
  readonly builtinId: string
}

export interface ProvidedDrivers {
  readonly 'chronolog:sqlite': SqliteBuiltinDriver
  readonly 'chronolog:machine': MachineBuiltinDriver
}

export type RuntimeLoadPhase = 'idle' | 'fetching' | 'compiling' | 'ready' | 'failed'
/**
 * Why a load started: `required` (an invocation needed it), `declared` (the log's bound programs
 * use it), `explicit` (the application or its hosting service named it), `recent` (recent activity
 * on the log used it).
 */
export type RuntimeLoadReason = 'required' | 'declared' | 'explicit' | 'recent'

export interface BuiltinLoadProgress {
  readonly phase?: 'fetching' | 'compiling'
  readonly loadedBytes?: number
  readonly totalBytes?: number | null
}

export interface BuiltinLoadContext {
  /** Aborted when a prefetch is cancelled (save-data, opt-out, the runtime closed). */
  readonly signal: AbortSignal
  /** `low` for prefetches: use low-priority fetches where the platform has them. */
  readonly priority: 'high' | 'low'
  progress(update: BuiltinLoadProgress): void
}

/**
 * Heavy content a builtin reads on a log (machine images). A provider returns a list in the order
 * it wants it fetched: a working set first (`priority: 'high'`, single pages with `closure: false`),
 * whole trees after it, or nothing more, leaving the rest to on-demand fetches.
 */
export interface BuiltinContent {
  /** CAS hash (64 hex) of a node. */
  readonly root: string
  readonly label: string
  /** `true` (default): the node and everything it links; `false`: the node alone (a page of a working set). */
  readonly closure?: boolean
  /** `high`: fetched without waiting for an idle moment. Default: the prefetch's priority. */
  readonly priority?: 'high' | 'low'
  /** Expected size in bytes, when known (progress shows "34 of 52 MB"). */
  readonly bytes?: number
}

/** A topic whose programs use a builtin, as a session sees it now. */
export interface BuiltinTopicUse {
  readonly domain: string
  readonly topic: string
  /** The topic's current state. */
  readonly state: unknown
  /**
   * Sessions this device ran on the topic recently: the `session` named by commands it authored on
   * the topic in the recent-use window (empty when its commands name none).
   */
  readonly ranSessions: readonly string[]
}

/**
 * A log this device will execute a builtin on soon (see `docs/PERFORMANCE.md`, "Lazy builtins"):
 * the topics whose programs use it.
 */
export interface BuiltinUse {
  readonly logId: string
  readonly topics: readonly BuiltinTopicUse[]
}

export interface BuiltinProvider<B extends ProvidedBuiltin = ProvidedBuiltin> {
  readonly builtin: B
  /** The pinned builtin id this provider supplies (a program pinned to another id is not served). */
  readonly id: string
  /** For people: "SQLite", "Linux machine". */
  readonly label: string
  /** Expected download size in bytes, when known. */
  readonly sizeHint?: number
  load(context: BuiltinLoadContext): Promise<ProvidedDrivers[B]>
  /** Heavy content to prefetch for a log in recent use of this builtin. */
  content?(use: BuiltinUse): readonly BuiltinContent[]
}

export interface RuntimeLoadState {
  /** The builtin name for its code, `content:<root>` for content. */
  readonly key: string
  readonly kind: 'code' | 'content'
  readonly builtin: ProvidedBuiltin
  readonly label: string
  readonly phase: RuntimeLoadPhase
  readonly loadedBytes: number
  readonly totalBytes: number | null
  readonly reason: RuntimeLoadReason | null
  readonly error: string | null
}

/** A builtin's code and content together, as a UI shows it ("Loading the Linux machine (34 of 52 MB)"). */
export interface BuiltinProgress {
  readonly builtin: ProvidedBuiltin
  readonly label: string
  /** `failed` when any part failed, else the earliest unfinished phase, else `ready` (or `idle`). */
  readonly phase: RuntimeLoadPhase
  readonly loadedBytes: number
  /** Null while any part's size is unknown. */
  readonly totalBytes: number | null
}

/** Fetches one content item (its node, and everything it links unless `closure` is false), reporting bytes as nodes arrive. */
export type BuiltinContentFetcher = (item: BuiltinContent, onBytes: (bytes: number) => void, signal: AbortSignal) => Promise<void>

export interface BuiltinRuntimeOptions {
  readonly providers?: readonly BuiltinProvider[]
  /**
   * Prefetching (`prefetch`, `prefetchContent`): `false` turns every prefetch off; loads an
   * invocation needs still happen. Default on.
   */
  readonly prefetch?: boolean
  /**
   * Skip prefetches (the user asked to save data). Default: `navigator.connection.saveData`, or an
   * `effectiveType` of `2g` or `slow-2g`, read at each prefetch.
   */
  readonly saveData?: boolean | (() => boolean)
  /** Runs low-priority work (default: `requestIdleCallback` where present, else a macrotask). */
  readonly schedule?: (work: () => void) => void
}

interface Entry {
  key: string
  kind: 'code' | 'content'
  builtin: ProvidedBuiltin
  label: string
  phase: RuntimeLoadPhase
  loadedBytes: number
  totalBytes: number | null
  reason: RuntimeLoadReason | null
  error: string | null
  /** Single flight: the load in progress. */
  flight: Promise<unknown> | null
  controller: AbortController | null
  /** A required load joined this flight: a prefetch abort leaves it running. */
  demanded: boolean
}

/** Whether the device asks to save data: its setting, or a 2G connection where a prefetch costs minutes. */
export function defaultSaveData(): boolean {
  const connection = (globalThis as { navigator?: { connection?: { saveData?: unknown; effectiveType?: unknown } } }).navigator?.connection
  return connection?.saveData === true || connection?.effectiveType === '2g' || connection?.effectiveType === 'slow-2g'
}

function defaultSchedule(work: () => void): void {
  const idle = (globalThis as { requestIdleCallback?: (cb: () => void, options?: { timeout: number }) => unknown }).requestIdleCallback
  if (typeof idle === 'function') idle(work, { timeout: 2000 })
  else setTimeout(work, 0)
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

const BUILTIN_RUNTIME_OPTIONS = optionKeys<BuiltinRuntimeOptions>()(['providers', 'prefetch', 'saveData', 'schedule'])

/**
 * A device's heavy builtins: providers, load state and progress. One runtime can serve every
 * session on a device (a page's worker): content is deduplicated by root across logs.
 */
export class BuiltinRuntime {
  readonly #providers = new Map<ProvidedBuiltin, BuiltinProvider>()
  readonly #drivers = new Map<ProvidedBuiltin, unknown>()
  readonly #entries = new Map<string, Entry>()
  readonly #listeners = new Set<(states: readonly RuntimeLoadState[]) => void>()
  readonly #useListeners = new Set<(builtin: ProvidedBuiltin, logId: string | null) => void>()
  readonly #used = new Map<string, Set<ProvidedBuiltin>>()
  readonly #prefetchEnabled: boolean
  readonly #saveData: () => boolean
  readonly #schedule: (work: () => void) => void
  /** Content prefetches run one at a time, after one another. */
  #contentQueue: Promise<void> = Promise.resolve()
  #closed = false

  constructor(options: BuiltinRuntimeOptions = {}) {
    assertKnownOptions(options, BUILTIN_RUNTIME_OPTIONS, 'BuiltinRuntime')
    for (const provider of options.providers ?? []) {
      if (this.#providers.has(provider.builtin)) throw new Error(`BUILTIN_PROVIDER_DUPLICATE:${provider.builtin}`)
      this.#providers.set(provider.builtin, provider)
      this.#entries.set(provider.builtin, {
        key: provider.builtin, kind: 'code', builtin: provider.builtin, label: provider.label, phase: 'idle',
        loadedBytes: 0, totalBytes: provider.sizeHint ?? null, reason: null, error: null, flight: null, controller: null, demanded: false,
      })
    }
    this.#prefetchEnabled = options.prefetch !== false
    const saveData = options.saveData
    this.#saveData = typeof saveData === 'function' ? saveData : saveData === undefined ? defaultSaveData : () => saveData
    this.#schedule = options.schedule ?? defaultSchedule
  }

  provider<B extends ProvidedBuiltin>(builtin: B): BuiltinProvider<B> | undefined {
    return this.#providers.get(builtin) as BuiltinProvider<B> | undefined
  }

  /** Whether a provider supplies `builtin` at exactly the pinned `id`. */
  provides(builtin: string, id: string): boolean {
    return isProvidedBuiltin(builtin) && this.#providers.get(builtin)?.id === id
  }

  /** The loaded driver, if any (never starts a load). */
  ready<B extends ProvidedBuiltin>(builtin: B): ProvidedDrivers[B] | undefined {
    return this.#drivers.get(builtin) as ProvidedDrivers[B] | undefined
  }

  /** Whether prefetches run now (on, and the user did not ask to save data). */
  get prefetching(): boolean {
    return this.#prefetchEnabled && !this.#closed && !this.#saveData()
  }

  /**
   * Load a builtin's driver: once (concurrent calls share the load), retried after a failure.
   * `required` loads are what invocations wait on; they also join a prefetch in progress.
   */
  load<B extends ProvidedBuiltin>(builtin: B, options: { readonly reason?: RuntimeLoadReason; readonly logId?: string | null } = {}): Promise<ProvidedDrivers[B]> {
    const reason = options.reason ?? 'required'
    if (reason === 'required') this.noteUse(builtin, options.logId ?? null)
    const loaded = this.#drivers.get(builtin)
    if (loaded !== undefined) return Promise.resolve(loaded as ProvidedDrivers[B])
    const provider = this.#providers.get(builtin) as BuiltinProvider<B> | undefined
    if (provider === undefined) return Promise.reject(new Error(`BUILTIN_PROVIDER_MISSING:${builtin}`))
    if (this.#closed) return Promise.reject(new Error('BUILTIN_RUNTIME_CLOSED'))
    const entry = this.#entries.get(builtin)!
    if (reason === 'required') entry.demanded = true
    if (entry.flight !== null) return entry.flight as Promise<ProvidedDrivers[B]>
    const controller = new AbortController()
    entry.controller = controller
    entry.reason = reason
    entry.error = null
    entry.loadedBytes = 0
    entry.totalBytes = provider.sizeHint ?? null
    entry.phase = 'fetching'
    this.#emit()
    const flight = (async () => {
      try {
        const driver = await provider.load({
          signal: controller.signal,
          priority: reason === 'required' ? 'high' : 'low',
          progress: update => {
            if (update.phase !== undefined) entry.phase = update.phase
            if (update.loadedBytes !== undefined) entry.loadedBytes = update.loadedBytes
            if (update.totalBytes !== undefined) entry.totalBytes = update.totalBytes
            this.#emit()
          },
        })
        if (driver === null || typeof driver !== 'object' || (driver as { builtinId?: unknown }).builtinId !== provider.id) {
          throw new Error(`BUILTIN_PROVIDER_ID_MISMATCH:${builtin}`)
        }
        this.#drivers.set(builtin, driver)
        entry.phase = 'ready'
        if (entry.totalBytes !== null) entry.loadedBytes = Math.max(entry.loadedBytes, entry.totalBytes)
        else if (entry.loadedBytes > 0) entry.totalBytes = entry.loadedBytes
        return driver
      } catch (error) {
        entry.phase = 'failed'
        entry.error = errorText(error)
        throw error
      } finally {
        entry.flight = null
        entry.controller = null
        entry.demanded = false
        this.#emit()
      }
    })()
    entry.flight = flight
    // A prefetch's failure is reported through the state; only callers that wait see the error
    flight.catch(() => {})
    return flight
  }

  /**
   * Start loading builtins at low priority, unless prefetching is off or the user saves data.
   * Never throws and never blocks: a failure shows as `failed` and the next need tries again.
   */
  prefetch(builtins: Iterable<string>, reason: Exclude<RuntimeLoadReason, 'required'> = 'explicit'): void {
    if (!this.prefetching) return
    for (const name of new Set(builtins)) {
      if (!isProvidedBuiltin(name) || !this.#providers.has(name) || this.#drivers.has(name)) continue
      const entry = this.#entries.get(name)!
      if (entry.flight !== null) continue
      this.#schedule(() => {
        if (!this.prefetching || this.#drivers.has(name) || entry.flight !== null) return
        void this.load(name, { reason }).catch(() => {})
      })
    }
  }

  /**
   * Prefetch heavy content of a builtin (machine images), one item at a time in the order given,
   * deduplicated by hash across every log this runtime serves. Skipped like `prefetch`.
   */
  prefetchContent(builtin: ProvidedBuiltin, items: readonly BuiltinContent[], fetch: BuiltinContentFetcher, options: {
    readonly reason?: Exclude<RuntimeLoadReason, 'required'>
    /** `high`: start without waiting for an idle moment (content this device runs next). */
    readonly priority?: 'high' | 'low'
  } = {}): void {
    const reason = options.reason ?? 'recent'
    if (!this.prefetching) return
    for (const item of items) {
      const key = `content:${item.root}`
      const known = this.#entries.get(key)
      if (known !== undefined && (known.phase === 'ready' || known.flight !== null || known.phase === 'idle')) continue
      const entry: Entry = known ?? {
        key, kind: 'content', builtin, label: item.label, phase: 'idle', loadedBytes: 0, totalBytes: item.bytes ?? null,
        reason, error: null, flight: null, controller: null, demanded: false,
      }
      entry.phase = 'idle'
      entry.reason = reason
      entry.error = null
      this.#entries.set(key, entry)
      const run = async (): Promise<void> => {
        if (!this.prefetching) { this.#entries.delete(key); this.#emit(); return }
        const controller = new AbortController()
        entry.controller = controller
        entry.phase = 'fetching'
        entry.loadedBytes = 0
        this.#emit()
        try {
          await fetch(item, bytes => { entry.loadedBytes += bytes; this.#emit() }, controller.signal)
          entry.phase = 'ready'
          entry.totalBytes = entry.loadedBytes
        } catch (error) {
          entry.phase = 'failed'
          entry.error = controller.signal.aborted ? 'aborted' : errorText(error)
        } finally {
          entry.controller = null
          entry.flight = null
          this.#emit()
        }
      }
      const priority = item.priority ?? options.priority ?? 'low'
      const start = (go: () => void): void => { if (priority === 'high') go(); else this.#schedule(go) }
      const flight = this.#contentQueue.then(() => new Promise<void>(resolve => start(() => { void run().then(resolve, resolve) })))
      entry.flight = flight
      this.#contentQueue = flight
    }
    this.#emit()
  }

  /** Cancel prefetches in progress (an invocation's own load keeps going). */
  abortPrefetches(): void {
    for (const entry of this.#entries.values()) {
      if (entry.controller !== null && !entry.demanded) entry.controller.abort()
    }
  }

  /** An invocation on `logId` used `builtin` (sandbox bookkeeping for the recent-use hint). */
  noteUse(builtin: ProvidedBuiltin, logId: string | null): void {
    const key = logId ?? ''
    let set = this.#used.get(key)
    if (set === undefined) this.#used.set(key, set = new Set())
    if (set.has(builtin)) return
    set.add(builtin)
    for (const listener of this.#useListeners) {
      try { listener(builtin, logId) } catch { /* a listener's failure is its own */ }
    }
  }

  /** Builtins invocations on `logId` used since this runtime started. */
  usedBy(logId: string): readonly ProvidedBuiltin[] {
    return [...this.#used.get(logId) ?? []]
  }

  onUse(listener: (builtin: ProvidedBuiltin, logId: string | null) => void): () => void {
    this.#useListeners.add(listener)
    return () => { this.#useListeners.delete(listener) }
  }

  /** Every builtin's code and every content prefetch, as a UI shows them. */
  state(): readonly RuntimeLoadState[] {
    return [...this.#entries.values()].map(e => Object.freeze({
      key: e.key, kind: e.kind, builtin: e.builtin, label: e.label, phase: e.phase,
      loadedBytes: e.loadedBytes, totalBytes: e.totalBytes, reason: e.reason, error: e.error,
    }))
  }

  /** One builtin's code and content together. */
  progress(builtin: ProvidedBuiltin): BuiltinProgress {
    const parts = [...this.#entries.values()].filter(e => e.builtin === builtin)
    const label = this.#providers.get(builtin)?.label ?? builtin
    const order: readonly RuntimeLoadPhase[] = ['fetching', 'compiling', 'idle']
    const phase: RuntimeLoadPhase = parts.length === 0 ? 'idle'
      : parts.some(p => p.phase === 'failed') ? 'failed'
      : order.find(o => parts.some(p => p.phase === o && (o !== 'idle' || p.kind === 'content' || p.flight !== null))) ??
        (parts.every(p => p.phase === 'ready') ? 'ready' : parts.some(p => p.phase === 'ready') ? 'ready' : 'idle')
    const loadedBytes = parts.reduce((n, p) => n + p.loadedBytes, 0)
    const totalBytes = parts.some(p => p.totalBytes === null) ? null : parts.reduce((n, p) => n + (p.totalBytes ?? 0), 0)
    return { builtin, label, phase, loadedBytes, totalBytes }
  }

  /** Called with the full state on every change; returns the unsubscribe function. */
  subscribe(listener: (states: readonly RuntimeLoadState[]) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  /** Abort prefetches and refuse new loads (drivers already loaded stay usable). */
  close(): void {
    this.abortPrefetches()
    this.#closed = true
  }

  #emit(): void {
    if (this.#listeners.size === 0) return
    const states = this.state()
    for (const listener of this.#listeners) {
      try { listener(states) } catch { /* a listener's failure is its own */ }
    }
  }
}
