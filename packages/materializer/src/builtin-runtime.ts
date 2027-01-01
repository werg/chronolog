/**
 * Heavy reducer builtins, loaded lazily through one registry.
 *
 * Small builtins (`chronolog:crypto`, `cas`, `wasm`, `pages`, `prolly`) are part of the sandbox and
 * always present. A heavy one (`chronolog:sqlite`: a multi-megabyte WebAssembly module) comes from a `BuiltinProvider`. A `BuiltinRuntime` holds a device's providers and loads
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
export type ProvidedBuiltin = 'chronolog:sqlite'
export const PROVIDED_BUILTINS: readonly ProvidedBuiltin[] = Object.freeze(['chronolog:sqlite'])

export function isProvidedBuiltin(name: string): name is ProvidedBuiltin {
  return (PROVIDED_BUILTINS as readonly string[]).includes(name)
}

export interface ProvidedDrivers {
  readonly 'chronolog:sqlite': SqliteBuiltinDriver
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

export interface BuiltinProvider<B extends ProvidedBuiltin = ProvidedBuiltin> {
  readonly builtin: B
  /** The pinned builtin id this provider supplies (a program pinned to another id is not served). */
  readonly id: string
  /** For people: "SQLite". */
  readonly label: string
  /** Expected download size in bytes, when known. */
  readonly sizeHint?: number
  load(context: BuiltinLoadContext): Promise<ProvidedDrivers[B]>
  /** Raw wasm bytes of this build's own builtin, when accessible (used to carry the builtin into a log). */
  bytes?(): Promise<Uint8Array | null>
}

export interface RuntimeLoadState {
  readonly builtin: ProvidedBuiltin
  readonly label: string
  readonly phase: RuntimeLoadPhase
  readonly loadedBytes: number
  readonly totalBytes: number | null
  readonly reason: RuntimeLoadReason | null
  readonly error: string | null
}

/** One builtin's load, as a UI shows it ("Loading SQLite (1 of 2 MB)"). */
export interface BuiltinProgress {
  readonly builtin: ProvidedBuiltin
  readonly label: string
  readonly phase: RuntimeLoadPhase
  readonly loadedBytes: number
  /** Null while the size is unknown. */
  readonly totalBytes: number | null
}

export interface BuiltinRuntimeOptions {
  readonly providers?: readonly BuiltinProvider[]
  /**
   * Prefetching (`prefetch`): `false` turns every prefetch off; loads an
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
 * session on a device (a page's worker).
 */
export class BuiltinRuntime {
  readonly #providers = new Map<ProvidedBuiltin, BuiltinProvider>()
  readonly #drivers = new Map<ProvidedBuiltin, unknown>()
  readonly #entries = new Map<ProvidedBuiltin, Entry>()
  readonly #listeners = new Set<(states: readonly RuntimeLoadState[]) => void>()
  readonly #useListeners = new Set<(builtin: ProvidedBuiltin, logId: string | null) => void>()
  readonly #used = new Map<string, Set<ProvidedBuiltin>>()
  readonly #prefetchEnabled: boolean
  readonly #saveData: () => boolean
  readonly #schedule: (work: () => void) => void
  #closed = false

  constructor(options: BuiltinRuntimeOptions = {}) {
    assertKnownOptions(options, BUILTIN_RUNTIME_OPTIONS, 'BuiltinRuntime')
    for (const provider of options.providers ?? []) {
      if (this.#providers.has(provider.builtin)) throw new Error(`BUILTIN_PROVIDER_DUPLICATE:${provider.builtin}`)
      this.#providers.set(provider.builtin, provider)
      this.#entries.set(provider.builtin, {
        builtin: provider.builtin, label: provider.label, phase: 'idle',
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
    // A cancelled prefetch is ending: this load is another
    if (entry.controller?.signal.aborted === true) return entry.flight!.catch(() => undefined).then(() => this.load(builtin, options))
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

  /** Raw wasm bytes of the provider for `builtin`, when the provider can supply them without compiling. */
  async bytes(builtin: ProvidedBuiltin): Promise<Uint8Array | null> {
    return (await this.#providers.get(builtin)?.bytes?.()) ?? null
  }

  onUse(listener: (builtin: ProvidedBuiltin, logId: string | null) => void): () => void {
    this.#useListeners.add(listener)
    return () => { this.#useListeners.delete(listener) }
  }

  /** Every builtin's load, as a UI shows them. */
  state(): readonly RuntimeLoadState[] {
    return [...this.#entries.values()].map(e => Object.freeze({
      builtin: e.builtin, label: e.label, phase: e.phase,
      loadedBytes: e.loadedBytes, totalBytes: e.totalBytes, reason: e.reason, error: e.error,
    }))
  }

  /** One builtin's load. */
  progress(builtin: ProvidedBuiltin): BuiltinProgress {
    const entry = this.#entries.get(builtin)
    return {
      builtin, label: this.#providers.get(builtin)?.label ?? builtin, phase: entry?.phase ?? 'idle',
      loadedBytes: entry?.loadedBytes ?? 0, totalBytes: entry === undefined ? 0 : entry.totalBytes,
    }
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
