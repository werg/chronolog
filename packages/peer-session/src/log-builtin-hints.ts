/**
 * When a page log's heavy builtins start loading before a program needs them (docs/PERFORMANCE.md,
 * "Lazy builtins"). Every hint here is a prefetch at most: a program that needs a builtin loads it
 * itself (`QuickJsSandbox`'s `builtins`), and a fold never waits on a hint.
 *
 * The hints (`BuiltinRuntime.prefetch`):
 * - explicit: the application's `prefetch` option at open, and the hosting service's boot answer
 *   (`BootResponse.prefetch`);
 * - recent: a builtin programs on this log used on this device in the last `RECENT_USE_MS`;
 * - declared: a builtin the log's bound programs import (their module closure, among the builtins
 *   the binding grants), as soon as the bindings are known, before the domains fold. The scan
 *   fetches each module it reaches alone, never the rest of the import map.
 */
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'
import type { BuiltinRuntime, ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'
import type { BootResponse, LogSession } from './log-session.js'
import { DEFAULT_PROGRAM_BUILTINS } from './log-programs.js'
import { moduleBuiltins } from '@chronolog/materializer/builtin-need'

/** How long a builtin this device used on a log keeps counting as recent use. */
export const RECENT_USE_MS = 14 * 24 * 60 * 60 * 1000

interface Memory {
  /** Builtin -> when programs on this log last used it on this device. */
  used: Record<string, number>
}

export interface LogBuiltinHintsOptions {
  readonly logId: string
  readonly session: LogSession
  readonly builtins: BuiltinRuntime
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  /** The application's explicit hint; `false` turns every hint off. */
  readonly prefetch?: readonly string[] | false | undefined
  readonly now: () => number
}

export class LogBuiltinHints {
  readonly #o: LogBuiltinHintsOptions
  readonly #key: string
  #memory: Memory = { used: {} }
  /** Bindings already scanned (by program hash) with a complete answer. */
  readonly #scanned = new Set<string>()
  #scanning: Promise<void> | null = null
  #rescan = false
  #stopUse: () => void = () => {}
  #stopInterests: () => void = () => {}
  #closed = false

  constructor(options: LogBuiltinHintsOptions) {
    this.#o = options
    this.#key = `chronolog-log-builtins/${options.logId}`
  }

  get #off(): boolean {
    return this.#closed || this.#o.prefetch === false
  }

  /** Restore this device's memory of the log, then start the explicit and recent hints. */
  async open(): Promise<void> {
    try {
      const raw = await this.#o.store.get(this.#key)
      if (raw !== null) {
        const parsed = JSON.parse(new TextDecoder().decode(raw)) as Partial<Memory>
        this.#memory = { used: parsed.used ?? {} }
      }
    } catch { /* an unreadable memory is no memory */ }
    this.#stopUse = this.#o.builtins.onUse((builtin, logId) => {
      if (logId !== this.#o.logId) return
      this.#memory.used[builtin] = this.#o.now()
      void this.#save()
    })
    this.#stopInterests = this.#o.session.interests?.onChange(() => { this.bindingsChanged() }) ?? (() => {})
    if (this.#off) return
    if (Array.isArray(this.#o.prefetch)) this.#o.builtins.prefetch(this.#o.prefetch, 'explicit')
    const since = this.#o.now() - RECENT_USE_MS
    this.#o.builtins.prefetch(Object.entries(this.#memory.used).filter(([, at]) => at >= since).map(([b]) => b), 'recent')
    this.bindingsChanged()
  }

  /** The service's boot answer: its explicit hint. */
  bootAnswer(response: BootResponse): void {
    if (this.#off) return
    // When the caller explicitly passed a `prefetch` list (including `[]` to suppress eager
    // startup downloads in focused mode), do not let server-wide boot hints override it.
    if (response.prefetch !== undefined && !Array.isArray(this.#o.prefetch)) {
      this.#o.builtins.prefetch(response.prefetch, 'explicit')
    }
  }

  /** The bindings changed (or became known): scan them for the builtins their programs declare. */
  bindingsChanged(): void {
    if (this.#off) return
    if (this.#scanning !== null) { this.#rescan = true; return }
    this.#scanning = this.#scan().catch(() => {}).finally(() => {
      this.#scanning = null
      if (this.#rescan && !this.#closed) { this.#rescan = false; this.bindingsChanged() }
    })
  }

  close(): void {
    this.#closed = true
    this.#lifetime.abort()
    this.#stopUse()
    this.#stopInterests()
  }

  /** Ends this session's fetches when it closes (the runtime may serve other sessions). */
  readonly #lifetime = new AbortController()

  async #scan(): Promise<void> {
    const builtins = this.#o.builtins
    if (!builtins.prefetching) return
    const found = new Set<ProvidedBuiltin>()
    for (const b of this.#o.session.bindings()) {
      if (this.#closed) return
      if (this.#scanned.has(b.programHash)) continue
      // In focused topic-affinity mode, skip declaring/prefetching heavy builtins (e.g. SQLite-CAS)
      // for unfocused topics until the user expresses interest in them.
      if (this.#o.session.interests?.mode === 'focused' && !b.topics.some(t => this.#o.session.interests.isInterested(t))) continue
      // The checkpoint being installed carries this program: read it from there once it binds
      if (this.#o.session.bindingsAwaitCheckpoint(b.domain)) continue
      if (builtins.provider('chronolog:sqlite') === undefined || builtins.ready('chronolog:sqlite') !== undefined) {
        this.#scanned.add(b.programHash)
        continue
      }
      // Read the modules the program imports, each fetched alone as the walk reaches it: never the
      // rest of its import map (a map can name every standard module)
      const granted = Object.keys(b.builtins).length > 0 ? b.builtins : DEFAULT_PROGRAM_BUILTINS
      const need = await moduleBuiltins(this.#o.cas, b.module, b.imports, Object.hasOwn(granted, 'chronolog:sqlite') ? ['chronolog:sqlite'] : [],
        hash => this.#o.session.fetchContent([hash], undefined, { links: false, signal: this.#lifetime.signal }))
      for (const name of need.builtins) found.add(name)
      if (!need.incomplete) this.#scanned.add(b.programHash)
    }
    if (found.size > 0) builtins.prefetch(found, 'declared')
  }

  async #save(): Promise<void> {
    try {
      await this.#o.store.put(this.#key, new TextEncoder().encode(JSON.stringify(this.#memory)))
    } catch { /* memory is a hint */ }
  }
}
