/**
 * The application session over a log service: what apps and pages call (`topic`, `query`,
 * `submit`, `command`, `onChange`, `status`, roles) on a `LogSession` that keeps the device's
 * state, folds pinned programs bound on-log, and syncs with the page's log service in the
 * background. Writes are local first: `submit` resolves once the write is durable on the device
 * and folded provisionally; `finalized()` resolves when the log service has settled it.
 */
import { QuickJsSandbox, type QuickJsSandboxOptions, type ReducerSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, type BytesStore } from '@chronolog/records'
import type { CommandOutcomeRecord } from '@chronolog/kernel'
import { LogSession, type DomainLogGenesis, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'

/** One write of a submission: a topic and its reducer input (the reducer's `tx.payload`). */
export interface LogTopicUpdate {
  readonly topic: string
  readonly input: unknown
  /** The command name the fact carries (`tx.intent`); defaults to `update`. */
  readonly command?: string
}

export interface LogSubmission {
  readonly updates: readonly LogTopicUpdate[]
  /** Resolve only once the write folded (provisionally) here; it always has, so this is a no-op kept for callers. */
  readonly awaitMaterialized?: boolean
  readonly authorTimeMs?: number
}

export interface LogMaterialized {
  readonly outcome: 'accepted' | 'rejected'
  readonly rejectionCode: string | null
}

/** A submitted write: durable here, folded provisionally, settled by the service later. */
export interface LogOperation {
  readonly id: string
  readonly stored: true
  /** The outcome of folding it here (local first; the settled outcome can differ). */
  materialized(): Promise<LogMaterialized>
  /** The outcome once the log service settled it and the fold applied it in settled order. */
  finalized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
}

export interface LogApplicationStatus {
  readonly phase: 'ready' | 'closed'
  readonly online: boolean
  /** Writes authored here the service has not settled yet. */
  readonly pendingOperations: number
  readonly lastSyncAtMs: number | null
  readonly syncError: string | null
  readonly canAuthor: boolean
}

export interface OpenLogApplicationOptions {
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly host: LogServiceApi
  /** The device's store: session state and content (programs, SQLite pages). */
  readonly store: BytesStore
  /** Content store (defaults to one over `store`). */
  readonly cas?: ContentAddressedStore
  /** Reducer sandbox (defaults to an in-process QuickJS sandbox, with SQLite when `sqliteDriver` is given). */
  readonly sandbox?: ReducerSandbox
  readonly sqliteDriver?: QuickJsSandboxOptions['sqliteDriver']
  /** Background sync period while online (default 2 s); 0 syncs only on writes and `sync()`. */
  readonly syncIntervalMs?: number
  readonly now?: () => number
}

const outcomeOf = (outcomes: readonly CommandOutcomeRecord[]): LogMaterialized => {
  const refused = outcomes.find(o => o.status !== 'accepted')
  return refused === undefined
    ? { outcome: 'accepted', rejectionCode: null }
    : { outcome: 'rejected', rejectionCode: refused.reason ?? refused.status }
}

export class LogApplicationSession {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly cas: ContentAddressedStore
  readonly #sandbox: ReducerSandbox
  readonly #changeListeners = new Set<(topics: readonly string[]) => void>()
  readonly #statusListeners = new Set<(status: LogApplicationStatus) => void>()
  readonly #settleWaiters = new Set<() => void>()
  #timer: ReturnType<typeof setTimeout> | null = null
  #syncing: Promise<void> | null = null
  #syncAgain = false
  #lastSyncAtMs: number | null = null
  #syncError: string | null = null
  #closed = false
  readonly #intervalMs: number
  readonly #unsubscribe: () => void

  private constructor(session: LogSession, options: OpenLogApplicationOptions, cas: ContentAddressedStore, sandbox: ReducerSandbox) {
    this.session = session
    this.genesis = options.genesis
    this.identity = options.identity
    this.cas = cas
    this.#sandbox = sandbox
    this.#intervalMs = options.syncIntervalMs ?? 2_000
    this.#unsubscribe = session.onChange(domains => {
      const topics = new Set<string>()
      for (const d of domains) for (const t of session.getEngine(d).topics) topics.add(t)
      for (const l of this.#changeListeners) l([...topics])
      for (const w of [...this.#settleWaiters]) w()
    })
  }

  /** Open the application session: restore the device state, then boot and sync in the background. */
  static async open(options: OpenLogApplicationOptions): Promise<LogApplicationSession> {
    const cas = options.cas ?? new ContentAddressedStore({ store: options.store })
    const sandbox = options.sandbox ?? new QuickJsSandbox(options.sqliteDriver !== undefined ? { sqliteDriver: options.sqliteDriver } : {})
    const session = await LogSession.open({
      logId: options.genesis.logId,
      identity: options.identity,
      host: options.host,
      domains: options.genesis.domains,
      modules: { cas, sandbox },
      store: options.store,
      ...(options.now !== undefined ? { now: options.now } : {}),
    })
    const app = new LogApplicationSession(session, options, cas, sandbox)
    // Restored state is readable at once; the host catches it up in the background
    app.#kick(0)
    return app
  }

  get logId(): string {
    return this.genesis.logId
  }

  get publicKeyHex(): string {
    return this.identity.publicKeyHex
  }

  // --- reads ---

  /** A topic's current state (settled order, then this device's and peers' pending writes). */
  topic<T = unknown>(name: string): T | undefined {
    const domain = this.session.domainOfTopic(name)
    return domain === undefined ? undefined : (this.session.getEngine(domain).getTopicState(name) as T | undefined)
  }

  /** Ask a topic's program (`query(state, input, ctx)`). */
  async query<T = unknown>(topic: string, input: unknown): Promise<T> {
    const domain = this.session.domainOfTopic(topic)
    if (domain === undefined) throw new Error(`UNKNOWN_TOPIC:${topic}`)
    return (await this.session.query(domain, topic, input)) as T
  }

  onChange(listener: (topics: readonly string[]) => void): () => void {
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  // --- writes ---

  /** One atomic write of one or more topic updates (all in one domain). */
  async submit(submission: LogSubmission): Promise<LogOperation> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    const [first, ...rest] = submission.updates
    if (first === undefined) throw new Error('SUBMIT_EMPTY')
    const domain = this.session.domainOfTopic(first.topic)
    if (domain === undefined) throw new Error(`UNKNOWN_TOPIC:${first.topic}`)
    for (const u of rest) {
      if (this.session.domainOfTopic(u.topic) !== domain) throw new Error(`CROSS_DOMAIN_WRITE:${first.topic},${u.topic}`)
    }
    const authored = await this.session.authorCommand({
      domain,
      topic: first.topic,
      command: first.command ?? 'update',
      input: first.input,
      ...(submission.authorTimeMs !== undefined ? { authorTimeMs: submission.authorTimeMs } : {}),
      ...(rest.length > 0 ? { more: rest.map(u => ({ topic: u.topic, command: u.command ?? 'update', input: u.input })) } : {}),
    })
    const local = outcomeOf(authored.provisionalOutcomes)
    const factId = authored.factId
    const parts = authored.fact.parts.length
    this.#kick(0)
    return {
      id: factId,
      stored: true,
      materialized: () => Promise.resolve(local),
      finalized: options => this.#settled(domain, factId, parts, options?.signal),
    }
  }

  /** A single-topic write: the reducer gets `input` as `tx.payload`, `name` as `tx.intent`. */
  command(topic: string, name: string, input: unknown): Promise<LogOperation> {
    return this.submit({ updates: [{ topic, command: name, input }] })
  }

  #settled(domain: string, factId: string, parts: number, signal?: AbortSignal): Promise<LogMaterialized> {
    const read = (): LogMaterialized | null => {
      if (!this.session.isSettled(domain, factId)) return null
      const engine = this.session.getEngine(domain)
      const outcomes: CommandOutcomeRecord[] = []
      for (let i = 0; i < parts; i++) {
        const o = engine.getOutcome(factId, i)
        if (o === undefined) return null
        outcomes.push(o)
      }
      return outcomeOf(outcomes)
    }
    const now = read()
    if (now !== null) return Promise.resolve(now)
    return new Promise((resolve, reject) => {
      const check = () => {
        const got = read()
        if (got !== null) {
          this.#settleWaiters.delete(check)
          resolve(got)
        } else if (this.#closed || signal?.aborted === true) {
          this.#settleWaiters.delete(check)
          reject(new Error(this.#closed ? 'SESSION_CLOSED' : 'ABORTED'))
        }
      }
      this.#settleWaiters.add(check)
      signal?.addEventListener('abort', check, { once: true })
      this.#kick(0)
    })
  }

  // --- roles (the log's authority as this device folded it) ---

  #grants(principalHex: string): readonly string[] {
    return this.session.authority?.grants(Number.MAX_SAFE_INTEGER)[principalHex] ?? []
  }

  can(capability: string, principalHex: string = this.publicKeyHex): boolean {
    return this.#grants(principalHex).includes(capability)
  }

  isAdministrator(principalHex: string = this.publicKeyHex): boolean {
    return this.can('admin', principalHex)
  }

  isWriter(principalHex: string = this.publicKeyHex): boolean {
    return this.can('write', principalHex)
  }

  isReader(principalHex: string = this.publicKeyHex): boolean {
    return this.can('read', principalHex)
  }

  isMember(principalHex: string = this.publicKeyHex): boolean {
    return this.#grants(principalHex).length > 0
  }

  // --- sync and status ---

  get status(): LogApplicationStatus {
    return {
      phase: this.#closed ? 'closed' : 'ready',
      online: this.session.online,
      pendingOperations: this.session.pendingCount,
      lastSyncAtMs: this.#lastSyncAtMs,
      syncError: this.#syncError,
      canAuthor: this.session.authority === null || this.isWriter(),
    }
  }

  onStatus(listener: (status: LogApplicationStatus) => void): () => void {
    this.#statusListeners.add(listener)
    return () => this.#statusListeners.delete(listener)
  }

  #emitStatus(): void {
    const status = this.status
    for (const l of this.#statusListeners) l(status)
  }

  setOnline(online: boolean): void {
    this.session.setOnline(online)
    this.#emitStatus()
    if (online) this.#kick(0)
  }

  /** Sync with the log service now (pushes the outbox, pulls the authority and every domain). */
  async sync(): Promise<void> {
    await this.#cycle()
    while (this.#syncing !== null) await this.#syncing
  }

  #needsBoot = true

  /** Run a sync cycle now, or once more after the one running. */
  #cycle(): Promise<void> {
    if (this.#closed) return Promise.resolve()
    if (this.#syncing !== null) {
      this.#syncAgain = true
      return this.#syncing
    }
    if (this.#timer !== null) {
      clearTimeout(this.#timer)
      this.#timer = null
    }
    const boot = this.#needsBoot
    this.#syncing = this.#runSync(boot).finally(() => {
      this.#syncing = null
      if (this.#closed) return
      if (this.#syncAgain) {
        this.#syncAgain = false
        void this.#cycle()
      } else if (this.#intervalMs > 0) {
        this.#kick(this.#intervalMs)
      }
    })
    return this.#syncing
  }

  /** Sync after `delayMs` (sooner if one is already due sooner). */
  #kick(delayMs: number): void {
    if (this.#closed) return
    if (this.#syncing !== null) {
      if (delayMs === 0) this.#syncAgain = true
      return
    }
    if (this.#timer !== null) {
      if (delayMs > 0) return
      clearTimeout(this.#timer)
    }
    this.#timer = setTimeout(() => {
      this.#timer = null
      void this.#cycle()
    }, delayMs)
  }

  async #runSync(boot: boolean): Promise<void> {
    if (!this.session.online) return
    try {
      if (boot) {
        await this.session.bootFromHost()
        this.#needsBoot = false
      }
      const res = await this.session.syncWithHost()
      this.#lastSyncAtMs = Date.now()
      this.#syncError = res.rejected.length > 0 ? `${res.rejected[0]!.code}${res.rejected[0]!.reason !== undefined ? `: ${res.rejected[0]!.reason}` : ''}` : null
    } catch (err) {
      this.#syncError = err instanceof Error ? err.message : String(err)
    }
    for (const w of [...this.#settleWaiters]) w()
    this.#emitStatus()
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    if (this.#timer !== null) clearTimeout(this.#timer)
    while (this.#syncing !== null) await this.#syncing.catch(() => undefined)
    this.#unsubscribe()
    for (const w of [...this.#settleWaiters]) w()
    await this.session.flush()
    this.#sandbox.dispose()
    this.#emitStatus()
  }
}
