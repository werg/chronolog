// SPDX-License-Identifier: MIT
/**
 * Drafts (docs/DRAFTS.md): writes that are still open. A draft is an entry before its signature: who writes it, what, under which request, and what the author's
 * clock said. The others are shown it at once and run it as they will run the entry, so its result is there when the signed entry comes. It binds nobody:
 * no vote, claim or state root rests on one.
 *
 * When it goes out and when it ends is decided here and nowhere else.
 */
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type EntryExpectation, type EntryStatement } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import { domainLabel } from './domain-records.js'
import type { LogApplicationSession, LogOperation } from './log-application.js'
import { commandOfUpdate } from './log-branch.js'
import { LOG_DRAFTS_TOPIC } from './log-signal-constants.js'
import type { LogSignals } from './log-signals.js'

/** It is signed once nobody has changed it for this long... */
export const DRAFT_QUIET_MS = 1_500
/** ...and at the latest this long after its first change. */
export const DRAFT_LONGEST_MS = 5_000
/** Its first version goes out at once, and the newest one then again after this. */
export const DRAFT_EVERY_MS = 40
/** Longer than any draft is open: one that says nothing more for so long has lost its author. */
export const DRAFT_GONE_MS = 8_000
/** What one device may show at once, and all of them together. */
const DRAFTS_OF_ONE = 32
const DRAFTS_KEPT = 512

export interface DraftCommand { readonly topic: string; readonly command: string; readonly input: unknown }
/** What a draft says, as in `LogSubmission`: with `expects` it holds only as long as nobody else changed those topics. */
export interface LogDraftText {
  readonly updates: readonly { readonly topic: string; readonly command?: string; readonly input: unknown }[]
  readonly expects?: readonly EntryExpectation[]
  readonly content?: readonly string[]
}

/** What `app.draft` is given. */
export interface LogDraftOptions extends LogDraftText {
  readonly operationId?: string
  /** Half of it means nothing, like a shape that is being dragged: only `end` writes it. Without that it is dropped when its session goes, however long it is open. */
  readonly untilEnd?: boolean
}

/** What a draft says of the entry that it becomes. */
export interface DraftSays {
  readonly domain: string
  readonly request: string
  /** The author's clock: what its programs see as `tx.clockMs`, now and in the entry. */
  readonly atMs: number
  readonly commands: readonly DraftCommand[]
  readonly notes: readonly EntryStatement[]
  readonly expects: readonly EntryExpectation[]
  readonly content: readonly string[]
  readonly family: boolean
}

/** A draft that is open now (`app.drafts.list`). */
export interface LogOpenDraft {
  /** The operation that it becomes. */
  readonly operationId: string
  /** Who writes it: the verified sender, never what it says of itself. */
  readonly author: PrincipalId
  readonly mine: boolean
  readonly updates: readonly DraftCommand[]
  readonly atMs: number
  /** What the author's rights and the program say. One that is refused isn't in the state. */
  readonly outcome: 'accepted' | 'rejected'
  /** Why it is refused. */
  readonly code?: string
}

/** A write that is still open (`app.draft`). */
export interface LogDraft<Operation> {
  readonly operationId: string
  /** Says this instead of what it said before. False: it had ended already, and says what it said. Open another. */
  amend(text: LogDraftText): Promise<boolean>
  /** Signs it now, where something is finished: Enter, a click elsewhere. */
  end(): Promise<Operation>
  /** Takes it back. Nothing was written. */
  drop(): void
  /** What it became, whoever ended it. Null: it was dropped. */
  readonly ended: Promise<Operation | null>
}

/** Everybody's drafts, and the state as it will be once they are written (`app.drafts`). */
export interface LogDraftsApi {
  /** The open drafts, the oldest first, and what each comes to. */
  list(): Promise<readonly LogOpenDraft[]>
  /** As `app.query`, with the drafts in the state. */
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  /** As `app.topic`, with the drafts in the state. */
  topic<T = unknown>(name: string): Promise<T | undefined>
  /** Calls `listener` when a draft begins, says something else or ends. Returns what stops it. */
  onChange(listener: () => void): () => void
}

/** The state at one moment, with the drafts in it. */
interface View extends Pick<LogDraftsApi, 'query' | 'topic'> { readonly drafts: readonly LogOpenDraft[] }

/** One domain with its drafts on it (`LogSession.withDrafts`). */
export interface DomainWithDrafts {
  /** Of each draft in the order given: why the state is without it, or null. */
  readonly refused: readonly (string | null)[]
  query(topic: string, input: unknown): Promise<unknown>
  topicState(topic: string): unknown
}

export interface LogDraftsHost<Operation> {
  readonly id: PrincipalId
  readonly store: BytesStore
  /** Where this device keeps the log's drafts. */
  readonly prefix: string
  readonly lifetime: AbortSignal
  now(): number
  says(text: LogDraftText, operationId: string): DraftSays
  /** Whether anybody else is there to see it. */
  watched(): boolean
  /** Shows the others a message, sealed as the domain is, or rejects. */
  show(domain: string, message: Uint8Array, ttlMs: number): Promise<void>
  /** Makes the entry. What ran while it was a draft isn't run again. */
  write(says: DraftSays): Promise<Operation>
  withDrafts(domain: string, drafts: readonly { readonly by: PrincipalId; readonly says: DraftSays }[]): Promise<DomainWithDrafts>
  domainOf(topic: string): string
  /** Whether the domain's content is told in clear, or the group that alone reads it. */
  groupOf(domain: string): string | null
  query(topic: string, input: unknown): Promise<unknown>
  topicState(topic: string): unknown
}

interface Shown {
  readonly author: PrincipalId
  says: DraftSays
  version: number
  timer?: ReturnType<typeof setTimeout>
}

const encode = (version: number, says: DraftSays | null, request: string): Uint8Array => encodeKernelCbor([request, version, says === null ? null :
  [says.domain, says.atMs, says.commands.map(c => [c.topic, c.command, c.input ?? null]), says.notes, says.expects, says.content, says.family]])

/** What a message says, or null if it isn't one. */
function decode(message: unknown): { readonly request: string; readonly version: number; readonly says: DraftSays | null } | null {
  try {
    const [request, version, said] = decodeKernelCbor(message as Uint8Array) as [string, number, [string, number, [string, string, unknown][], EntryStatement[], EntryExpectation[], string[], boolean] | null]
    if (typeof request !== 'string' || request.length === 0 || request.length > 200 || !Number.isSafeInteger(version)) return null
    if (said === null) return { request, version, says: null }
    const [domain, atMs, commands, notes, expects, content, family] = said
    if (typeof domain !== 'string' || !Number.isSafeInteger(atMs) || !Array.isArray(commands) || commands.length === 0 || !Array.isArray(notes) || !Array.isArray(expects) || !Array.isArray(content) ||
      commands.some(c => !Array.isArray(c) || typeof c[0] !== 'string' || typeof c[1] !== 'string') || content.some(c => typeof c !== 'string')) return null
    return { request, version, says: { domain, request, atMs, commands: commands.map(([topic, command, input]) => ({ topic, command, input })), notes, expects, content, family: family === true } }
  } catch { return null }
}

/** `app.drafts`. */
export class LogDrafts<Operation> implements LogDraftsApi {
  readonly #host: LogDraftsHost<Operation>
  /** Every open draft by its author and request, this device's own among them. */
  readonly #open = new Map<string, Shown>()
  /** The newest version of each draft of this session, to show again to whoever comes. */
  readonly #own = new Map<string, { readonly show: () => void; readonly end: () => Promise<unknown> }>()
  readonly #listeners = new Set<() => void>()
  #view: Promise<View> | null = null
  #closing = false
  #storing: Promise<void> = Promise.resolve()
  /** Those that ended a short while ago: what was said of them before may come later. */
  readonly #over = new Map<string, number>()

  constructor(host: LogDraftsHost<Operation>) {
    this.#host = host
    host.lifetime.addEventListener('abort', () => { for (const { timer } of this.#open.values()) clearTimeout(timer) }, { once: true })
  }

  async list(): Promise<readonly LogOpenDraft[]> { return (await this.#now()).drafts }
  async query<T = unknown>(topic: string, input: unknown = null): Promise<T> { return (await this.#now()).query<T>(topic, input) }
  async topic<T = unknown>(name: string): Promise<T | undefined> { return (await this.#now()).topic<T>(name) }

  onChange(listener: () => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  /** Made once after each change, however often it is asked. */
  #now(): Promise<View> {
    if (this.#view !== null) return this.#view
    const made: Promise<View> = this.#made().catch(error => { if (this.#view === made) this.#view = null; throw error })
    return this.#view = made
  }

  /** The log went on. */
  moved(): void { this.#view = null }

  open({ operationId = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), untilEnd = false, ...text }: LogDraftOptions): LogDraft<Operation> {
    if (this.#closing) throw new Error('SESSION_CLOSED')
    const host = this.#host, key = `${host.prefix}${operationId}`, began = host.now()
    let said: LogDraftText = text, says = host.says(said, operationId), version = 0, over = false
    let quiet: ReturnType<typeof setTimeout> | undefined, pause: ReturnType<typeof setTimeout> | undefined, due = false
    let settle!: (made: Promise<Operation | null>) => void
    const ended = new Promise<Operation | null>(resolve => { settle = resolve })
    ended.catch(() => undefined)
    const show = () => {
      // Too large, or no way there: they get the entry
      if (host.watched()) void host.show(says.domain, encode(version, over ? null : says, operationId), DRAFT_GONE_MS).catch(() => undefined)
    }
    /** The newest version, at once or when the last one is long enough ago. */
    const out = () => {
      if (pause !== undefined) { due = true; return }
      show()
      if (!untilEnd) {
        const bytes = encode(version, says, operationId)
        this.#storing = this.#storing.then(() => over ? undefined : host.store.put(key, bytes, { durability: 'relaxed' })).catch(() => undefined)
      }
      pause = setTimeout(() => { pause = undefined; if (due && !over) { due = false; out() } }, DRAFT_EVERY_MS)
    }
    const changed = () => {
      version += 1
      this.#take(host.id, operationId, version, says, false)
      out()
      clearTimeout(quiet)
      quiet = untilEnd
        // Said again before the others think that its author is gone, and with the time of now: the entry's must not be old
        ? setTimeout(() => { says = host.says(said, operationId); changed() }, DRAFT_GONE_MS / 2)
        : setTimeout(() => { void end().catch(() => undefined) }, Math.max(0, Math.min(DRAFT_QUIET_MS, began + DRAFT_LONGEST_MS - host.now())))
    }
    const close = () => {
      over = true
      clearTimeout(quiet)
      clearTimeout(pause)
      this.#own.delete(operationId)
      host.lifetime.removeEventListener('abort', leave)
    }
    const kept = () => { this.#storing = this.#storing.then(() => host.store.delete?.(key)).catch(() => undefined) }
    const end = (): Promise<Operation> => {
      if (!over) {
        close()
        const made = host.write(says)
        // Whoever sees it as a draft sees it until the entry is there. One that couldn't be made is no draft either
        made.then(kept, () => {
          this.#close(host.id, operationId)
          // The session was cut off under it: what was typed stays in the store, and the next one writes it
          if (host.lifetime.aborted) return
          kept()
          version += 1
          show()
        })
        settle(made)
      }
      return ended.then(made => { if (made === null) throw Object.assign(new Error('DRAFT_DROPPED'), { code: 'DRAFT_DROPPED' }); return made })
    }
    // What is still open when a session is cut off is in the store, and the next one writes it
    const leave = () => { close(); settle(Promise.reject(new Error('SESSION_CLOSED'))) }
    host.lifetime.addEventListener('abort', leave, { once: true })
    const drop = () => {
      if (over) return
      close()
      version += 1
      show()
      kept()
      this.#close(host.id, operationId)
      settle(Promise.resolve(null))
    }
    this.#own.set(operationId, { show, end: untilEnd ? async () => { drop() } : end })
    changed()
    return {
      operationId,
      ended,
      // Another tab's or worker's draft answers later, so this one does as well
      amend: async next => {
        if (over) return false
        says = host.says(next, operationId)
        said = next
        changed()
        return true
      },
      end,
      drop,
    }
  }

  /** Somebody came who hasn't seen the drafts that are open here. */
  showAgain(): void { for (const { show } of this.#own.values()) show() }

  /** Signs all that is open here, and drops what only its author could finish: the session closes. */
  endAll(): Promise<void> | undefined {
    this.#closing = true
    return this.#own.size === 0 ? undefined : Promise.allSettled([...this.#own.values()].map(({ end }) => end())).then(() => undefined)
  }

  /** What `author` shows. `group`: whom it was sealed for. */
  receive(author: PrincipalId, message: unknown, group: string | null): void {
    const said = decode(message)
    if (said === null) return
    if (said.says === null) { this.#close(author, said.request); return }
    let needs: string | null
    try {
      needs = this.#host.groupOf(said.says.domain)
      if (said.says.commands.some(c => this.#host.domainOf(c.topic) !== said.says!.domain)) return
    } catch { return }
    // What others than the domain's readers could have read or written isn't a draft of it
    if (needs !== null && needs !== group) return
    this.#take(author, said.request, said.version, said.says, true)
  }

  /** Writes what an earlier session of this device left open. */
  async takeUp(): Promise<void> {
    const { store, prefix, lifetime } = this.#host
    for (const key of await store.keys?.(prefix) ?? []) {
      const bytes = await store.get(key), says = bytes === null ? null : decode(bytes)?.says ?? null
      if (says === null || lifetime.aborted) continue
      const write = async () => {
        // Another tab has it open, wrote it, or takes it up just now
        if (lifetime.aborted || this.#own.has(says.request) || !await this.#taken(key, bytes!)) return
        await this.#host.write(says)
      }
      const left = says.atMs + DRAFT_GONE_MS - this.#host.now()
      if (left <= 0) await write().catch(() => undefined)
      else {
        const timer = setTimeout(() => { void write().catch(() => undefined) }, left)
        lifetime.addEventListener('abort', () => { clearTimeout(timer) }, { once: true })
      }
    }
  }

  async #taken(key: string, bytes: Uint8Array): Promise<boolean> {
    const { store } = this.#host
    if (store.conditionalBatch !== undefined) return store.conditionalBatch({ key, expected: bytes }, [{ key, value: null }])
    const now = await store.get(key)
    if (now === null || bytesToHex(now) !== bytesToHex(bytes)) return false
    await store.delete?.(key)
    return true
  }

  #inOrder(): Shown[] {
    return [...this.#open.values()].sort((a, b) => a.says.atMs - b.says.atMs || (a.author < b.author ? -1 : a.author > b.author ? 1 : a.says.request < b.says.request ? -1 : 1))
  }

  #take(author: PrincipalId, request: string, version: number, says: DraftSays, lapses: boolean): void {
    const key = `${author}:${request}`
    let shown = this.#open.get(key)
    if (this.#over.has(key)) return
    if (shown === undefined) {
      if (lapses && (this.#open.size >= DRAFTS_KEPT || [...this.#open.values()].filter(d => d.author === author).length >= DRAFTS_OF_ONE)) return
      this.#open.set(key, shown = { author, says, version })
    } else if (shown.version >= version) return
    else { shown.says = says; shown.version = version }
    clearTimeout(shown.timer)
    if (lapses) shown.timer = setTimeout(() => this.#drop(author, request), DRAFT_GONE_MS)
    this.#changed()
  }

  /** An entry of `author` for `request` came. */
  written(author: PrincipalId, request: string, atMs: number): void { if (atMs > this.#host.now() - 2 * DRAFT_GONE_MS) this.#close(author, request) }

  #close(author: PrincipalId, request: string): void {
    const now = this.#host.now()
    for (const [key, at] of this.#over) { if (at > now - DRAFT_GONE_MS) break; this.#over.delete(key) }
    this.#over.set(`${author}:${request}`, now)
    this.#drop(author, request)
  }

  #drop(author: PrincipalId, request: string): void {
    const key = `${author}:${request}`, shown = this.#open.get(key)
    if (shown === undefined) return
    this.#open.delete(key)
    clearTimeout(shown.timer)
    this.#changed()
  }

  #changed(): void {
    this.#view = null
    for (const listener of [...this.#listeners]) listener()
  }

  async #made(): Promise<View> {
    const host = this.#host, drafts = this.#inOrder().map(({ author, says }) => ({ by: author, says })), domains = new Map<string, DomainWithDrafts>()
    const cameTo = new Map<string, string | null>()
    await Promise.all([...new Set(drafts.map(d => d.says.domain))].map(async domain => {
      const here = drafts.filter(d => d.says.domain === domain), made = await host.withDrafts(domain, here)
      domains.set(domain, made)
      here.forEach((d, i) => cameTo.set(`${d.by}:${d.says.request}`, made.refused[i]!))
    }))
    return {
      drafts: drafts.map(({ by, says }) => {
        const code = cameTo.get(`${by}:${says.request}`)!
        return { operationId: says.request, author: by, mine: by === host.id, updates: says.commands, atMs: says.atMs, outcome: code === null ? 'accepted' : 'rejected', ...(code === null ? {} : { code }) }
      }),
      query: <T>(topic: string, input: unknown) => (domains.get(host.domainOf(topic)) ?? host).query(topic, input) as Promise<T>,
      topic: async <T>(name: string) => (domains.get(host.domainOf(name)) ?? host).topicState(name) as T | undefined,
    }
  }
}

/** What a session's drafts need that it shows nobody else. */
interface DraftsAccess extends Pick<LogDraftsHost<LogOperation>, 'store' | 'prefix'> {
  readonly now: () => number
  readonly signals: LogSignals
  /** It writes what is public to its person's other logs as well. */
  readonly family: boolean
  readonly domainOfWrite: (updates: LogDraftText['updates']) => string
  readonly ranAt: (request: string, atMs: number) => void
}

export function draftsOf(app: LogApplicationSession, { store, prefix, now, signals, family, domainOfWrite, ranAt }: DraftsAccess): LogDrafts<LogOperation> {
  const { session } = app
  const groupOf = (domain: string): string | null => {
    const label = domainLabel(session.peerDomain(domain))
    if (label === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return label === 'public' ? null : label
  }
  return new LogDrafts<LogOperation>({
    id: app.id, store, prefix, lifetime: app.signal, now, groupOf,
    says: ({ updates, expects = [], content = [] }, request) => {
      if (updates.length === 0) throw new Error('SUBMIT_EMPTY')
      const domain = domainOfWrite(updates)
      return {
        domain, request, atMs: session.nextAuthorTime(domain), commands: updates.map(u => ({ topic: u.topic, command: commandOfUpdate(u), input: u.input })),
        notes: session.guestNotes(domain), expects, content, family: family && groupOf(domain) === null,
      }
    },
    watched: () => {
      if (!signals.canSend) return false
      if (!signals.presence.active) signals.presence.start()
      return signals.presence.online().length > 0
    },
    show: async (domain, message, ttlMs) => {
      const group = groupOf(domain)
      await signals.sendReserved(LOG_DRAFTS_TOPIC, message, ttlMs, group === null ? {} : { group })
    },
    write: says => {
      ranAt(says.request, says.atMs)
      return app.submit({ updates: says.commands, operationId: says.request, ...(says.expects.length > 0 ? { expects: says.expects } : {}), ...(says.content.length > 0 ? { content: says.content } : {}) })
    },
    withDrafts: (domain, drafts) => session.withDrafts(domain, drafts),
    domainOf: topic => session.domainOf(topic),
    query: (topic, input) => app.query(topic, input),
    topicState: topic => app.topic(topic),
  })
}
