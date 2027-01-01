import { domainsOf } from './domain-records.js'
import { type CheckpointBaseRecord, type EarlierVotes, type LogCheckpointBase, readCheckpointBaseRecord } from './log-session-checkpoint-format.js'
import { KeptParts } from './kept-parts.js'
import { ownBaseOn, partsNamed, type LogFoldSnapshot } from './log-session-fold-snapshot.js'
import type { KeptEntry } from './entry-log.js'
import type { LiveKept } from './live-topic-run.js'
import { ofThisBuild, type StoredGenesis } from './log-session-storage.js'
import type { DomainLogGenesis, GivenEntry, LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import type { WholeKey } from './log-keys.js'
import type { HeldSeatSecret } from './seat-secrets.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { SequenceCertificate } from './settled-sequence.js'
import type { ContactTime, GivenUp } from './contact-clock.js'
import type { SettledBatch } from './sequence-runtime.js'
/** Durable device state: genesis, entries as received and bodies, votes, checkpoints, service cursors, unsent entries and private keys. */
import { decodeKernelCbor, encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import { keptEntry } from './entry-log.js'
import { commandTopics } from './log-session-derivations.js'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, deleteBytesMany, readBytesMany, writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { bytesToHex, type PrincipalId, nameInKey } from '@chronolog/canonical'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { genesisBytes } from './genesis-parts.js'

/** Where the own reading keeps what it has, beside the rest (own-reading.ts). */
export const gapPrefix = (logId: string): string => `gap/${logId}/`
export const pad = (n: number): string => String(n).padStart(15, '0')
/** The time or height in the key of a row of the log. */
export const placeOf = (key: string, prefix: string): number => Number(key.slice(prefix.length + 1, prefix.length + 16))
const writeFailure = (err: unknown): Error => err instanceof Error ? err : new Error('LOG_SESSION_STORE_WRITE_FAILED', { cause: err })

/** Marks taken off in one change (`handOut`), within a store's conditional batch. */
const HAND_OUT_ROWS = 100

/** Bytes of one stored part of a move (`moveAuthored`), about: no row and no transaction grows with how much moves. */
const MOVE_PART_BYTES = 1024 * 1024

/** How old parts of a move that never came to be are when they are cleared away: another tab may still be writing younger ones. */
const MOVE_PARTS_KEPT_MS = 24 * 60 * 60_000

type RowChange = readonly [key: string, value: Uint8Array | null]

/** `changes` in parts that each fit a store's conditional batch with the part's own removal. */
function moveParts(changes: readonly RowChange[]): RowChange[][] {
  const parts: RowChange[][] = []
  let bytes = Number.POSITIVE_INFINITY
  for (const change of changes) {
    const size = change[0].length + (change[1]?.byteLength ?? 0)
    if (bytes + size > MOVE_PART_BYTES || parts.at(-1)!.length === BYTES_STORE_CONDITIONAL_BATCH_LIMIT - 1) { parts.push([]); bytes = 0 }
    parts.at(-1)!.push(change)
    bytes += size
  }
  return parts
}
/**
 * A write of this device nobody has taken yet. With `row.unsent` no link and no service was ever given it, so it can still
 * be written again at another time. The mark is taken off, durably, before it first goes anywhere (`handOut`); without it
 * somebody may hold it.
 */
export interface StoredOutboxItem {
  readonly seq: number
  readonly domain: string
  readonly factId: string
  readonly row: KeptEntry
  /** The session that wrote it and sends it while it lives (`OutboxWriters`). */
  readonly writer?: string
}
/** The same with what it says: its id, its time and its request place its rows. */
export interface AuthoredItem { readonly domain: string; readonly entry: LogEntry; readonly row: KeptEntry; readonly writer?: string }

/** An entry made here, as it is kept, with what it says. */
export interface MadeEntry { readonly row: KeptEntry; readonly entry: LogEntry }

/** A write of this device written again as `to` (`moveAuthored`). */
export interface OwnMove {
  readonly domain: string
  readonly from: LogEntry
  readonly row: KeptEntry
  /** Only while nobody was given it: the signers have not refused it. */
  readonly onlyUnsent: boolean
  /** Entries that serve `from` alone (claims that follow it): dropped with it while unsent. */
  readonly serving: readonly string[]
  readonly to: readonly AuthoredItem[]
  readonly origin: number | null
  readonly code: string
  readonly reason: string
}

/**
 * Why a write of this device doesn't count, kept past its entry and a restart: it was refused for good, it was written again, or a later checkpoint took
 * its place (`LogSession.settleOwnWrites`).
 */
export interface StoredRefusal {
  readonly domain: string
  readonly factId: string
  readonly row: KeptEntry
  readonly code: string
  readonly reason?: string
  /** The entries it was written again as (`LogSessionStore.moveAuthored`). */
  readonly movedTo?: readonly string[]
}

/** A claim this device disproved by running it: never taken again, also after a reopen. */
export interface StoredDisproof {
  readonly disproof: string
  readonly domain: string
  readonly drvHash: string
  readonly claimedOutputRoot: string
  readonly claimers: readonly string[]
}

export type { LogCheckpointBase }
/** A certificate this device judged valid, and the bindings it is valid under (`sequenceBindingRef`). */
export interface StoredCertificate { readonly certificate: SequenceCertificate; readonly digest: string; readonly by: readonly string[] }
/** Where this device's pulls from the service got to in a domain (the service's own opaque cursors). */
export interface ServiceCursor { readonly entries: string; readonly votes: string; /** The host they are of (`LogServiceApi.url`), where it isn't the one the log was opened at. */ readonly host?: string }
/**
 * How far this device's entries are in a log its service got back from another copy (`LogSession.addToRestored`): the
 * service's store it compared them with ('' while it isn't through), and how many the service isn't known to have.
 */
export interface AddedToRestored { readonly store: string; readonly onlyHere: number }
/** What the store holds of a domain's log, or of what follows the state a device starts from. */
export interface LoadedDomain {
  readonly entries: readonly KeptEntry[]
  /** The votes on it. */
  readonly votes: readonly KeptEntry[]
  /** Original device clock time per command entry written here. Null means explicitly dated. */
  readonly origins: ReadonlyMap<string, number | null>
  /** Certificates of a `settled-sequence` domain, and its settled batches (`SessionLanes`). */
  readonly certificates: readonly StoredCertificate[]
  readonly batches: readonly SettledBatch[]
}
/** `LogSessionStore.earlierRows`. */
export interface EarlierRows {
  /** By the id and the time their readers know them by. */
  readonly entries: readonly { readonly id: string; readonly t: number; readonly row: KeptEntry }[]
  readonly votes: readonly StoredLogEntry[]
}
/** A time and a height a domain is read after, and the votes from before that are read along. */
export interface LoadAfter { readonly throughMs: number; readonly height?: number; readonly before: EarlierVotes }
export interface LoadedSessionState {
  readonly domains: ReadonlyMap<string, LoadedDomain>
  /** Per `settled-sequence` domain, the copies no replica can read as an entry. */
  readonly voidEntries: ReadonlyMap<string, readonly string[]>
  readonly givenUp: readonly GivenUp[]
  readonly contactTime: ContactTime | null
  /** `null`: a stored base that is damaged, or of another format. */
  readonly checkpointBases: ReadonlyMap<string, LogCheckpointBase | null>
  /** The state of its own fold that this device starts a domain from (`OwnBase`), where one stands on the base above. */
  readonly ownBases: ReadonlyMap<string, LogCheckpointBase>
  /**
   * The checkpoint this device offers linked peers, by domain (`LogSession.peerCheckpoint`): its
   * votes and where its bundle is. Not trusted on reading back: a peer it is sent to checks it.
   */
  readonly peerCheckpoints: ReadonlyMap<string, LogCheckpoint>
  /** Published checkpoints kept as starting points for reads of the past (unreadable ones as null). */
  readonly pastCheckpoints: readonly { readonly domain: string; readonly throughMs: number; readonly base: LogCheckpointBase | null }[]
  /** This device's own folds, by domain (`log-session-fold-snapshot.ts`). */
  readonly foldSnapshots: ReadonlyMap<string, LogFoldSnapshot>
  /** The domains whose own reading goes on behind what they show (`setAside`), and how many entries it had then. */
  readonly setAside: ReadonlyMap<string, number>
  readonly serviceCursors: ReadonlyMap<string, ServiceCursor>
  readonly addedToRestored: AddedToRestored | null
  /** `putInterpreterThere`. */
  readonly interpreterThere: boolean
  /** `putBuiltinsThere`. */
  readonly builtinsThere: boolean
  readonly genesis: DomainLogGenesis
  /** The first entries of a log made here that no host has yet; null: one has it. */
  readonly begins: readonly GivenEntry[] | null
  /** `putWaiting`. */
  readonly waiting: readonly KeptEntry[]
  readonly outbox: readonly StoredOutboxItem[]
  readonly refusals: readonly StoredRefusal[]
  readonly disproofs: readonly StoredDisproof[]
  readonly groupKeys: readonly { readonly group: string; readonly epoch: string; readonly key: Uint8Array; readonly pseudonymSeed?: Uint8Array }[]
  readonly seatSecrets: readonly HeldSeatSecret[]
  readonly keys: readonly WholeKey[]
  /** Builds this device made: build key (`buildKey`) to stored program. */
  readonly builds: ReadonlyMap<string, string>
}

/**
 * Two kinds of rows. Under `ls/<log>/` stands what a session reads whole when it opens. The log
 * itself grows for good, so it stands under `le/<log>/<domain>/` in the order of its times (`t`) and
 * of its batches (`h`): a device reads only what follows the state it starts from, and the rest when
 * somebody asks for it.
 */
export class LogSessionStore {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #logId: string
  readonly #parts = new Map<string, KeptParts>()
  #chain: Promise<void> = Promise.resolve()
  #failure: unknown = null
  #outboxSeq = 0

  constructor(store: BytesStore, logId: string) {
    if (store.iteratePrefix === undefined) throw new Error('LOG_SESSION_STORE: the store must iterate prefixes')
    this.#store = store
    this.#logId = logId
    this.#prefix = `ls/${logId}/`
  }

  /**
   * Writes go in order; after one fails, none of the later ones run, so what is on disk is always
   * a prefix of what the session wrote (a cursor never lands past an entry that was not stored).
   * Every later `flush()` rejects with that first failure: the session reopens from the store.
   */
  #write(op: () => Promise<void>): void {
    if (this.#closed) return
    this.#chain = this.#chain.then(async () => {
      if (this.#failure !== null) return
      try {
        await op()
      } catch (err) {
        this.#failure = err
      }
    })
  }

  #put(key: string, value: unknown): void { this.#putAt(this.#prefix + key, value) }

  #putAt(key: string, value: unknown): void {
    const bytes = encodeKernelCbor(value)
    this.#write(() => this.#store.put(key, bytes))
  }

  #del(key: string): void { this.#delAt(this.#prefix + key) }

  #delAt(key: string): void {
    const store = this.#store
    if (store.delete === undefined) return
    this.#write(() => store.delete!(key))
  }

  /** `op` in its place among the writes, and its answer. */
  #run<T>(op: () => Promise<T>): Promise<T> {
    const run = this.#chain.then(() => {
      if (this.#closed) throw new Error('LOG_SESSION_STORE_CLOSED')
      if (this.#failure !== null) throw writeFailure(this.#failure)
      return op()
    })
    this.#chain = run.then(() => undefined, err => { if (!this.#closed) this.#failure ??= err })
    return run
  }

  #logPrefix(domain: string): string { return `le/${this.#logId}/${nameInKey(domain)}/` }
  /** A row of the log at a time. */
  #at(domain: string, t: number, rest: string): string { return `${this.#logPrefix(domain)}t${pad(t)}/${rest}` }
  /** One at the height of a batch. */
  #high(domain: string, height: number, rest: string): string { return `${this.#logPrefix(domain)}h${pad(height)}/${rest}` }

  /** Resolve once every write so far is durable; reject with the first failed write. */
  async flush(): Promise<void> {
    await this.#chain
    if (this.#failure !== null) throw writeFailure(this.#failure)
  }

  #closed = false

  /**
   * Take no more writes (later ones are dropped, as a stopped process's would be), then resolve once
   * the writes taken before are durable (`flush`). The bytes store itself stays open: it is the
   * caller's, and `LogSession.open` reads it again.
   */
  async close(): Promise<void> {
    this.#closed = true
    await this.flush()
  }

  /** Kept once: a store that has one keeps it, with the number of the build that wrote it, for `load` to judge. `begins`: `LogSessionOptions.begins`, which a log that was here before has no need of. */
  putGenesis(genesis: DomainLogGenesis, begins?: readonly GivenEntry[]): void {
    const key = this.#prefix + 'g'
    this.#write(async () => {
      if (await this.#store.get(key) !== null) return
      if (begins !== undefined) await this.#store.put(this.#prefix + 'bg', encodeKernelCbor(begins.map(({ entry, keys }) => ({ entry, keys }))))
      await this.#store.put(key, encodeKernelCbor({ protocol: CHRONOLOG_PROTOCOL, genesis: genesisBytes(genesis) } satisfies StoredGenesis))
    })
  }
  /** A host has the log now. */
  dropBegins(): void { this.#del('bg') }

  /** A copy as it was given, under the id and the time that its readers know the entry by: a hidden author's are inside. */
  putEntry(row: KeptEntry, { id, head }: LogEntry): void { this.#putAt(this.#at(row.domain, head.at!, `e/${id}/${row.copy}`), row) }
  deleteEntry({ domain, copy }: StoredLogEntry, { id, head }: LogEntry): void { this.#delAt(this.#at(domain, head.at!, `e/${id}/${copy}`)) }

  /** A copy that this device can't check or read yet, apart from the log: nobody knows the place of a hidden author's. */
  putWaiting(row: KeptEntry): void { this.#put(`w/${nameInKey(row.domain)}/${row.copy}`, row) }
  deleteWaiting({ domain, copy }: Pick<StoredLogEntry, 'domain' | 'copy'>): void { this.#del(`w/${nameInKey(domain)}/${copy}`) }

  /** Forget the log of `domain` up to a time and a batch, but for the votes that later ones go on from: a published state stands for it now. */
  forgetThrough(domain: string, { throughMs, height, before }: LoadAfter): void {
    this.#write(async () => {
      const prefix = this.#logPrefix(domain), needed = new Set(before.map(([t, copy]) => this.#at(domain, t, `v/${copy}`))), gone: string[] = []
      for (const [kind, last] of [['t', throughMs], ['h', height ?? -1]] as const) {
        for await (const { key } of this.#store.iteratePrefix!(prefix + kind)) {
          if (placeOf(key, prefix) > last) break
          if (!needed.has(key)) gone.push(key)
        }
      }
      await deleteBytesMany(this.#store, gone)
    })
  }

  /** `domain` began after the log did: `load` reads what is kept of it too. */
  putDomain(domain: string): void {
    if (this.#later.has(domain)) return
    this.#later.add(domain)
    this.#put(`dn/${nameInKey(domain)}`, true)
  }
  readonly #later = new Set<string>()

  putCheckpointBase(domain: string, record: CheckpointBaseRecord): void { this.#put(`cb/${nameInKey(domain)}`, record) }
  dropCheckpointBase(domain: string): void { this.#del(`sc/${nameInKey(domain)}`); this.#del(`cb/${nameInKey(domain)}`) }
  /** A published checkpoint kept as a starting point for reads of the past. */
  putPastCheckpoint(domain: string, throughMs: number, record: CheckpointBaseRecord): void { this.#put(`pc/${nameInKey(domain)}/${throughMs}`, record) }
  dropPastCheckpoint(domain: string, throughMs: number): void { this.#del(`pc/${nameInKey(domain)}/${throughMs}`) }

  /** The checkpoint this device offers peers for `domain`, replacing the one before. */
  putPeerCheckpoint(domain: string, checkpoint: LogCheckpoint): void { this.#put(`po/${nameInKey(domain)}`, checkpoint) }

  /** Where the parts of this domain's states lie. They are written in turn with everything else, so a record never names a part that is not there. */
  keptParts(domain: string): KeptParts {
    let parts = this.#parts.get(domain)
    if (!parts) this.#parts.set(domain, parts = new KeptParts(this.#store, this.#logId, domain, { write: op => { this.#write(op) }, written: () => this.#chain }))
    return parts
  }

  /** A domain's kept fold as it stands in the store, after every write so far. */
  async foldSnapshot(domain: string): Promise<LogFoldSnapshot | undefined> {
    await this.#chain
    const bytes = await this.#store.get(`${this.#prefix}fs/${nameInKey(domain)}`)
    return bytes === null ? undefined : decodeKernelCbor(bytes) as LogFoldSnapshot
  }

  putFoldSnapshot(domain: string, snapshot: LogFoldSnapshot): void { this.#put(`fs/${nameInKey(domain)}`, snapshot) }
  /** What this device played live on `topic` that the log doesn't have yet (live-topic.ts). */
  putLive(topic: string, kept: LiveKept): void { this.#put(`lr/${nameInKey(topic)}`, JSON.stringify(kept)) }
  async live(topic: string): Promise<LiveKept | undefined> {
    await this.#chain
    const bytes = await this.#store.get(`${this.#prefix}lr/${nameInKey(topic)}`)
    return bytes === null ? undefined : JSON.parse(decodeKernelCbor(bytes) as string) as LiveKept
  }
  dropFoldSnapshot(domain: string): void { this.#del(`fs/${nameInKey(domain)}`) }
  /** The parts that the records standing there name: another session over this store may have written them. */
  async namedParts(domain: string): Promise<readonly string[]> {
    const records = await readBytesMany(this.#store, ['', gapPrefix(this.#logId)].flatMap(from => ['fs', 'cb'].map(kind => `${from}${this.#prefix}${kind}/${nameInKey(domain)}`)))
    return records.flatMap((bytes, i) => {
      if (bytes === null) return []
      if (i % 2 === 0) return partsNamed(decodeKernelCbor(bytes) as LogFoldSnapshot)
      const state = readCheckpointBaseRecord(decodeKernelCbor(bytes))?.state
      return state === undefined ? [] : [state.hash]
    })
  }

  // --- What this device read and checked itself, where it shows a signed state ahead of that (own-reading.ts) ---

  /** `domain` as it stands here is where the own reading goes on, unless that is on its way already: a state that others signed takes its place. `from`: where a session starts it, `throughMs`: up to when that state has everything. */
  setAside(domain: string, from: LoadAfter | undefined, throughMs: number, count: number): void {
    // Without the code for it the own reading begins with the log
    this.#write(async () => { await (await import('./own-reading.js').catch(() => null))?.setAside(this.#store, this.#logId, domain, from, throughMs, count) })
  }

  /** `run` in turn with everything else that is written. */
  inTurn(run: (store: BytesStore, logId: string) => Promise<void>): Promise<void> { return this.#run(() => run(this.#store, this.#logId)) }

  /** A vote on `domain`, among the domain's rows: what follows a state brings the votes after it along. */
  putVote(domain: string, vote: KeptEntry): void { this.#putAt(this.#at(domain, vote.at, `v/${vote.copy}`), vote) }
  deleteVote(domain: string, { at, copy }: Pick<StoredLogEntry, 'at' | 'copy'>): void { this.#delAt(this.#at(domain, at, `v/${copy}`)) }

  putCertificate(c: StoredCertificate): void {
    this.#putAt(this.#high(c.certificate.domain, c.certificate.batch.height, `qc/${c.digest}`), c)
  }

  putSettledBatch(domain: string, batch: SettledBatch): void {
    this.#putAt(this.#high(domain, batch.height, 'sb'), batch)
  }

  /** The batches of `domain` from `height` on settled here no more, and `entries` with them. */
  putGivenUp(domain: string, heights: readonly number[], entries: readonly GivenUp[]): void {
    this.#write(() => writeBytesMany(this.#store, entries.map(e => ({ key: `${this.#prefix}gu/${nameInKey(domain)}/${e.factId}`, value: encodeKernelCbor(e) }))))
    for (const height of heights) this.#del(`sb/${nameInKey(domain)}/${pad(height)}`)
  }

  /** The device's person has seen them. */
  dropGivenUp(domain: string, factId: string): void { this.#del(`gu/${nameInKey(domain)}/${factId}`) }

  putContactTime(time: ContactTime): void { this.#put('ct', time) }

  putVoidEntry(domain: string, entryId: string): void {
    this.#put(`ve/${nameInKey(domain)}/${entryId}`, true)
  }

  /** The service holds the interpreter that the genesis names (`LogSession.carryInterpreter`), or may lack it again. */
  putInterpreterThere(there: boolean): void { if (there) this.#put('ip', true); else this.#del('ip') }

  /** The service holds this build's heavy builtins (`LogSession.carryBuiltins`), or may lack them again. */
  putBuiltinsThere(there: boolean): void { if (there) this.#put('bt', true); else this.#del('bt') }

  putAddedToRestored(added: AddedToRestored): void { this.#put('ar', added) }

  putServiceCursor(domain: string, cursor: ServiceCursor): void {
    this.#put(`sc/${nameInKey(domain)}`, cursor)
  }

  /**
   * Add to the outbox, keyed by the entry: several sessions over one store (a browser profile's
   * tabs) each add their own without colliding. `seq` orders the outbox (time-based, increasing).
   */
  putAuthored(items: readonly AuthoredItem[], origin: number | null): number[] {
    const seqs: number[] = []
    const entries = items.flatMap(item => {
      const seq = this.#nextSeq()
      seqs.push(seq)
      return this.#authoredRows(item, seq, origin)
    })
    this.#write(() => writeBytesMany(this.#store, entries))
    return seqs
  }

  #nextSeq(): number {
    return this.#outboxSeq = Math.max(this.#outboxSeq + 1, Date.now() * 1000)
  }

  #authoredRows({ domain, entry, row, writer }: AuthoredItem, seq: number, origin: number | null): BytesStoreEntry[] {
    const { unsent: _, ...kept } = row, { id } = entry, t = entry.head.at!
    return [
      { key: this.#at(domain, t, `e/${id}/${row.copy}`), value: encodeKernelCbor(kept) },
      { key: this.#prefix + `o/${id}`, value: encodeKernelCbor({ domain, factId: id, seq, row, ...(writer !== undefined ? { writer } : {}) } satisfies StoredOutboxItem) },
      ...(commandTopics(entry).length > 0 ? [{ key: this.#at(domain, t, `origin/${id}`), value: encodeKernelCbor(origin) }] : []),
      { key: this.#requestKey(entry.request!.id), value: encodeKernelCbor([domain, id, t]) },
    ]
  }

  /** A write that waits was sealed again: its new copy goes out. Its mark stays as it stands here, since another tab may have handed it out. */
  async putSealedAgain({ domain, entry, row }: AuthoredItem): Promise<void> {
    await this.#alone(async () => {
      const key = this.#prefix + `o/${entry.id}`, stored = await this.#store.get(key), { unsent: _, ...kept } = row
      if (stored === null) return { put: [], answer: undefined }
      const item = decodeKernelCbor(stored) as StoredOutboxItem, unsent = item.row.unsent === true ? { unsent: true as const } : {}
      return { put: [
        { key, value: encodeKernelCbor({ ...item, row: { ...kept, ...unsent } } satisfies StoredOutboxItem) },
        { key: this.#at(domain, entry.head.at!, `e/${entry.id}/${row.copy}`), value: encodeKernelCbor(kept) },
      ], answer: undefined }
    })
  }

  /**
   * `change` alone among all sessions over this store (a profile's tabs) that hand out or move
   * unsent writes: each such change counts one number up, and one made on an old count is made again.
   * A move another session left unfinished is finished first.
   */
  #alone<T>(change: () => Promise<{ readonly put: readonly BytesStoreEntry[]; readonly answer: T }>): Promise<T> {
    const store = this.#store, key = this.#prefix + 'og'
    return this.#run(async () => {
      for (;;) {
        await this.#finishMove()
        const before = await store.get(key)
        const { put, answer } = await change()
        if (put.length === 0) return answer
        const count = { key, value: encodeKernelCbor((before === null ? 0 : decodeKernelCbor(before) as number) + 1) }
        if (store.conditionalBatch === undefined) await writeBytesMany(store, [...put, count])
        else if (!await store.conditionalBatch({ key, expected: before }, [...put, count])) continue
        await this.#finishMove()
        return answer
      }
    })
  }

  /** `factIds` are about to be given to a link or the service: take their `unsent` marks off first. Answers those moved away meanwhile, which must not go. */
  async handOut(factIds: readonly string[]): Promise<ReadonlySet<string>> {
    const moved = new Set<string>()
    for (let at = 0; at < factIds.length; at += HAND_OUT_ROWS) {
      const ids = factIds.slice(at, at + HAND_OUT_ROWS)
      for (const id of await this.#alone(async () => {
        const put: BytesStoreEntry[] = [], gone: string[] = []
        const keys = ids.map(id => this.#prefix + `o/${id}`)
        const rows = await readBytesMany(this.#store, keys)
        const missing: string[] = []
        for (let i = 0; i < ids.length; i++) {
          const id = ids[i]!, row = rows[i] ?? null
          if (row === null) { missing.push(id); continue }
          const item = decodeKernelCbor(row) as StoredOutboxItem, { unsent, ...rest } = item.row
          if (unsent) put.push({ key: keys[i]!, value: encodeKernelCbor({ ...item, row: rest }) })
        }
        if (missing.length > 0) {
          const refusals = await readBytesMany(this.#store, missing.map(id => this.#prefix + `q/${id}`))
          for (let i = 0; i < missing.length; i++) {
            const refusal = refusals[i] ?? null
            if (refusal !== null && (decodeKernelCbor(refusal) as StoredRefusal).movedTo !== undefined) gone.push(missing[i]!)
          }
        }
        return { put, answer: gone }
      })) moved.add(id)
    }
    return moved
  }

  /**
   * Change what is kept beside an entry made here, alone among the sessions over this store. `change` answers null where that
   * isn't for this session to do any more: a sibling tab wrote it again, say. `to`: the entry that takes its place, kept in the same step. Whether it was done.
   */
  noteMade({ row, entry }: MadeEntry, change: (kept: KeptEntry) => KeptEntry | null, to?: MadeEntry): Promise<boolean> {
    const keyOf = ({ row, entry }: MadeEntry): string => this.#at(row.domain, entry.head.at!, `e/${entry.id}/${row.copy}`)
    return this.#alone(async () => {
      const kept = await this.#store.get(keyOf({ row, entry })), next = kept === null ? null : change(decodeKernelCbor(kept) as KeptEntry)
      if (next === null) return { put: [], answer: false }
      return { put: [{ key: keyOf({ row, entry }), value: encodeKernelCbor(next) }, ...to === undefined ? [] : [{ key: keyOf(to), value: encodeKernelCbor(to.row) }]], answer: true }
    })
  }

  async #movedTo(factId: string): Promise<boolean> {
    const row = await this.#store.get(this.#prefix + `q/${factId}`)
    return row !== null && (decodeKernelCbor(row) as StoredRefusal).movedTo !== undefined
  }

  /**
   * Put writes of this device in the place of old ones, however many, all or none, also through a
   * crash: the whole change is stored apart first, in parts (`mp/`), then in one step the record that
   * names them (`mv`), and whoever opens the store next finishes it. Answers the
   * new rows' `seq`s and the old entries forgotten (nobody was given them), or null, with nothing
   * changed: one was handed out meanwhile, or another session moved it.
   */
  moveAuthored(moves: readonly OwnMove[]): Promise<{ readonly seqs: readonly number[]; readonly forgotten: ReadonlySet<string> } | null> {
    let made: string[] = []
    return this.#alone(async () => {
      // Another session was faster: these are of the attempt before
      if (made.length > 0) await deleteBytesMany(this.#store, made.map(k => this.#prefix + k))
      made = []
      const forgotten = new Set<string>(), seqs: number[] = []
      const waiting = async (id: string) => {
        const row = await this.#store.get(this.#prefix + `o/${id}`)
        return row === null ? null : decodeKernelCbor(row) as StoredOutboxItem
      }
      const put: { key: string; value: Uint8Array }[] = [], drop: string[] = []
      for (const { domain, from, ...move } of moves) {
        const own = await waiting(from.id), unsent = own?.row.unsent === true
        if (await this.#movedTo(from.id) || (move.onlyUnsent && !unsent)) return { put: [], answer: null }
        drop.push(this.#prefix + `o/${from.id}`)
        for (const id of [...unsent ? [from.id] : [], ...move.serving]) {
          const item = id === from.id ? own : await waiting(id)
          if (item?.row.unsent !== true) continue
          forgotten.add(id)
          // What serves a write has its time
          for (const rest of [`e/${id}/${item.row.copy}`, `origin/${id}`]) drop.push(this.#at(domain, from.head.at!, rest))
          drop.push(this.#prefix + `o/${id}`)
        }
        for (const item of move.to) {
          const seq = this.#nextSeq()
          seqs.push(seq)
          put.push(...this.#authoredRows(item, seq, move.origin))
        }
        const record: StoredRefusal = { domain, factId: from.id, row: move.row, code: move.code, reason: move.reason, movedTo: move.to.map(i => i.entry.id) }
        put.push({ key: this.#prefix + `q/${from.id}`, value: encodeKernelCbor(record) })
      }
      const id = `${pad(Date.now())}-${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))}`
      const parts = moveParts([...put.map((e): RowChange => [e.key, e.value]), ...[...new Set(drop)].map((k): RowChange => [k, null])])
      for (const [i, changes] of parts.entries()) {
        made.push(`mp/${id}/${i}`)
        await this.#store.put(this.#prefix + made.at(-1)!, encodeKernelCbor({ changes }))
      }
      return { put: [{ key: this.#prefix + 'mv', value: encodeKernelCbor({ id, parts: parts.length }) }], answer: { seqs, forgotten } }
    })
  }

  /**
   * Carry out what is left of a stored move (`moveAuthored`), and forget it: each part goes with its
   * changes. Several sessions may do so at once: a part is written only while the move is still
   * stored, so none lands on what became of the new rows after it.
   */
  async #finishMove(): Promise<void> {
    const store = this.#store, key = this.#prefix + 'mv'
    const move = await store.get(key)
    if (move === null) return
    const { id, parts } = decodeKernelCbor(move) as { readonly id: string; readonly parts: number }
    for (let i = 0; i <= parts; i++) {
      const partKey = i === parts ? key : this.#prefix + `mp/${id}/${i}`
      const part = i === parts ? null : await store.get(partKey)
      if (part === null && i < parts) continue
      const changes = part === null ? [] : (decodeKernelCbor(part) as { readonly changes: readonly RowChange[] }).changes.map(([k, value]) => ({ key: k, value }))
      if (store.conditionalBatch !== undefined) {
        if (!await store.conditionalBatch({ key, expected: move }, [...changes, { key: partKey, value: null }])) return
        continue
      }
      await writeBytesMany(store, changes.flatMap(({ key: k, value }) => value === null ? [] : [{ key: k, value }]))
      await deleteBytesMany(store, [...changes.flatMap(({ key: k, value }) => value === null ? [k] : []), partKey])
    }
  }

  #requestKey(requestId: string): string { return `lc/${this.#logId}/${nameInKey(requestId)}` }

  /** This device's newest entry for a request, however long ago it wrote it. */
  async ownEntryFor(requestId: string): Promise<{ readonly domain: string; readonly entry: LogEntry } | null> {
    await this.#chain
    const place = await this.#store.get(this.#requestKey(requestId))
    if (place === null) return null
    const [domain, id, t] = decodeKernelCbor(place) as readonly [string, string, number]
    for await (const { value } of this.#store.iteratePrefix!(this.#at(domain, t, `e/${id}/`))) return { domain, entry: keptEntry(decodeKernelCbor(value) as KeptEntry)! }
    return null
  }

  /** Record why a write doesn't count. */
  putRefusal(item: StoredRefusal): void {
    this.#put(`q/${item.factId}`, item)
  }

  /** Keep a claim this device disproved by running it (`DerivationOverturn.disproof`). */
  putDisproof(record: StoredDisproof): void {
    this.#put(`dc/${nameInKey(record.disproof)}`, record)
  }

  deleteOutbox(factId: string): void {
    this.#del(`o/${factId}`)
  }

  putGroupKey(group: string, epoch: string, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    this.#put(`k/${nameInKey(group)}/${epoch}`, { group, epoch, key, ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}) })
  }

  /** This person's two secrets for the log (`SeatSecrets`). */
  putSeatSecret(held: HeldSeatSecret): void {
    this.#put(`ss/${held.digestHex}`, held)
  }

  deleteSeatSecret(digestHex: string): void {
    this.#del(`ss/${digestHex}`)
  }

  /** The key behind an id (`LogKeys`). */
  putKey(id: PrincipalId, key: WholeKey): void {
    this.#put(`id/${id}`, key)
  }

  /** A build this device made (`buildKey` to the stored program). */
  putBuild(key: string, programRef: string): void {
    this.#put(`b/${key}`, programRef)
  }

  /** The rows of `domain`'s log, those after a place in it if one is given. */
  async domainRows(domain: string, after?: LoadAfter): Promise<LoadedDomain> {
    const entries: KeptEntry[] = [], votes: KeptEntry[] = [], origins = new Map<string, number | null>()
    const certificates: StoredCertificate[] = [], batches: SettledBatch[] = []
    const prefix = this.#logPrefix(domain)
    const read = async (kind: 't' | 'h', last: number | undefined) => {
      // '~' sorts after whatever stands at one time
      for await (const e of this.#store.iteratePrefix!(prefix + kind, last === undefined ? {} : { after: `${prefix}${kind}${pad(last)}/~` })) {
        // A store may give those before it too
        if (last !== undefined && placeOf(e.key, prefix) <= last) continue
        const [, of, id] = e.key.slice(prefix.length).split('/') as [string, string, string | undefined]
        const value = decodeKernelCbor(e.value)
        if (of === 'e') entries.push(value as KeptEntry)
        else if (of === 'v') votes.push(value as KeptEntry)
        else if (of === 'origin') { if (value === null || Number.isSafeInteger(value)) origins.set(id!, value as number | null) }
        else if (of === 'qc') certificates.push(value as StoredCertificate)
        else if (of === 'sb') batches.push(value as SettledBatch)
      }
    }
    const earlier = async () => { for (const vote of await readBytesMany(this.#store, (after?.before ?? []).map(([t, copy]) => this.#at(domain, t, `v/${copy}`)))) if (vote != null) votes.push(decodeKernelCbor(vote) as KeptEntry) }
    await Promise.all([read('t', after?.throughMs), read('h', after?.height), earlier()])
    return { entries, votes, origins, certificates, batches }
  }

  /**
   * What the store holds of `domain` dated after `afterMs` through `throughMs`, as others take it: entries by the id their
   * readers know, and votes. Nothing is opened.
   */
  async earlierRows(domain: string, afterMs: number, throughMs: number): Promise<EarlierRows> {
    await this.#chain
    const entries: EarlierRows['entries'][number][] = [], votes: StoredLogEntry[] = []
    const prefix = this.#logPrefix(domain)
    for await (const { key, value } of this.#store.iteratePrefix!(prefix + 't', afterMs < 0 ? {} : { after: `${prefix}t${pad(afterMs)}/~` })) {
      const t = placeOf(key, prefix)
      if (t <= afterMs) continue
      if (t > throughMs) break
      const [, of, id] = key.slice(prefix.length).split('/') as [string, string, string]
      if (of === 'e') entries.push({ id, t, row: decodeKernelCbor(value) as KeptEntry })
      else if (of === 'v') { const vote = decodeKernelCbor(value) as KeptEntry; if (vote.unchecked !== true) votes.push(vote) }
    }
    return { entries, votes }
  }

  /**
   * What a session goes on from. `after`: where it stands in a domain already; without it, a domain
   * is read from the state this device starts it from.
   */
  async load(after?: (domain: string) => LoadAfter | undefined): Promise<LoadedSessionState | null> {
    await this.flush()
    if (!this.#closed) await this.#run(() => this.#finishMove())
    const stored = await this.#store.get(this.#prefix + 'g')
    if (stored === null) return null
    // Before anything else is read: the rest of another build's store may not even decode here
    const { genesis } = ofThisBuild(decodeKernelCbor(stored) as StoredGenesis)!
    const voidEntries = new Map<string, string[]>()
    const givenUp: GivenUp[] = []
    let contactTime: ContactTime | null = null
    const checkpointBases = new Map<string, LogCheckpointBase | null>()
    const pastCheckpoints: { domain: string; throughMs: number; base: LogCheckpointBase | null }[] = []
    const foldSnapshots = new Map<string, LogFoldSnapshot>()
    const peerCheckpoints = new Map<string, LogCheckpoint>()
    const setAside = new Map<string, number>()
    const serviceCursors = new Map<string, ServiceCursor>()
    let addedToRestored: AddedToRestored | null = null, begins: readonly GivenEntry[] | null = null, interpreterThere = false, builtinsThere = false
    const outbox: StoredOutboxItem[] = []
    const waiting: KeptEntry[] = []
    const refusals: StoredRefusal[] = []
    const disproofs: StoredDisproof[] = []
    const groupKeys: LoadedSessionState['groupKeys'][number][] = []
    const seatSecrets: HeldSeatSecret[] = []
    const keys: WholeKey[] = []
    const builds = new Map<string, string>()
    const oldParts: string[] = [], partsUntil = pad(Date.now() - MOVE_PARTS_KEPT_MS)
    for await (const e of this.#store.iteratePrefix!(this.#prefix)) {
      const rest = e.key.slice(this.#prefix.length)
      const parts = rest.split('/')
      // Read by whoever opens the run again
      if (parts[0] === 'lr') continue
      if (parts[0] === 'mp') { if (parts[1]! < partsUntil) oldParts.push(e.key); continue }
      const value = decodeKernelCbor(e.value)
      switch (parts[0]) {
        case 'gu': givenUp.push(value as GivenUp); break
        case 'ct': contactTime = value as ContactTime; break
        case 've': {
          const domain = decodeURIComponent(parts[1]!)
          const list = voidEntries.get(domain)
          if (list === undefined) voidEntries.set(domain, [parts[2]!])
          else list.push(parts[2]!)
          break
        }
        case 'cb': checkpointBases.set(decodeURIComponent(parts[1]!), readCheckpointBaseRecord(value)); break
        case 'po': peerCheckpoints.set(decodeURIComponent(parts[1]!), value as LogCheckpoint); break
        case 'pc': pastCheckpoints.push({ domain: decodeURIComponent(parts[1]!), throughMs: Number(parts[2]), base: readCheckpointBaseRecord(value) }); break
        case 'dn': this.#later.add(decodeURIComponent(parts[1]!)); break
        case 'gp': setAside.set(decodeURIComponent(parts[1]!), value as number); break
        case 'fs': foldSnapshots.set(decodeURIComponent(parts[1]!), value as LogFoldSnapshot); break
        case 'bg': begins = value as readonly GivenEntry[]; break
        case 'ip': interpreterThere = true; break
        case 'bt': builtinsThere = true; break
        case 'ar': addedToRestored = value as AddedToRestored; break
        case 'sc': serviceCursors.set(decodeURIComponent(parts[1]!), value as ServiceCursor); break
        case 'w': waiting.push(value as KeptEntry); break
        case 'o': outbox.push(value as StoredOutboxItem); break
        case 'q': refusals.push(value as StoredRefusal); break
        case 'dc':
          disproofs.push(value as StoredDisproof)
          break
        case 'k':
          groupKeys.push(value as LoadedSessionState['groupKeys'][number])
          break
        case 'ss':
          seatSecrets.push(value as HeldSeatSecret)
          break
        case 'id':
          keys.push(value as WholeKey)
          break
        case 'b':
          if (typeof value === 'string' && /^[0-9a-f]{64}$/u.test(parts[1] ?? '') && /^cas:sha256-[0-9a-f]{64}$/u.test(value)) builds.set(parts[1]!, value)
          break
        default:
          break
      }
    }
    if (oldParts.length > 0 && !this.#closed) await this.#run(() => deleteBytesMany(this.#store, oldParts))
    outbox.sort((a, b) => a.seq - b.seq)
    this.#outboxSeq = Math.max(this.#outboxSeq, outbox.at(-1)?.seq ?? 0)
    const names = [...domainsOf(genesis).all.map(d => d.domain), ...this.#later]
    const ownBases = new Map(names.flatMap(domain => { const own = ownBaseOn(foldSnapshots.get(domain), this.#logId, domain, checkpointBases.get(domain)); return own === null ? [] : [[domain, own] as const] }))
    const from = after ?? ((domain: string) => {
      // The authority's history before its base is read along: it answers for the past
      if (domain === AUTHORITY_DOMAIN) return undefined
      const own = ownBases.get(domain), base = own ?? checkpointBases.get(domain)
      return base == null ? undefined : loadAfter(base)
    })
    const domains = new Map(await Promise.all(names.map(async domain => [domain, await this.domainRows(domain, from(domain))] as const)))
    return { domains, keys, voidEntries, givenUp, contactTime, checkpointBases, ownBases, pastCheckpoints, peerCheckpoints, foldSnapshots, setAside, serviceCursors, addedToRestored, interpreterThere, builtinsThere, genesis, begins, waiting, outbox, refusals, disproofs, groupKeys, seatSecrets, builds }
  }
}

/** Where the log goes on after a base. */
export const loadAfter = ({ throughMs, height, before }: Pick<LogCheckpointBase, 'throughMs' | 'height' | 'before'>): LoadAfter => ({ throughMs, before, ...(height === undefined ? {} : { height }) })
