import { type CheckpointBaseRecord, type LogCheckpointBase, readCheckpointBaseRecord } from './log-session-checkpoint-format.js'
import { FoldPages } from './log-fold-pages.js'
import type { FoldSnapshotPart, FoldWrite, LogFoldSnapshot } from './log-session-fold-snapshot.js'
import { ofThisBuild, type StoredGenesis } from './log-session-storage.js'
import type { DomainLogGenesis, LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import type { HeldSeatSecret } from './seat-secrets.js'
import type { AnchorStatement } from './log-anchors.js'
import type { SequenceCertificate } from './settled-sequence.js'
import type { ContactTime, GivenUp } from './contact-clock.js'
import type { SettledBatch } from './sequence-runtime.js'
/** Durable device state: genesis, entries as received and bodies, anchor statements, checkpoints, service cursors, unsent facts and private keys. */
import type { EncryptedFactEnvelope, SignedFact, TopicPage } from '@chronolog/kernel'
import { decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact } from '@chronolog/kernel'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, deleteBytesMany, writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'

const seg = (s: string): string => encodeURIComponent(s)
const pad = (n: number): string => String(n).padStart(15, '0')
/** A short key part distinguishing two statements at one place of a chain (an equivocation keeps both). */
const bytesKey = (b: Uint8Array): string => Array.from(b.subarray(0, 8), x => x.toString(16).padStart(2, '0')).join('')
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
export interface StoredOutboxItem {
  readonly seq: number
  readonly domain: string
  readonly factId: string
  readonly fact: SignedFact
  readonly authoredEpoch?: number
  /**
   * The envelope a private write was last sealed in (`putOutboxEnvelope`): sent again as the same
   * bytes after a reopen, so a service that stored it before its answer was lost knows it again.
   * Read back only while it hashes to `envelopeDigest`.
   */
  readonly envelope?: EncryptedFactEnvelope
  readonly envelopeDigest?: string
  /**
   * No link and no service was ever given it, so it can still be written again at another time.
   * Taken off, durably, before it first goes anywhere (`handOut`). Without the mark somebody may hold it.
   */
  readonly unsent?: true
}

/** A write of this device written again as `to` (`moveAuthored`). */
export interface OwnMove {
  readonly domain: string
  readonly from: string
  readonly fact: SignedFact
  /** Only while nobody was given it: the signers have not refused it. */
  readonly onlyUnsent: boolean
  /** Facts that serve `from` alone (its previews, its claims): dropped with it while unsent. */
  readonly serving: readonly string[]
  readonly to: readonly Omit<StoredOutboxItem, 'seq'>[]
  readonly origin: number | null
  readonly code: string
  readonly reason: string
}

/** The digest a stored outbox envelope is read back against (`StoredOutboxItem.envelopeDigest`). */
export function outboxEnvelopeDigest(envelope: EncryptedFactEnvelope): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(envelope)))
}

/**
 * A write of this device the service refused as past the guest limits (`quota`): kept until the
 * session signed it again in a later window (`requeued`), and after, so the write's operation still
 * finds the fact that replaced it.
 */
export interface StoredQuotaRefusal {
  readonly domain: string
  readonly factId: string
  readonly fact: SignedFact
  readonly requeued: boolean
  /** Another refusal than the guest limits', kept because a later checkpoint took the fact's place (`LogSession.settleOwnWrites`). */
  readonly code?: string
  readonly reason?: string
  /** The facts it was written again as (`LogSessionStore.moveAuthored`). */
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
export interface ServiceCursor { readonly entries: string; readonly anchors: string }
export interface LoadedSessionState {
  readonly received: readonly StoredLogEntry[]
  readonly anchors: readonly AnchorStatement[]
  /** Certificates of `settled-sequence` domains, and each domain's settled batches (`SessionLanes`). */
  readonly certificates: readonly StoredCertificate[]
  readonly batches: ReadonlyMap<string, readonly SettledBatch[]>
  /** Per `settled-sequence` domain, the entries no replica can read as a fact. */
  readonly voidEntries: ReadonlyMap<string, readonly string[]>
  readonly givenUp: readonly GivenUp[]
  readonly contactTime: ContactTime | null
  /** `null`: a stored base whose header no longer hashes to its root, or of another record format. */
  readonly checkpointBases: ReadonlyMap<string, LogCheckpointBase | null>
  /**
   * The checkpoint this device offers linked peers, by domain (`LogSession.peerCheckpoint`): its
   * claim and where its bundle is. Not trusted on reading back: a peer it is sent to checks it.
   */
  readonly peerCheckpoints: ReadonlyMap<string, LogCheckpoint>
  /** Published checkpoints kept as starting points for reads of the past (unreadable ones as null). */
  readonly pastCheckpoints: readonly { readonly domain: string; readonly throughMs: number; readonly base: LogCheckpointBase | null }[]
  /** This device's own folds, by domain (`log-session-fold-snapshot.ts`). */
  readonly foldSnapshots: ReadonlyMap<string, LogFoldSnapshot>
  readonly serviceCursors: ReadonlyMap<string, ServiceCursor>
  readonly genesis: DomainLogGenesis
  readonly facts: ReadonlyMap<string, ReadonlyMap<string, SignedFact>>
  readonly outbox: readonly StoredOutboxItem[]
  readonly quotaRefusals: readonly StoredQuotaRefusal[]
  /** Original device clock time per locally authored command fact. Null means explicitly dated. */
  readonly origins: ReadonlyMap<string, number | null>
  readonly disproofs: readonly StoredDisproof[]
  readonly groupKeys: readonly { readonly group: string; readonly epoch: number; readonly key: Uint8Array; readonly pseudonymSeed?: Uint8Array }[]
  readonly seatSecrets: readonly HeldSeatSecret[]
  /** Builds this device made: build key (`buildKey`) to stored program. */
  readonly builds: ReadonlyMap<string, string>
}

export class LogSessionStore {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #logId: string
  readonly #pages = new Map<string, FoldPages>()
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
   * a prefix of what the session wrote (a cursor never lands past a fact that was not stored).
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

  #put(key: string, value: unknown, prefix = this.#prefix): void {
    const bytes = encodeKernelCbor(value)
    this.#write(() => this.#store.put(prefix + key, bytes))
  }

  #del(key: string): void {
    const store = this.#store
    if (store.delete === undefined) return
    this.#write(() => store.delete!(this.#prefix + key))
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

  /** Kept once: a store that has one keeps it, with the number of the build that wrote it, for `load` to judge. */
  putGenesis(genesis: DomainLogGenesis): void {
    const key = this.#prefix + 'g'
    this.#write(async () => {
      if (await this.#store.get(key) === null) await this.#store.put(key, encodeKernelCbor({ protocol: CHRONOLOG_PROTOCOL, genesis } satisfies StoredGenesis))
    })
  }

  putFact(domain: string, factId: string, fact: SignedFact): void {
    // Facts keep their exact signed encoding
    this.#put(`f/${seg(domain)}/${factId}`, encodeSignedFact(fact))
  }

  /** Forget a fact (one the service refused for good). */
  deleteFact(domain: string, factId: string): void {
    this.#del(`f/${seg(domain)}/${factId}`)
  }

  putCheckpointBase(domain: string, record: CheckpointBaseRecord): void { this.#put(`cb/${seg(domain)}`, record) }
  dropCheckpointBase(domain: string): void { this.#del(`sc/${seg(domain)}`); this.#del(`cb/${seg(domain)}`) }
  /** A published checkpoint kept as a starting point for reads of the past. */
  putPastCheckpoint(domain: string, throughMs: number, record: CheckpointBaseRecord): void { this.#put(`pc/${seg(domain)}/${throughMs}`, record) }
  dropPastCheckpoint(domain: string, throughMs: number): void { this.#del(`pc/${seg(domain)}/${throughMs}`) }

  /** The checkpoint this device offers peers for `domain`, replacing the one before. */
  putPeerCheckpoint(domain: string, checkpoint: LogCheckpoint): void { this.#put(`po/${seg(domain)}`, checkpoint) }

  #foldPages(domain: string): FoldPages {
    let pages = this.#pages.get(domain)
    if (!pages) this.#pages.set(domain, pages = new FoldPages(this.#logId, domain))
    return pages
  }

  putFoldSnapshot(domain: string, snapshot: LogFoldSnapshot<FoldWrite>): void {
    const publish = this.#foldPages(domain).stage(snapshot)
    this.#write(() => publish(this.#store, this.#prefix + `fs/${seg(domain)}`))
  }

  readFoldPart(
    domain: string,
    part: FoldSnapshotPart,
    resident?: ReadonlySet<string>,
    externalPage?: (casHash: string, digest: string) => TopicPage,
  ): Promise<FoldWrite | null> {
    return this.#foldPages(domain).read(this.#store, part, resident, externalPage)
  }

  dropFoldSnapshot(domain: string): void {
    this.#del(`fs/${seg(domain)}`)
    const retired = this.#foldPages(domain).drop()
    this.#write(() => this.#foldPages(domain).retire(this.#store, retired))
  }

  /** An entry as received (a private domain's envelope, an authority fact), keyed by its id. */
  putReceived(entry: StoredLogEntry): void {
    this.#put(`r/${seg(entry.domain)}/${entry.factId}`, entry)
  }

  putAnchor(statement: AnchorStatement): void {
    this.#put(`a/${seg(statement.domain)}/${statement.signer.slice(0, 64)}/${pad(statement.seq)}-${bytesKey(statement.signature)}`, statement)
  }

  putCertificate(c: StoredCertificate): void {
    this.#put(`qc/${seg(c.certificate.domain)}/${pad(c.certificate.batch.height)}/${c.digest}`, c)
  }

  putSettledBatch(domain: string, batch: SettledBatch): void {
    this.#put(`sb/${seg(domain)}/${pad(batch.height)}`, batch)
  }

  /** The batches of `domain` from `height` on settled here no more, and `entries` with them. */
  putGivenUp(domain: string, heights: readonly number[], entries: readonly GivenUp[]): void {
    this.#write(() => writeBytesMany(this.#store, entries.map(e => ({ key: `${this.#prefix}gu/${seg(domain)}/${e.factId}`, value: encodeKernelCbor(e) }))))
    for (const height of heights) this.#del(`sb/${seg(domain)}/${pad(height)}`)
  }

  /** The device's person has seen them. */
  dropGivenUp(domain: string, factId: string): void { this.#del(`gu/${seg(domain)}/${factId}`) }

  putContactTime(time: ContactTime): void { this.#put('ct', time) }

  putVoidEntry(domain: string, entryId: string): void {
    this.#put(`ve/${seg(domain)}/${entryId}`, true)
  }

  putServiceCursor(domain: string, cursor: ServiceCursor): void {
    this.#put(`sc/${seg(domain)}`, cursor)
  }

  /**
   * Add to the outbox, keyed by the fact: several sessions over one store (a browser profile's
   * tabs) each add their own without colliding. `seq` orders the outbox (time-based, increasing).
   */
  putAuthored(items: readonly Omit<StoredOutboxItem, 'seq'>[], origin: number | null): number[] {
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

  #authoredRows({ domain, factId, fact, authoredEpoch, unsent }: Omit<StoredOutboxItem, 'seq'>, seq: number, origin: number | null): BytesStoreEntry[] {
    const signed = encodeSignedFact(fact)
    const item = { domain, factId, fact: signed, seq, ...(authoredEpoch !== undefined ? { authoredEpoch } : {}), ...(unsent ? { unsent } : {}) }
    return [
      { key: this.#prefix + `f/${seg(domain)}/${factId}`, value: encodeKernelCbor(signed) },
      { key: this.#prefix + `o/${factId}`, value: encodeKernelCbor(item) },
      ...(fact.parts.some(p => p.kind === 'command') ? [{ key: this.#prefix + `origin/${factId}`, value: encodeKernelCbor(origin) }] : []),
    ]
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
        for (const id of ids) {
          const key = this.#prefix + `o/${id}`
          const row = await this.#store.get(key)
          if (row === null) { if (await this.#movedTo(id)) gone.push(id); continue }
          const { unsent, ...rest } = decodeKernelCbor(row) as StoredOutboxItem
          if (unsent) put.push({ key, value: encodeKernelCbor(rest) })
        }
        return { put, answer: gone }
      })) moved.add(id)
    }
    return moved
  }

  async #movedTo(factId: string): Promise<boolean> {
    const row = await this.#store.get(this.#prefix + `q/${factId}`)
    return row !== null && (decodeKernelCbor(row) as StoredQuotaRefusal).movedTo !== undefined
  }

  /**
   * Put writes of this device in the place of old ones, however many, all or none, also through a
   * crash: the whole change is stored apart first, in parts (`mp/`), then in one step the record that
   * names them (`mv`), and whoever opens the store next finishes it. Answers the
   * new rows' `seq`s and the old facts forgotten (nobody was given them), or null, with nothing
   * changed: one was handed out meanwhile, or another session moved it.
   */
  moveAuthored(moves: readonly OwnMove[]): Promise<{ readonly seqs: readonly number[]; readonly forgotten: ReadonlySet<string> } | null> {
    let made: string[] = []
    return this.#alone(async () => {
      // Another session was faster: these are of the attempt before
      if (made.length > 0) await deleteBytesMany(this.#store, made.map(k => this.#prefix + k))
      made = []
      const forgotten = new Set<string>(), seqs: number[] = []
      const isUnsent = async (id: string) => {
        const row = await this.#store.get(this.#prefix + `o/${id}`)
        return row !== null && (decodeKernelCbor(row) as StoredOutboxItem).unsent === true
      }
      const put: { key: string; value: Uint8Array }[] = [], drop: string[] = []
      for (const move of moves) {
        const unsent = await isUnsent(move.from)
        if (await this.#movedTo(move.from) || (move.onlyUnsent && !unsent)) return { put: [], answer: null }
        if (unsent) forgotten.add(move.from)
        for (const id of move.serving) if (await isUnsent(id)) forgotten.add(id)
        drop.push(`o/${move.from}`)
        for (const item of move.to) {
          const seq = this.#nextSeq()
          seqs.push(seq)
          put.push(...this.#authoredRows(item, seq, move.origin))
        }
        const record = { domain: move.domain, factId: move.from, fact: encodeSignedFact(move.fact), requeued: true, code: move.code, reason: move.reason, movedTo: move.to.map(i => i.factId) }
        put.push({ key: this.#prefix + `q/${move.from}`, value: encodeKernelCbor(record) })
      }
      const domain = moves[0]?.domain ?? ''
      for (const id of forgotten) drop.push(`f/${seg(domain)}/${id}`, `o/${id}`, `origin/${id}`)
      const id = `${pad(Date.now())}-${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))}`
      const parts = moveParts([...put.map((e): RowChange => [e.key, e.value]), ...[...new Set(drop)].map((k): RowChange => [this.#prefix + k, null])])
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

  /** Record a quota refusal (written before the refused fact leaves the outbox, so a crash keeps the write). */
  putQuotaRefusal(item: StoredQuotaRefusal): void {
    this.#put(`q/${item.factId}`, { ...item, fact: encodeSignedFact(item.fact) })
  }

  /** Keep a claim this device disproved by running it (`DerivationOverturn.disproof`). */
  putDisproof(record: StoredDisproof): void {
    this.#put(`dc/${seg(record.disproof)}`, record)
  }

  deleteOutbox(factId: string): void {
    this.#del(`o/${factId}`)
  }

  /**
   * Keep the envelope an outbox item was sealed in with it (`StoredOutboxItem.envelope`). The
   * caller puts it only while the item is still in the outbox, so a write that already left it is
   * never put back.
   */
  putOutboxEnvelope(item: { readonly domain: string; readonly factId: string; readonly fact: SignedFact; readonly seq: number; readonly authoredEpoch?: number }, envelope: EncryptedFactEnvelope): void {
    this.#put(`o/${item.factId}`, {
      domain: item.domain, factId: item.factId, fact: encodeSignedFact(item.fact), seq: item.seq,
      ...(item.authoredEpoch !== undefined ? { authoredEpoch: item.authoredEpoch } : {}),
      envelope, envelopeDigest: outboxEnvelopeDigest(envelope),
    })
  }

  putGroupKey(group: string, epoch: number, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    this.#put(`k/${seg(group)}/${pad(epoch)}`, { group, epoch, key, ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}) })
  }

  deleteGroupKey(group: string, epoch: number): void {
    this.#del(`k/${seg(group)}/${pad(epoch)}`)
  }

  /** This person's two secrets for the log (`SeatSecrets`). */
  putSeatSecret(held: HeldSeatSecret): void {
    this.#put(`ss/${held.digestHex}`, held)
  }

  deleteSeatSecret(digestHex: string): void {
    this.#del(`ss/${digestHex}`)
  }

  /** A build this device made (`buildKey` to the stored program). */
  putBuild(key: string, programRef: string): void {
    this.#put(`b/${key}`, programRef)
  }

  async load(): Promise<LoadedSessionState | null> {
    await this.flush()
    if (!this.#closed) await this.#run(() => this.#finishMove())
    const genesisBytes = await this.#store.get(this.#prefix + 'g')
    if (genesisBytes === null) return null
    // Before anything else is read: the rest of another build's store may not even decode here
    const { genesis } = ofThisBuild(decodeKernelCbor(genesisBytes) as StoredGenesis)!
    const facts = new Map<string, Map<string, SignedFact>>()
    const received: StoredLogEntry[] = []
    const anchors: AnchorStatement[] = []
    const certificates: StoredCertificate[] = []
    const batches = new Map<string, SettledBatch[]>()
    const voidEntries = new Map<string, string[]>()
    const givenUp: GivenUp[] = []
    let contactTime: ContactTime | null = null
    const checkpointBases = new Map<string, LogCheckpointBase | null>()
    const pastCheckpoints: { domain: string; throughMs: number; base: LogCheckpointBase | null }[] = []
    const foldSnapshots = new Map<string, LogFoldSnapshot>()
    const peerCheckpoints = new Map<string, LogCheckpoint>()
    const serviceCursors = new Map<string, ServiceCursor>()
    const outbox: StoredOutboxItem[] = []
    const quotaRefusals: StoredQuotaRefusal[] = []
    const origins = new Map<string, number | null>()
    const disproofs: StoredDisproof[] = []
    const groupKeys: LoadedSessionState['groupKeys'][number][] = []
    const seatSecrets: HeldSeatSecret[] = []
    const builds = new Map<string, string>()
    const oldParts: string[] = [], partsUntil = pad(Date.now() - MOVE_PARTS_KEPT_MS)
    for await (const e of this.#store.iteratePrefix!(this.#prefix)) {
      const rest = e.key.slice(this.#prefix.length)
      const parts = rest.split('/')
      if (parts[0] === 'mp') { if (parts[1]! < partsUntil) oldParts.push(e.key); continue }
      const value = decodeKernelCbor(e.value)
      switch (parts[0]) {
        case 'r': received.push(value as StoredLogEntry); break
        case 'a': anchors.push(value as AnchorStatement); break
        case 'qc': certificates.push(value as StoredCertificate); break
        case 'sb': {
          const domain = decodeURIComponent(parts[1]!)
          const list = batches.get(domain)
          if (list === undefined) batches.set(domain, [value as SettledBatch])
          else list.push(value as SettledBatch)
          break
        }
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
        case 'fs': foldSnapshots.set(decodeURIComponent(parts[1]!), value as LogFoldSnapshot); break
        case 'sc': serviceCursors.set(decodeURIComponent(parts[1]!), value as ServiceCursor); break
        case 'f': {
          const domain = decodeURIComponent(parts[1]!)
          let m = facts.get(domain)
          if (m === undefined) facts.set(domain, (m = new Map<string, SignedFact>()))
          m.set(parts[2]!, decodeSignedFact(value as Uint8Array))
          break
        }
        case 'o': {
          const { envelope, envelopeDigest, ...rest } = value as StoredOutboxItem
          // An envelope that no longer hashes to its digest is dropped: the write is sealed again
          const intact = envelope !== undefined && typeof envelopeDigest === 'string' && (() => { try { return outboxEnvelopeDigest(envelope) === envelopeDigest } catch { return false } })()
          outbox.push({ ...rest, fact: decodeSignedFact((value as { fact: Uint8Array }).fact), ...(intact ? { envelope, envelopeDigest } : {}) })
          break
        }
        case 'q':
          quotaRefusals.push({ ...(value as StoredQuotaRefusal), fact: decodeSignedFact((value as { fact: Uint8Array }).fact) })
          break
        case 'origin':
          if (/^[0-9a-f]{64}$/u.test(parts[1] ?? '') && (value === null || (typeof value === 'number' && Number.isSafeInteger(value)))) origins.set(parts[1]!, value)
          break
        case 'dc':
          disproofs.push(value as StoredDisproof)
          break
        case 'k':
          groupKeys.push(value as LoadedSessionState['groupKeys'][number])
          break
        case 'ss':
          seatSecrets.push(value as HeldSeatSecret)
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
    return {
      received, anchors, certificates, batches, voidEntries, givenUp, contactTime, checkpointBases, pastCheckpoints, peerCheckpoints, foldSnapshots, serviceCursors,
      genesis,
      facts,
      outbox,
      quotaRefusals,
      origins,
      disproofs,
      groupKeys,
      seatSecrets,
      builds,
    }
  }
}
