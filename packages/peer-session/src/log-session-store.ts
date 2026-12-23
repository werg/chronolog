import { type CheckpointBaseRecord, type LogCheckpointBase, readCheckpointBaseRecord } from './log-session-checkpoint-format.js'
import { FoldPages } from './log-fold-pages.js'
import type { FoldSnapshotPart, FoldWrite, LogFoldSnapshot } from './log-session-fold-snapshot.js'
import type { LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import type { AnchorStatement } from './log-anchors.js'
import type { SequenceCertificate } from './settled-sequence.js'
import type { SettledBatch } from './sequence-runtime.js'
/** Durable device state: genesis, entries as received and bodies, anchor statements, checkpoints, service cursors, unsent facts and private keys. */
import type { EncryptedFactEnvelope, SignedFact, TopicPage } from '@chronolog/kernel'
import { decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact } from '@chronolog/kernel'
import { writeBytesMany, type BytesStore } from '@chronolog/records'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'

const seg = (s: string): string => encodeURIComponent(s)
const pad = (n: number): string => String(n).padStart(15, '0')
/** A short key part distinguishing two statements at one place of a chain (an equivocation keeps both). */
const bytesKey = (b: Uint8Array): string => Array.from(b.subarray(0, 8), x => x.toString(16).padStart(2, '0')).join('')
export interface StoredOutboxItem {
  readonly seq: number
  readonly domain: string
  readonly factId: string
  readonly fact: SignedFact
  readonly authoredEpoch?: number
  /** The session that wrote it and sends it while it lives (`OutboxWriters`). */
  readonly writer?: string
  /**
   * The envelope a private write was last sealed in (`putOutboxEnvelope`): sent again as the same
   * bytes after a reopen, so a service that stored it before its answer was lost knows it again.
   * Read back only while it hashes to `envelopeDigest`.
   */
  readonly envelope?: EncryptedFactEnvelope
  readonly envelopeDigest?: string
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
  /** The authority facts behind the authority base `stateRoot`, checked against it when they were kept. */
  readonly authorityHistory: { readonly stateRoot: string; readonly facts: readonly SignedFact[] } | null
  readonly received: readonly StoredLogEntry[]
  readonly anchors: readonly AnchorStatement[]
  /** Certificates of `settled-sequence` domains, and each domain's settled batches (`SessionLanes`). */
  readonly certificates: readonly StoredCertificate[]
  readonly batches: ReadonlyMap<string, readonly SettledBatch[]>
  /** Per `settled-sequence` domain, the entries no replica can read as a fact. */
  readonly voidEntries: ReadonlyMap<string, readonly string[]>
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
  readonly genesis: unknown
  readonly facts: ReadonlyMap<string, ReadonlyMap<string, SignedFact>>
  readonly outbox: readonly StoredOutboxItem[]
  readonly quotaRefusals: readonly StoredQuotaRefusal[]
  /** Original device clock time per locally authored command fact. Null means explicitly dated. */
  readonly origins: ReadonlyMap<string, number | null>
  readonly disproofs: readonly StoredDisproof[]
  readonly groupKeys: readonly { readonly group: string; readonly epoch: number; readonly key: Uint8Array; readonly pseudonymSeed?: Uint8Array }[]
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

  /** Resolve once every write so far is durable; reject with the first failed write. */
  async flush(): Promise<void> {
    await this.#chain
    if (this.#failure !== null) {
      const err = this.#failure
      throw err instanceof Error ? err : new Error('LOG_SESSION_STORE_WRITE_FAILED', { cause: err })
    }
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

  #deviceId: Promise<string> | null = null

  /**
   * This device's own id for the log: 128 random bits made on first use and kept in the store, so
   * every reopen of the store answers the same, another store (another device or browser profile)
   * its own, and two logs on one device ids no service can link.
   */
  deviceId(): Promise<string> {
    return this.#deviceId ??= (async () => {
      await this.flush()
      const held = await this.#store.get(this.#prefix + 'd')
      const id = held === null ? null : decodeKernelCbor(held)
      if (typeof id === 'string' && /^[0-9a-f]{32}$/u.test(id)) return id
      const made = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('')
      this.#put('d', made)
      await this.flush()
      return made
    })()
  }

  putGenesis(genesis: unknown): void {
    this.#put('g', genesis)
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
  /** The authority facts behind the authority base `stateRoot` (`LogAuthorityView.takeHistory`), checked against it. */
  putAuthorityHistory(stateRoot: string, facts: readonly SignedFact[]): void { this.#put('ah', { stateRoot, facts: facts.map(f => encodeSignedFact(f)) }) }
  dropAuthorityHistory(): void { this.#del('ah') }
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
    const entries = items.flatMap(({ domain, factId, fact, authoredEpoch, writer }) => {
      const seq = (this.#outboxSeq = Math.max(this.#outboxSeq + 1, Date.now() * 1000))
      seqs.push(seq)
      const signed = encodeSignedFact(fact)
      const item = { domain, factId, fact: signed, seq, ...(authoredEpoch !== undefined ? { authoredEpoch } : {}), ...(writer !== undefined ? { writer } : {}) }
      return [
        { key: this.#prefix + `f/${seg(domain)}/${factId}`, value: encodeKernelCbor(signed) },
        { key: this.#prefix + `o/${factId}`, value: encodeKernelCbor(item) },
        ...(fact.parts.some(p => p.kind === 'command') ? [{ key: this.#prefix + `origin/${factId}`, value: encodeKernelCbor(origin) }] : []),
      ]
    })
    this.#write(() => writeBytesMany(this.#store, entries))
    return seqs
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
  putOutboxEnvelope(item: { readonly domain: string; readonly factId: string; readonly fact: SignedFact; readonly seq: number; readonly authoredEpoch?: number; readonly writer?: string }, envelope: EncryptedFactEnvelope): void {
    this.#put(`o/${item.factId}`, {
      domain: item.domain, factId: item.factId, fact: encodeSignedFact(item.fact), seq: item.seq,
      ...(item.authoredEpoch !== undefined ? { authoredEpoch: item.authoredEpoch } : {}),
      ...(item.writer !== undefined ? { writer: item.writer } : {}),
      envelope, envelopeDigest: outboxEnvelopeDigest(envelope),
    })
  }

  putGroupKey(group: string, epoch: number, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    this.#put(`k/${seg(group)}/${pad(epoch)}`, { group, epoch, key, ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}) })
  }

  deleteGroupKey(group: string, epoch: number): void {
    this.#del(`k/${seg(group)}/${pad(epoch)}`)
  }

  /** A build this device made (`buildKey` to the stored program). */
  putBuild(key: string, programRef: string): void {
    this.#put(`b/${key}`, programRef)
  }

  async load(): Promise<LoadedSessionState | null> {
    await this.flush()
    const genesisBytes = await this.#store.get(this.#prefix + 'g')
    if (genesisBytes === null) return null
    const facts = new Map<string, Map<string, SignedFact>>()
    const received: StoredLogEntry[] = []
    const anchors: AnchorStatement[] = []
    const certificates: StoredCertificate[] = []
    const batches = new Map<string, SettledBatch[]>()
    const voidEntries = new Map<string, string[]>()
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
    const builds = new Map<string, string>()
    let authorityHistory: LoadedSessionState['authorityHistory'] = null
    for await (const e of this.#store.iteratePrefix!(this.#prefix)) {
      const rest = e.key.slice(this.#prefix.length)
      const value = decodeKernelCbor(e.value)
      const parts = rest.split('/')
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
        case 've': {
          const domain = decodeURIComponent(parts[1]!)
          const list = voidEntries.get(domain)
          if (list === undefined) voidEntries.set(domain, [parts[2]!])
          else list.push(parts[2]!)
          break
        }
        case 'ah': {
          const { stateRoot, facts: kept } = value as { stateRoot: string; facts: readonly Uint8Array[] }
          authorityHistory = { stateRoot, facts: kept.map(f => decodeSignedFact(f)) }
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
        case 'b':
          if (typeof value === 'string' && /^[0-9a-f]{64}$/u.test(parts[1] ?? '') && /^cas:sha256-[0-9a-f]{64}$/u.test(value)) builds.set(parts[1]!, value)
          break
        default:
          break
      }
    }
    outbox.sort((a, b) => a.seq - b.seq)
    this.#outboxSeq = Math.max(this.#outboxSeq, outbox.at(-1)?.seq ?? 0)
    return {
      authorityHistory, received, anchors, certificates, batches, voidEntries, checkpointBases, pastCheckpoints, peerCheckpoints, foldSnapshots, serviceCursors,
      genesis: decodeKernelCbor(genesisBytes),
      facts,
      outbox,
      quotaRefusals,
      origins,
      disproofs,
      groupKeys,
      builds,
    }
  }
}
