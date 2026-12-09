/**
 * A `LogSession`'s durable local state, so a device authors offline, reloads and goes on without
 * the host: its genesis, every fact it knows (with the statement that settled it, when one did),
 * its cursors, its unsent outbox, the authority facts it folded, the log's takeovers, and the
 * group keys it holds. Writes go through in order; `flush()` resolves once they are durable.
 *
 * Apart from that state (under `lsh/<logId>/`, never read by `load`) it keeps the history it
 * verified: every statement of each domain's chain by height, and each settled entry by position
 * (a public fact as a reference to the fact it already keeps, an envelope whole), so a full
 * replica can give a service that lost the log its exact history (`LogSession.restoreHost`).
 */
import type { CommittedDependencyLinks, DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import { decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import type { AuthorityViewEntry } from './log-authority-view.js'
import type { SequencerTakeover } from './datalog-authority.js'
import type { LogCheckpointBase, StoredLogEntry } from './log-session.js'

/** The authority a session started from instead of the genesis (a checkpoint's, verified when installed). */
export interface StoredAuthorityBase {
  readonly height: number
  readonly epoch: number
  readonly timeMs: number
  /** The registers record in the log service's wire JSON (`encodeLogWire`), which keeps its maps and sets. */
  readonly registers: string
}

const seg = (s: string): string => encodeURIComponent(s)
const pad = (n: number): string => String(n).padStart(15, '0')
/** The key `LoadedSessionState.chainTips` holds the authority domain's tip under. */
const AUTHORITY_CHAIN = 'authority'

/** A stored cursor: a bare position (stores written before chain tips), or a position with its tip. */
function cursorRecord(value: unknown): { readonly position: number; readonly tip: StoredChainTip | null } {
  if (typeof value === 'number') return { position: value, tip: null }
  const v = value as { position: number; tip?: StoredChainTip }
  return { position: v.position, tip: v.tip ?? null }
}

/** What a settled fact needs beyond the fact: where and how it settled. */
export interface StoredSettlement {
  readonly height: number
  readonly position: number
  readonly statementTimeMs: number
  readonly links: CommittedDependencyLinks
}

/** The last statement of a domain's chain a session verified (`LogSession` enforces the chain from it). */
export interface StoredChainTip {
  readonly height: number
  readonly hash: string
  readonly to: number
  readonly statement: DomainSettlementStatement
}

export interface StoredOutboxItem {
  readonly seq: number
  readonly domain: string
  readonly factId: string
  readonly fact: SignedFact
  readonly authoredEpoch?: number
}

export interface LoadedSessionState {
  readonly genesis: unknown
  readonly facts: ReadonlyMap<string, ReadonlyMap<string, SignedFact>>
  readonly settlements: ReadonlyMap<string, ReadonlyMap<string, StoredSettlement>>
  readonly cursors: ReadonlyMap<string, number>
  /** Each domain's verified chain tip, stored with its cursor (the authority's under `authority`). */
  readonly chainTips: ReadonlyMap<string, StoredChainTip>
  readonly authorityCursor: number
  readonly authority: readonly AuthorityViewEntry[]
  readonly takeovers: readonly SequencerTakeover[]
  readonly outbox: readonly StoredOutboxItem[]
  readonly groupKeys: readonly { readonly group: string; readonly epoch: number; readonly key: Uint8Array; readonly pseudonymSeed?: Uint8Array }[]
  /** Domains (`authority` included) whose kept history starts at height 0. */
  readonly historyComplete: ReadonlySet<string>
  /** The authority's starting point when the session booted from a checkpoint. */
  readonly authorityBase: StoredAuthorityBase | null
  /** Each domain's checkpoint, when it booted from one: its fold starts there. */
  readonly domainBases: ReadonlyMap<string, LogCheckpointBase>
}

/** A kept entry: a public fact by reference (its statement height and id), anything else whole. */
type HistoryEntryRecord =
  | { readonly h: number; readonly id: string }
  | { readonly h: number; readonly entry: Omit<StoredLogEntry, 'publicFact'> }

export class LogSessionStore {
  readonly #store: BytesStore
  readonly #prefix: string
  /** The verified history (`putHistoryStatement`, `putHistoryEntry`), apart from the state `load` reads. */
  readonly #history: string
  #chain: Promise<void> = Promise.resolve()
  #failure: unknown = null
  #outboxSeq = 0

  constructor(store: BytesStore, logId: string) {
    if (store.iteratePrefix === undefined) throw new Error('LOG_SESSION_STORE: the store must iterate prefixes')
    this.#store = store
    this.#prefix = `ls/${logId}/`
    this.#history = `lsh/${logId}/`
  }

  /**
   * Writes go in order; after one fails, none of the later ones run, so what is on disk is always
   * a prefix of what the session wrote (a cursor never lands past a fact that was not stored).
   * Every later `flush()` rejects with that first failure: the session reopens from the store.
   */
  #write(op: () => Promise<void>): void {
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

  putSettlement(domain: string, factId: string, settlement: StoredSettlement): void {
    this.#put(`s/${seg(domain)}/${factId}`, settlement)
  }

  /** A domain's cursor, with the chain tip it reached (one record: they never disagree on disk). */
  putCursor(domain: string, position: number, tip?: StoredChainTip | null): void {
    this.#put(`c/${seg(domain)}`, tip === undefined || tip === null ? position : { position, tip })
  }

  putAuthorityCursor(position: number, tip?: StoredChainTip | null): void {
    this.#put('ac', tip === undefined || tip === null ? position : { position, tip })
  }

  putAuthorityEntry(entry: AuthorityViewEntry): void {
    this.#put(`a/${pad(entry.height)}/${entry.factId}`, { ...entry, fact: encodeSignedFact(entry.fact) })
  }

  putAuthorityBase(base: StoredAuthorityBase): void {
    this.#put('ab', base)
  }

  putDomainBase(domain: string, base: LogCheckpointBase): void {
    this.#put(`b/${seg(domain)}`, base)
  }

  /**
   * Forget what this store holds of `domain`'s fold: its checkpoint base, cursor, settlements and
   * history mark (its facts stay). The session pulls and folds the domain again from the start.
   */
  dropDomainFold(domain: string): void {
    const store = this.#store
    const d = seg(domain)
    this.#write(async () => {
      const keys: string[] = [`${this.#prefix}b/${d}`, `${this.#prefix}c/${d}`, `${this.#prefix}hc/${d}`]
      for await (const e of store.iteratePrefix!(`${this.#prefix}s/${d}/`)) keys.push(e.key)
      if (store.deleteMany !== undefined) await store.deleteMany(keys)
      else if (store.delete !== undefined) for (const k of keys) await store.delete(k)
    })
  }

  putTakeovers(takeovers: readonly SequencerTakeover[]): void {
    this.#put('t', takeovers)
  }

  /**
   * Add to the outbox, keyed by the fact: several sessions over one store (a browser profile's
   * tabs) each add their own without colliding. `seq` orders the outbox (time-based, increasing).
   */
  putOutbox(item: Omit<StoredOutboxItem, 'seq'>): number {
    const seq = (this.#outboxSeq = Math.max(this.#outboxSeq + 1, Date.now() * 1000))
    this.#put(`o/${item.factId}`, { ...item, fact: encodeSignedFact(item.fact), seq })
    return seq
  }

  deleteOutbox(factId: string): void {
    this.#del(`o/${factId}`)
  }

  putGroupKey(group: string, epoch: number, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    this.#put(`k/${seg(group)}/${pad(epoch)}`, { group, epoch, key, ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}) })
  }

  /** Keep a statement of `domain`'s verified chain (`authority` for the authority domain). */
  putHistoryStatement(domain: string, statement: DomainSettlementStatement): void {
    this.#put(`s/${seg(domain)}/${pad(statement.height)}`, statement, this.#history)
  }

  /**
   * Keep a settled entry: a public fact this store keeps already (`putFact`, or the authority's
   * `putAuthorityEntry`) by reference, any other entry whole.
   */
  putHistoryEntry(domain: string, entry: StoredLogEntry, byReference: boolean): void {
    let record: HistoryEntryRecord
    if (byReference) record = { h: entry.statementHeight, id: entry.factId }
    else {
      const { publicFact: _fact, ...rest } = entry
      record = { h: entry.statementHeight, entry: rest }
    }
    this.#put(`e/${seg(domain)}/${pad(entry.position)}`, record, this.#history)
  }

  /** Note that `domain`'s kept history starts at its height-0 statement. */
  markHistoryComplete(domain: string): void {
    this.#put(`hc/${seg(domain)}`, 1)
  }

  /** Note that `domain`'s kept history no longer goes back to height 0 (it started again from a checkpoint). */
  markHistoryIncomplete(domain: string): void {
    this.#del(`hc/${seg(domain)}`)
  }

  async #getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    return this.#store.getMany ? this.#store.getMany(keys) : Promise.all(keys.map(k => this.#store.get(k)))
  }

  /** Kept statements of `domain` from `fromHeight` through `toHeight` (`null` where one is missing). */
  async historyStatements(domain: string, fromHeight: number, toHeight: number): Promise<(DomainSettlementStatement | null)[]> {
    await this.flush()
    const keys: string[] = []
    for (let h = fromHeight; h <= toHeight; h++) keys.push(`${this.#history}s/${seg(domain)}/${pad(h)}`)
    return (await this.#getMany(keys)).map(b => (b === null ? null : (decodeKernelCbor(b) as DomainSettlementStatement)))
  }

  /** Kept entries of `domain` at positions `fromPosition` through `toPosition`, as the service served them. */
  async historyEntries(domain: string, fromPosition: number, toPosition: number): Promise<StoredLogEntry[]> {
    await this.flush()
    const keys: string[] = []
    for (let p = fromPosition; p <= toPosition; p++) keys.push(`${this.#history}e/${seg(domain)}/${pad(p)}`)
    const records = await this.#getMany(keys)
    const out: StoredLogEntry[] = []
    for (const [i, bytes] of records.entries()) {
      const position = fromPosition + i
      if (bytes === null) throw new Error(`RESTORE_HISTORY_MISSING:${domain}:entry ${position}`)
      const rec = decodeKernelCbor(bytes) as HistoryEntryRecord
      if ('entry' in rec) {
        out.push(rec.entry)
        continue
      }
      // A public fact kept once: the authority's with the entries it folded, a domain's with its facts
      const factKey = domain === AUTHORITY_CHAIN ? `${this.#prefix}a/${pad(rec.h)}/${rec.id}` : `${this.#prefix}f/${seg(domain)}/${rec.id}`
      const factBytes = await this.#store.get(factKey)
      if (factBytes === null) throw new Error(`RESTORE_HISTORY_MISSING:${domain}:fact ${rec.id}`)
      const decoded = decodeKernelCbor(factBytes)
      const fact = decodeSignedFact((domain === AUTHORITY_CHAIN ? (decoded as { fact: Uint8Array }).fact : decoded) as Uint8Array)
      out.push({ position, domain, label: fact.label, factId: rec.id, authorTime: fact.authorTime ?? 0, statementHeight: rec.h, publicFact: fact })
    }
    return out
  }

  async load(): Promise<LoadedSessionState | null> {
    await this.flush()
    const genesisBytes = await this.#store.get(this.#prefix + 'g')
    if (genesisBytes === null) return null
    const facts = new Map<string, Map<string, SignedFact>>()
    const settlements = new Map<string, Map<string, StoredSettlement>>()
    const cursors = new Map<string, number>()
    const chainTips = new Map<string, StoredChainTip>()
    const authority: AuthorityViewEntry[] = []
    const outbox: StoredOutboxItem[] = []
    const groupKeys: LoadedSessionState['groupKeys'][number][] = []
    const historyComplete = new Set<string>()
    let authorityCursor = 0
    let authorityBase: StoredAuthorityBase | null = null
    const domainBases = new Map<string, LogCheckpointBase>()
    let takeovers: readonly SequencerTakeover[] = []
    for await (const e of this.#store.iteratePrefix!(this.#prefix)) {
      const rest = e.key.slice(this.#prefix.length)
      const value = decodeKernelCbor(e.value)
      const parts = rest.split('/')
      switch (parts[0]) {
        case 'f': {
          const domain = decodeURIComponent(parts[1]!)
          let m = facts.get(domain)
          if (m === undefined) facts.set(domain, (m = new Map<string, SignedFact>()))
          m.set(parts[2]!, decodeSignedFact(value as Uint8Array))
          break
        }
        case 's': {
          const domain = decodeURIComponent(parts[1]!)
          let m = settlements.get(domain)
          if (m === undefined) settlements.set(domain, (m = new Map<string, StoredSettlement>()))
          m.set(parts[2]!, value as StoredSettlement)
          break
        }
        case 'c': {
          const domain = decodeURIComponent(parts[1]!)
          const c = cursorRecord(value)
          cursors.set(domain, c.position)
          if (c.tip !== null) chainTips.set(domain, c.tip)
          break
        }
        case 'ac': {
          const c = cursorRecord(value)
          authorityCursor = c.position
          if (c.tip !== null) chainTips.set(AUTHORITY_CHAIN, c.tip)
          break
        }
        case 'a':
          authority.push({ ...(value as AuthorityViewEntry), fact: decodeSignedFact((value as { fact: Uint8Array }).fact) })
          break
        case 't':
          takeovers = value as SequencerTakeover[]
          break
        case 'o':
          outbox.push({ ...(value as StoredOutboxItem), fact: decodeSignedFact((value as { fact: Uint8Array }).fact) })
          break
        case 'k':
          groupKeys.push(value as LoadedSessionState['groupKeys'][number])
          break
        case 'hc':
          historyComplete.add(decodeURIComponent(parts[1]!))
          break
        case 'ab':
          authorityBase = value as StoredAuthorityBase
          break
        case 'b':
          domainBases.set(decodeURIComponent(parts[1]!), value as LogCheckpointBase)
          break
        default:
          break
      }
    }
    outbox.sort((a, b) => a.seq - b.seq)
    this.#outboxSeq = Math.max(this.#outboxSeq, outbox.at(-1)?.seq ?? 0)
    return {
      genesis: decodeKernelCbor(genesisBytes),
      facts,
      settlements,
      cursors,
      chainTips,
      authorityCursor,
      authority,
      takeovers,
      outbox,
      groupKeys,
      historyComplete,
      authorityBase,
      domainBases,
    }
  }
}
