/**
 * A `LogSession`'s durable local state, so a device authors offline, reloads and goes on without
 * the host: its genesis, every fact it knows (with the statement that settled it, when one did),
 * its cursors, its unsent outbox, the authority facts it folded, the log's takeovers, and the
 * group keys it holds. Writes go through in order; `flush()` resolves once they are durable.
 */
import type { CommittedDependencyLinks, DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import { decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import type { AuthorityViewEntry } from './log-authority-view.js'
import type { SequencerTakeover } from './datalog-authority.js'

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
}

export class LogSessionStore {
  readonly #store: BytesStore
  readonly #prefix: string
  #chain: Promise<void> = Promise.resolve()
  #failure: unknown = null
  #outboxSeq = 0

  constructor(store: BytesStore, logId: string) {
    if (store.iteratePrefix === undefined) throw new Error('LOG_SESSION_STORE: the store must iterate prefixes')
    this.#store = store
    this.#prefix = `ls/${logId}/`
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

  #put(key: string, value: unknown): void {
    const bytes = encodeKernelCbor(value)
    this.#write(() => this.#store.put(this.#prefix + key, bytes))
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
    let authorityCursor = 0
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
    }
  }
}
