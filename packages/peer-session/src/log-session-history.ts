import { bytesToHex, equalBytes } from '@chronolog/canonical'
import {
  computeFactId,
  computeStatementHash,
  encodeKernelCbor,
  verifyEnvelopeOuter,
  verifySignedFact,
  type DomainSettlementStatement,
  type SignedFact,
} from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN,
  sequencerChainOf,
  type SequencerChain,
  type SequencerTakeover,
} from './datalog-authority.js'
import { LogAuthorityView, authorityGenesisAtEpoch, authorityViewEntries } from './log-authority-view.js'
import { pseudonymHash, decryptFactFromGroup } from './log-session-identity.js'
import { targetMatchesLog, computeGenesisLogId, authorityGenesisOf, AUTHORITY_SPEC } from './log-session-genesis.js'
import type { DomainSpec, DomainLogGenesis, StoredLogEntry } from './log-session-types.js'
import { type HistoryChainPlace, HISTORY_CHAIN_START, checkHistoryStatement } from './log-session-history-chain.js'
import { errorMessage } from './log-session-wire-limits.js'

export const LOG_HISTORY_FORMAT = 'chronolog-log-history/v1' as const

/** Most statements an export carries of a requested domain range or set of facts (the authority's chain aside). */
export const LOG_HISTORY_MAX_STATEMENTS = 256

/** Most fact ids one export names. */
export const LOG_HISTORY_MAX_FACTS = 64

/** What `LogSession.exportHistory` exports: a domain's statements by height, or facts by id. */
export type LogHistoryRequest =
  | { readonly domain: string; readonly fromHeight?: number; readonly toHeight?: number }
  | { readonly factIds: readonly string[] }

/** Statements of one domain in height order, with every entry they settle in position order, as `pullAfter` served them. */
export interface LogHistoryRun {
  readonly domain: string
  readonly statements: readonly DomainSettlementStatement[]
  readonly entries: readonly StoredLogEntry[]
}

/**
 * A fact a `factIds` export names, signed by its author: a public fact, or the plaintext of a sealed
 * one as the exporting device reads it. `settled` names the entry of the export that settles it
 * (`null`: none yet, a write still on its way or not yet pulled here).
 */
export interface LogHistoryFact {
  readonly domain: string
  readonly fact: SignedFact
  readonly settled: { readonly height: number; readonly position: number } | null
}

/** A log's history as a device verified and kept it, for anyone to check again (`verifyLogHistory`). */
export interface LogHistoryExport {
  readonly format: typeof LOG_HISTORY_FORMAT
  readonly genesis: DomainLogGenesis
  readonly takeovers: readonly SequencerTakeover[]
  /** One run per domain (the authority's under `authority`). */
  readonly runs: readonly LogHistoryRun[]
  readonly facts: readonly LogHistoryFact[]
}

/** An entry of a verified export: settled by a statement the log's sequencer signed. */
export interface VerifiedLogEntry {
  readonly domain: string
  readonly height: number
  readonly position: number
  /** The sequencer epoch and time of the statement that settled it. */
  readonly epoch: number
  readonly statementTimeMs: number
  /** The id the statement's delta commits to: a public fact's id, a sealed one's notice-header fact hash or envelope hash. */
  readonly entryId: string
  /** `withdrawn`: the log withdrew it (`withdraw`) and the service dropped its body. */
  readonly body: 'public' | 'encrypted' | 'withdrawn'
  /** Who signed it: the fact's author or a named envelope's (`null`: a hidden author not opened, or no body). */
  readonly author: string | null
  readonly authorTimeMs: number | null
  /** The signed fact: a public one, or a sealed one opened with a key the verifier holds. */
  readonly fact: SignedFact | null
  readonly factId: string | null
  /** The author's capabilities (`LOG_CAPABILITIES`) at the authority height its statement links, when the export's authority replay reaches it. */
  readonly capabilities: readonly string[] | null
}

/** A fact an export names, verified, with the entry that settles it. */
export interface VerifiedLogFact {
  readonly factId: string
  readonly domain: string
  readonly fact: SignedFact
  readonly author: string
  readonly authorTimeMs: number | null
  /** The request it carries: its command id, else its fact id. */
  readonly operationId: string
  /**
   * Where a statement settled it (`null`: the export names none). `binding` is `fact` when the
   * entry commits to this very fact (its id, its notice header, or opened with a key), `envelope`
   * when it is a sealed envelope its author signed for the same log, label, epoch and author time
   * that the verifier holds no key to open.
   */
  readonly settlement: (VerifiedLogEntry & { readonly binding: 'fact' | 'envelope' }) | null
}

/** What `verifyLogHistory` established. */
export interface VerifiedLogHistory {
  readonly logId: string
  readonly genesis: DomainLogGenesis
  /** Per domain, the height ranges whose statements link into one chain, in height order. */
  readonly chains: Readonly<Record<string, readonly { readonly fromHeight: number; readonly toHeight: number }[]>>
  readonly entries: readonly VerifiedLogEntry[]
  readonly facts: readonly VerifiedLogFact[]
  /** The authority replayed from height 0 through `height`, and who held which capabilities there (`null`: the export carries no authority chain from height 0). */
  readonly authority: { readonly height: number; readonly grants: Readonly<Record<string, readonly string[]>> } | null
}

/** The codes `exportHistory` and `verifyLogHistory` fail with (`error.code`). */
const LOG_HISTORY_FAILURES = {
  format: { code: 'LOG_HISTORY_FORMAT' },
  genesis: { code: 'LOG_HISTORY_GENESIS' },
  unsigned: { code: 'LOG_HISTORY_UNSIGNED' },
  chain: { code: 'LOG_HISTORY_CHAIN' },
  entries: { code: 'LOG_HISTORY_ENTRIES' },
  fact: { code: 'LOG_HISTORY_FACT' },
  authority: { code: 'LOG_HISTORY_AUTHORITY' },
  notHeld: { code: 'LOG_HISTORY_NOT_HELD' },
  request: { code: 'LOG_HISTORY_REQUEST_INVALID' },
} as const

export function historyFailure(kind: keyof typeof LOG_HISTORY_FAILURES, detail: string): Error {
  const { code } = LOG_HISTORY_FAILURES[kind]
  return Object.assign(new Error(`${code}: ${detail}`), { code })
}

export const HISTORY_FACT_ID = /^[0-9a-f]{64}$/u

/** An array, keeping its element type (`Array.isArray` widens a readonly one to `any[]`). */
function isList<T>(value: readonly T[] | undefined): value is readonly T[] {
  return Array.isArray(value)
}

/**
 * Check an exported history (`LogSession.exportHistory`) against the log it names, without any
 * session, service or store: the genesis must hash to `logId` (the log the caller pinned), every
 * statement must be signed in its sequencer chain (with the takeovers the export carries), and
 * statements of a domain at following heights must link into one chain (each naming its
 * predecessor and settling the positions that follow on), each statement's entries rebuilding the
 * delta root it signed, every public fact and named envelope carrying its author's signature.
 * Statements not at following heights are checked each on its own (`chains` says which ranges
 * link). When the export carries the authority's chain from height 0 it is replayed, as a session
 * folds it, so each entry's author is given the capabilities it held at the authority height its
 * statement links, a withdrawn entry is checked to be withdrawn, and a hidden author's pseudonym
 * to be listed. `groupKey` opens sealed entries the caller may read, whose facts must then verify.
 * Facts the export names must verify and be the entries they say settle them. Fails with
 * `LOG_HISTORY_*` codes: an export verifies exactly when nothing in it was changed.
 */
export async function verifyLogHistory(
  history: LogHistoryExport,
  options: {
    /** The log the caller expects: the id of the genesis it pinned. */
    readonly logId: string
    /** The verifier's clock, for timed takeovers (default `Date.now()`). */
    readonly nowMs?: number
    /** The epoch key of a key group the caller reads (`null`: not held). */
    readonly groupKey?: (group: string, epoch: number) => Uint8Array | null | undefined
  },
): Promise<VerifiedLogHistory> {
  const h = history as Partial<LogHistoryExport> | null
  if (h === null || typeof h !== 'object' || h.format !== LOG_HISTORY_FORMAT || !isList(h.runs) || !isList(h.facts) || !isList(h.takeovers) || h.genesis === null || typeof h.genesis !== 'object') {
    throw historyFailure('format', `not a ${LOG_HISTORY_FORMAT} export`)
  }
  const genesis = h.genesis
  let logId: string
  try {
    logId = computeGenesisLogId(genesis)
  } catch {
    throw historyFailure('genesis', 'the genesis does not encode')
  }
  if (logId !== genesis.logId || logId !== options.logId) throw historyFailure('genesis', `the genesis is not that of log ${options.logId}`)
  let chain: SequencerChain
  try {
    chain = sequencerChainOf(genesis, h.takeovers, { nowMs: options.nowMs ?? Date.now() })
  } catch (err) {
    throw historyFailure('unsigned', `the takeovers do not follow from the genesis: ${errorMessage(err)}`)
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

  // Every run's statements: linked where heights follow on, each on its own otherwise
  const runs = new Map<string, { readonly spec: DomainSpec; readonly statements: Map<number, DomainSettlementStatement>; readonly entries: StoredLogEntry[] }>()
  const chains: Record<string, { fromHeight: number; toHeight: number }[]> = {}
  for (const run of h.runs) {
    const r = run as Partial<LogHistoryRun> | null
    const domain = r?.domain
    const runStatements = r?.statements
    const runEntries = r?.entries
    if (typeof domain !== 'string' || !isList(runStatements) || !isList(runEntries)) {
      throw historyFailure('format', 'a run is not a domain with statements and entries')
    }
    if (runs.has(domain)) throw historyFailure('format', `two runs of ${domain}`)
    const spec = domain === AUTHORITY_DOMAIN ? AUTHORITY_SPEC : genesis.domains.find(d => d.domain === domain)
    if (spec === undefined) throw historyFailure('format', `the log has no domain ${domain}`)
    const byHeight = new Map<number, StoredLogEntry[]>()
    for (const e of runEntries) {
      if (e === null || typeof e !== 'object' || !Number.isSafeInteger(e.statementHeight) || !Number.isSafeInteger(e.position)) throw historyFailure('format', `an entry of ${domain} has no place`)
      const list = byHeight.get(e.statementHeight) ?? []
      list.push(e)
      byHeight.set(e.statementHeight, list)
    }
    const statements = new Map<number, DomainSettlementStatement>()
    const entries: StoredLogEntry[] = []
    const ranges: { fromHeight: number; toHeight: number }[] = []
    let prev: HistoryChainPlace | null = null
    for (const st of runStatements) {
      if (st === null || typeof st !== 'object' || !Number.isSafeInteger(st.height)) throw historyFailure('format', `a statement of ${domain} has no height`)
      const at = `${domain}@${st.height}`
      if (prev !== null && st.height <= prev.height) throw historyFailure('chain', `${at} is not above the statement before it`)
      const linked = prev !== null && st.height === prev.height + 1
      const covered = (byHeight.get(st.height) ?? []).sort((a, b) => a.position - b.position)
      byHeight.delete(st.height)
      const checked = await checkHistoryStatement({
        genesis,
        chain,
        spec,
        prev: linked ? prev : st.height === 0 ? HISTORY_CHAIN_START : null,
        statement: st,
        entries: covered,
        cas,
      })
      if ('problem' in checked) {
        switch (checked.problem) {
          case 'unsigned': throw historyFailure('unsigned', `${at} is not signed by the log's sequencer`)
          case 'out_of_order': throw historyFailure('chain', `${at} is not a statement of this log and domain at that height`)
          case 'predecessor': throw historyFailure('chain', `${at} does not name the statement before it`)
          case 'positions': throw historyFailure('chain', `${at} does not settle the positions that follow on`)
          case 'link': throw historyFailure('chain', `${at} does not link its authority predecessor`)
          case 'entries': throw historyFailure('entries', `${at}: the entries it settles are not all there`)
          case 'entry': throw historyFailure('entries', `${at}: entry ${checked.position} is not valid (${checked.why})`)
          case 'delta': throw historyFailure('entries', `${at}: the entries do not rebuild its delta root`)
        }
      }
      statements.set(st.height, st)
      entries.push(...covered)
      if (linked) ranges.at(-1)!.toHeight = st.height
      else ranges.push({ fromHeight: st.height, toHeight: st.height })
      prev = { height: st.height, hash: computeStatementHash(st), to: st.to }
    }
    if (byHeight.size > 0) throw historyFailure('entries', `${domain}: entries no statement of the export settles`)
    runs.set(domain, { spec, statements, entries })
    chains[domain] = ranges
  }

  // The authority, replayed from height 0 as a session folds it
  const auth = runs.get(AUTHORITY_DOMAIN)
  let view: LogAuthorityView | null = null
  let authorityTop = -1
  const authorityFromZero = chains[AUTHORITY_DOMAIN]?.[0]
  if (auth !== undefined && authorityFromZero?.fromHeight === 0) {
    authorityTop = authorityFromZero.toHeight
    view = new LogAuthorityView({ logId, genesisAt: epoch => authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, epoch) })
    view.ingest(authorityViewEntries(auth.entries.filter(e => e.statementHeight <= authorityTop), auth.statements, computeFactId))
    view.at(authorityTop)
    const refused = view.diverged[0]
    if (refused !== undefined) throw historyFailure('authority', `the replayed authority refuses fact ${refused.factId} settled at height ${refused.height} (${refused.code})`)
  }

  const verified: VerifiedLogEntry[] = []
  const entryAt = new Map<string, VerifiedLogEntry>()
  for (const [domain, run] of runs) {
    for (const e of run.entries) {
      const st = run.statements.get(e.statementHeight)!
      const at = `${domain}@${st.height}:${e.position}`
      // A statement of a domain links the authority statement it was settled under
      const linkHeight = domain === AUTHORITY_DOMAIN ? Math.max(0, st.height - 1) : st.links.authorityHeight
      const linkedAuthority = auth?.statements.get(linkHeight)
      if (domain !== AUTHORITY_DOMAIN && linkedAuthority !== undefined && computeStatementHash(linkedAuthority) !== st.links.authorityStatementHash) {
        throw historyFailure('chain', `${domain}@${st.height} does not link authority height ${linkHeight}`)
      }
      const reaches = view !== null && linkHeight <= authorityTop
      let body: VerifiedLogEntry['body']
      let author: string | null = null
      let authorTimeMs: number | null = null
      let fact: SignedFact | null = null
      if (e.publicFact !== undefined) {
        body = 'public'
        fact = e.publicFact
      } else if (e.encryptedEnvelope !== undefined) {
        body = 'encrypted'
        const env = e.encryptedEnvelope
        author = env.author === null ? null : bytesToHex(env.author)
        authorTimeMs = env.authorTime
        if (env.author === null && reaches) {
          const listed = view!.at(linkHeight).registers.groups.get(env.label)?.pseudonyms.get(env.epoch)
          if (!verifyEnvelopeOuter(env, key => listed?.has(pseudonymHash(key)) === true).ok) throw historyFailure('entries', `${at}: the hidden author is not a listed pseudonym`)
        }
        const key = options.groupKey?.(env.label, env.epoch)
        if (key !== null && key !== undefined) {
          try {
            fact = await decryptFactFromGroup(env, key)
          } catch (err) {
            throw historyFailure('entries', `${at}: the sealed entry does not open to its author's fact (${errorMessage(err)})`)
          }
          if (!targetMatchesLog(fact.target, genesis)) throw historyFailure('entries', `${at}: the sealed fact is not for this log`)
        }
      } else {
        body = 'withdrawn'
        if (view === null || !view.withdrawn(e.factId, authorityTop)) throw historyFailure('entries', `${at} has no body, and the export's authority does not show it withdrawn`)
      }
      if (fact !== null) {
        author = bytesToHex(fact.author)
        authorTimeMs = fact.authorTime ?? null
      }
      const out: VerifiedLogEntry = {
        domain,
        height: st.height,
        position: e.position,
        epoch: st.epoch,
        statementTimeMs: st.time,
        entryId: e.factId,
        body,
        author,
        authorTimeMs,
        fact,
        factId: fact === null ? null : computeFactId(fact),
        capabilities: reaches && author !== null ? (view!.grants(linkHeight)[author] ?? []) : null,
      }
      verified.push(out)
      entryAt.set(`${domain}@${st.height}:${e.position}`, out)
    }
  }

  // The facts it names, each with the entry it says settles it
  const facts: VerifiedLogFact[] = []
  for (const item of h.facts) {
    const f = item as Partial<LogHistoryFact> | null
    if (f === null || typeof f !== 'object' || typeof f.domain !== 'string' || f.fact === null || typeof f.fact !== 'object' || f.settled === undefined) {
      throw historyFailure('format', 'a named fact is not a domain, a fact and its settlement')
    }
    const spec = genesis.domains.find(d => d.domain === f.domain)
    const fact = f.fact
    let factId: string
    try {
      factId = computeFactId(fact)
      if (spec === undefined || fact.label !== spec.label || !targetMatchesLog(fact.target, genesis) || !verifySignedFact(fact)) throw new Error('invalid')
    } catch {
      throw historyFailure('fact', `a named fact of ${f.domain} is not one its author signed for this log`)
    }
    let settlement: VerifiedLogFact['settlement'] = null
    if (f.settled !== null) {
      const entry = entryAt.get(`${f.domain}@${f.settled.height}:${f.settled.position}`)
      if (entry === undefined) throw historyFailure('fact', `fact ${factId}: the export holds no entry ${f.domain}@${f.settled.height}:${f.settled.position}`)
      let binding: 'fact' | 'envelope' | null = null
      if (entry.factId === factId || entry.entryId === factId) binding = 'fact'
      else if (entry.fact === null && entry.body === 'encrypted') {
        const env = runs.get(f.domain)!.entries.find(e => e.position === entry.position)!.encryptedEnvelope!
        const same =
          env.author !== null &&
          equalBytes(env.author, fact.author) &&
          env.authorTime === fact.authorTime &&
          env.epoch === fact.epoch &&
          env.label === fact.label &&
          equalBytes(encodeKernelCbor(env.target), encodeKernelCbor(fact.target))
        if (same) binding = 'envelope'
      }
      if (binding === null) throw historyFailure('fact', `fact ${factId} is not the entry ${f.domain}@${f.settled.height}:${f.settled.position}`)
      settlement = { ...entry, binding }
    }
    facts.push({
      factId,
      domain: f.domain,
      fact,
      author: bytesToHex(fact.author),
      authorTimeMs: fact.authorTime ?? null,
      operationId: fact.commandId ?? factId,
      settlement,
    })
  }

  return {
    logId,
    genesis,
    chains,
    entries: verified,
    facts,
    authority: view === null ? null : { height: authorityTop, grants: view.grants(authorityTop) },
  }
}
