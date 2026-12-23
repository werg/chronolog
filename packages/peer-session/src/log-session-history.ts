import { domainLabel } from './domain-records.js'
import { validLogEntry } from './log-entries.js'
import { entryHolds, entryRow, votedOn } from './entry-log.js'
import { bytesToHex, equalBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { computeFactId, decodeAnyEntry, encodeKernelCbor, verifySignedFact, type SignedFact } from '@chronolog/kernel'
import { decryptFactFromGroup } from './log-session-identity.js'
import { admitsFact, computeGenesisLogId, genesisRecordOf } from './log-session-genesis.js'
import { requestIdOf } from './log-session-derivations.js'
import type { DomainLogGenesis, GivenEntry, StoredLogEntry } from './log-session-types.js'
import { errorMessage } from './log-session-wire-limits.js'

export const LOG_HISTORY_FORMAT = 'chronolog-log-history/v3' as const

/** Maximum entries in a domain-range export. */
export const LOG_HISTORY_MAX_ENTRIES = 256

/** Most fact ids one export names. */
export const LOG_HISTORY_MAX_FACTS = 64

/** What `LogSession.exportHistory` exports: a domain's entries by author time, or facts by id. */
export type LogHistoryRequest =
  | { readonly domain: string; readonly fromMs?: number; readonly throughMs?: number }
  | { readonly factIds: readonly string[] }

/** The entries presented for one domain. */
export interface LogHistoryRun {
  readonly domain: string
  readonly entries: readonly StoredLogEntry[]
}

/**
 * A fact a `factIds` export names, signed by its author: a public fact, or the plaintext of a sealed
 * one as the exporting device reads it. `settled` names the entry of the export that carries it
 * (`null`: none, a write this device holds only as its author or from a peer).
 */
export interface LogHistoryFact {
  readonly domain: string
  readonly fact: SignedFact
  readonly settled: { readonly entryId: string } | null
}

/** A log's history as a device verified and kept it, for anyone to check again (`verifyLogHistory`). */
export interface LogHistoryExport {
  readonly format: typeof LOG_HISTORY_FORMAT
  readonly genesis: DomainLogGenesis
  /** One run per domain (the authority's under `authority`). */
  readonly runs: readonly LogHistoryRun[]
  readonly facts: readonly LogHistoryFact[]
  /** The votes the device holds on the exported domains, so a reader can decide finality itself. */
  readonly votes?: readonly GivenEntry[]
}

/** An entry whose body and signature check. */
export interface VerifiedLogEntry {
  readonly domain: string
  /** The entry id: a public fact id, notice-header fact hash, or envelope hash. */
  readonly entryId: string
  readonly body: 'public' | 'encrypted'
  /** Who signed it: the fact's author or a named envelope's (`null`: a hidden author not opened). */
  readonly author: PrincipalId | null
  readonly authorTimeMs: number | null
  /** The signed fact: a public one, or a sealed one opened with a key the verifier holds. */
  readonly fact: SignedFact | null
  readonly factId: string | null
}

/** A fact an export names, verified, with the entry that settles it. */
export interface VerifiedLogFact {
  readonly factId: string
  readonly domain: string
  readonly fact: SignedFact
  readonly author: PrincipalId
  readonly authorTimeMs: number | null
  /** The request it carries, as programs see it (`tx.operationId`): its command id, else its intent id. */
  readonly operationId: string
  /**
   * The entry that carries it (`null`: the export names none). `binding` is `fact` when the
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
  readonly entries: readonly VerifiedLogEntry[]
  readonly facts: readonly VerifiedLogFact[]
  /** The export's votes whose signatures hold, for this log. Whether somebody may vote is for who counts them. */
  readonly votes: readonly StoredLogEntry[]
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

/** Authenticate the presented entries and named facts, without claiming history completeness. */
export async function verifyLogHistory(
  history: LogHistoryExport,
  options: {
    /** The log the caller expects: the id of the genesis it pinned. */
    readonly logId: string
    /** The epoch key of a key group the caller reads (`null`: not held). */
    readonly groupKey?: (group: string, epoch: number) => Uint8Array | null | undefined
  },
): Promise<VerifiedLogHistory> {
  const h = history as Partial<LogHistoryExport> | null
  if (h === null || typeof h !== 'object' || h.format !== LOG_HISTORY_FORMAT || !isList(h.runs) || !isList(h.facts) || h.genesis === null || typeof h.genesis !== 'object') {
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
  const runs = new Map<string,LogHistoryRun>()
  const verified: VerifiedLogEntry[] = []
  const entryAt = new Map<string, VerifiedLogEntry>()
  for (const run of h.runs) {
    const {domain} = run
    const spec = genesisRecordOf(genesis, domain)
    if (!spec || runs.has(domain) || !isList(run.entries)) throw historyFailure('format','invalid domain run')
    runs.set(domain,run)
    for (const e of run.entries) {
      const at = `${domain}@${e.factId}`
      if (entryAt.has(at) || !validLogEntry(genesis,spec,e)) throw historyFailure('entries',at)
      let body: VerifiedLogEntry['body']
      let author: PrincipalId | null = null
      let authorTimeMs: number | null = null
      let fact: SignedFact | null = null
      if (e.publicFact !== undefined) {
        body = 'public'
        fact = e.publicFact
      } else if (e.encryptedEnvelope !== undefined) {
        body = 'encrypted'
        const env = e.encryptedEnvelope
        author = env.author === null ? null : principalOf(bytesToHex(env.author))
        authorTimeMs = env.authorTime
        const key = options.groupKey?.(env.label, env.epoch)
        if (key !== null && key !== undefined) {
          try {
            fact = await decryptFactFromGroup(env, key)
          } catch (err) {
            throwHostFault(err)
            throw historyFailure('entries', `${at}: the sealed entry does not open to its author's fact (${errorMessage(err)})`)
          }
          if (!admitsFact(fact, genesis)) throw historyFailure('entries', `${at}: the sealed fact is not for this log`)
        }
      } else {
        throw historyFailure('entries', `${at}: the entry has no body`)
      }
      if (fact !== null) {
        author = principalOf(bytesToHex(fact.author))
        authorTimeMs = fact.authorTime ?? null
      }
      const out: VerifiedLogEntry = {
        domain,
        entryId: e.factId,
        body,
        author,
        authorTimeMs,
        fact,
        factId: fact === null ? null : computeFactId(fact),
      }
      verified.push(out)
      entryAt.set(at, out)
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
      if (spec === undefined || fact.label !== domainLabel(spec) || !admitsFact(fact, genesis) || !verifySignedFact(fact)) throw new Error('invalid')
    } catch (err) {
      throwHostFault(err)
      throw historyFailure('fact', `a named fact of ${f.domain} is not one its author signed for this log`)
    }
    let settlement: VerifiedLogFact['settlement'] = null
    if (f.settled !== null) {
      const entry = entryAt.get(`${f.domain}@${f.settled.entryId}`)
      if (entry === undefined) throw historyFailure('fact', `fact ${factId}: the export holds no entry ${f.domain}@${f.settled.entryId}`)
      let binding: 'fact' | 'envelope' | null = null
      if (entry.factId === factId || entry.entryId === factId) binding = 'fact'
      else if (entry.fact === null && entry.body === 'encrypted') {
        const env = runs.get(f.domain)!.entries.find(e => e.factId === entry.entryId)!.encryptedEnvelope!
        const same =
          env.author !== null &&
          equalBytes(env.author, fact.author) &&
          env.authorTime === fact.authorTime &&
          env.epoch === fact.epoch &&
          env.label === fact.label &&
          equalBytes(encodeKernelCbor(env.target), encodeKernelCbor(fact.target))
        if (same) binding = 'envelope'
      }
      if (binding === null) throw historyFailure('fact', `fact ${factId} is not the entry ${f.domain}@${f.settled.entryId}`)
      settlement = { ...entry, binding }
    }
    facts.push({
      factId,
      domain: f.domain,
      fact,
      author: principalOf(bytesToHex(fact.author)),
      authorTimeMs: fact.authorTime ?? null,
      operationId: requestIdOf(fact),
      settlement,
    })
  }

  const votes = (isList(h.votes) ? h.votes : []).flatMap(vote => givenVote(genesis, vote) ?? [])
  return {
    logId,
    genesis,
    entries: verified,
    facts,
    votes,
  }
}

/** The row of a vote given with its voter's key, or null for anything else. */
function givenVote(genesis: DomainLogGenesis, given: GivenEntry): StoredLogEntry | null {
  try {
    const { entry, key } = given, { domain } = decodeAnyEntry(entry).head, record = votedOn(domain) === null ? undefined : genesisRecordOf(genesis, domain)
    if (record === undefined) return null
    const { row, outer } = entryRow(genesis.logId, record, entry)
    return entryHolds(outer, key) ? row : null
  } catch (err) {
    throwHostFault(err)
    return null
  }
}
