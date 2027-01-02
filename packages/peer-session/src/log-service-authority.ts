import * as Decides from './authority-decides.js'
import { readStatement } from './authority-relations.js'
import { type AuthorityCheck, needsLawProof, needsSources } from './authority-sources.js'
import type { AuthorityRegisters } from './authority-registers.js'
import { needsMore, setsMore } from './authority-fold.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signersIn } from './entry-log.js'
import { type LawProofCheckResult, lawProofKey } from './laws.js'
import { evaluateLogAuthority } from './log-entries.js'
import { keysBeside, type WholeKey } from './log-keys.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceCertificates } from './log-service-certificates.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ReadEntry } from './log-service-given.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { LogAuthorityCache } from './log-service-options.js'
import { type AuthorityFold, type HostLogState, laneSegmentsOf, registersBeforeIn } from './log-service-state.js'
import { decodeRecord } from './log-session-storage.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { HeldRules } from './ordered-rules.js'
import { type PackedCertificate, unpackCertificate } from './settled-sequence.js'
import { shownCheck } from './shown-check.js'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import { decodeEntry, type LogEntry, readEntry } from '@chronolog/kernel'

/** What `ServiceAuthority` works with. */
export interface ServiceAuthorityParts {
  readonly authorityCache: LogAuthorityCache | null
  readonly calls: ServiceCallQueue
  readonly certificates: Pick<ServiceCertificates, 'verifierBody_'>
  readonly keys: Pick<ServiceKeys, 'keysOf_'>
  readonly logs: Pick<ServiceLogs, 'loaded_'>
}

/** The authority of a log, folded from the entries stored. */
export class ServiceAuthority {
  readonly #parts: ServiceAuthorityParts
  readonly #calls: ServiceCallQueue
  /** Verified `law_show` (`by: 'proof'`) results cached on the service, keyed by `lawProofKey(...)`. */
  readonly #lawProofCache = new Map<string, Exclude<LawProofCheckResult, string>>()

  constructor(parts: ServiceAuthorityParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * A log's entries of the authority as stored (any order). Each was checked once, when it was admitted
   * (`ServiceAuthorityChanges.submitAuthorityEntry_`, `giveCopy`): folds take them on the store's word, bound to the
   * id they are stored under (a record whose entry has another id is left out).
   */
  async #authorityEntries(logId: string): Promise<LogEntry[]> {
    const entries = (await this.#calls.scan_(EntryKeys.entries(logId, AUTHORITY_DOMAIN))).flatMap(e => {
      const row = decodeRecord<StoredLogEntry>(e.value), entry = row.entry === undefined ? null : readEntry(decodeEntry(row.entry))
      return entry?.id === row.id ? [entry] : []
    })
    // Their hooks compile here, asynchronously, not in the folds that take them
    return entries
  }

  /** What checks what these entries of the authority show of other logs: with `keys` and those that came with earlier ones (`ServiceEntries.storeEntry_`). */
  async checkOfShown_(logId: string, entries: readonly LogEntry[], keys: readonly WholeKey[] = [], registers?: AuthorityRegisters): Promise<AuthorityCheck | undefined> {
    const showing = entries.filter(needsSources), proving = entries.some(needsLawProof)
    if (showing.length === 0 && !proving && (registers === undefined || !needsMore(registers)) && !entries.some(setsMore)) return undefined
    const known = showing.length === 0 ? new Map<PrincipalId, { readonly key: Uint8Array }>() : await this.#parts.keys.keysOf_(logId, [...new Set(showing.flatMap(e => signersIn(e).map(id => bytesToHex(id) as PrincipalId)))])
    const beside = keysBeside(keys)
    const hasPrivate = (this.#parts.logs.loaded_.get(logId)?.authority.groups.size ?? 0) > 0
    const uncheckable = new Set<string>()
    if (proving) {
      for (const e of entries) {
        for (const s of e.says) {
          if (s.relation !== 'law_show') continue
          const a = readStatement(s.relation, s.value)
          if (a === null || a.relation !== 'law_show' || a.by !== 'proof' || a.from === undefined || a.lawSpec === undefined) continue
          const asked = { program: a.program, law: a.law, lawSpec: a.lawSpec, proof: a.from, ...(a.bound === undefined ? {} : { bound: a.bound }) }, key = lawProofKey(asked)
          if (this.#lawProofCache.has(key) || (hasPrivate && await this.#calls.callCas_.getRaw(a.from, 'public') === null)) continue
          const { runLawProofCheck } = await import('./law-proof-runner.js')
          let verdict: LawProofCheckResult
          try {
            verdict = await runLawProofCheck(asked, { cas: this.#calls.callCas_, partition: 'public' })
          } catch (error) {
            if (error instanceof Error && error.name === 'HostFaultError' && /Wasm code generation disallowed/iu.test(error.message)) {
              uncheckable.add(key)
              continue
            }
            throw error
          }
          // What is missing may be here next time
          if (verdict !== 'pending' && verdict !== 'sealed') this.#lawProofCache.set(key, verdict)
        }
      }
    }
    return {
      ...shownCheck(id => beside(id) ?? known.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null),
      decides: Decides,
      ...(proving ? {
        lawProof: input => {
          const key = lawProofKey(input)
          return this.#lawProofCache.get(key) ?? (uncheckable.has(key) || hasPrivate ? 'sealed' : 'pending')
        },
      } : {}),
    }
  }

  /** The fold of a log's authority facts in the order they count, with `more` that aren't stored yet. `rules`: what folds it where somebody orders them. */
  async authorityAt_({ genesis, rules }: Pick<HostLogState, 'genesis' | 'rules'>, more: readonly Pick<ReadEntry, 'said' | 'keys'>[] = []) {
    const { logId } = genesis, late = more.map(({ said }) => said!)
    const entries = [...rules?.view.entries().values() ?? await this.#authorityEntries(logId), ...late], check = await this.checkOfShown_(logId, entries, more.flatMap(({ keys }) => keys))
    if (rules === undefined) return evaluateLogAuthority(genesis, entries, check)
    rules.check = check
    await rules.add(late)
    return { registers: rules.view.latest().registers, snapshots: new Map(rules.view.snapshots()), latestTimeMs: rules.view.latestTimeMs }
  }

  /** What folds the rules of a log where somebody orders them, from all that is stored of it; undefined for the others. */
  async rulesOf_(log: HostLogState): Promise<HeldRules | undefined> {
    if (log.rules !== undefined || laneSegmentsOf(log, AUTHORITY_DOMAIN) === null) return log.rules
    const { genesis } = log, { logId } = genesis, { HeldRules } = await import('./ordered-rules.js'), rules = new HeldRules(genesis, ref => this.#parts.certificates.verifierBody_(ref))
    const entries = await this.#authorityEntries(logId)
    rules.check = await this.checkOfShown_(logId, entries)
    await rules.add(entries, (await this.#calls.scan_(EntryKeys.certificates(logId, AUTHORITY_DOMAIN))).map(row => unpackCertificate(logId, AUTHORITY_DOMAIN, decodeRecord<PackedCertificate>(row.value))))
    return log.rules = rules
  }

  /** The fold behind `log.authority`, rebuilt after an authority fact arrives. */
  async authorityFold_(log: HostLogState): Promise<AuthorityFold> {
    if (log.fold !== null) return log.fold
    await this.rulesOf_(log)
    const state = await this.authorityAt_(log)
    const times = [...state.snapshots.keys()].sort((a, b) => a - b)
    const registers = times.map(t => state.snapshots.get(t)!)
    log.fold = { times, registers, latestTimeMs: state.latestTimeMs, signers: new Map() }
    if (this.#parts.authorityCache !== null && log.authorityVersion) {
      const cached = this.#parts.authorityCache.entries.get(`${log.genesis.logId}:${log.authorityVersion}`)
      if (cached !== undefined) cached.fold = { times, registers, latestTimeMs: state.latestTimeMs }
    }
    return log.fold
  }

  async registersBefore_(log: HostLogState, t: number): Promise<AuthorityRegisters> {
    // Every applied authority fact advances `authority.timeMs` in authored order; any time at or
    // after `authority.timeMs` resolves directly to `log.authority` without replaying history.
    if (t >= log.authority.timeMs) return log.authority
    return registersBeforeIn(log, await this.authorityFold_(log), t)
  }

  /**
   * The authority a fact dated `t` is admitted under: the fold through `t` (as replicas'
   * `LogAuthorityView.atTime` reads it), evaluated at `t`. A fact
   * dated after every authority fact reads the current evaluation. The service's check only keeps
   * out what no replica would take; replicas decide by their own fold.
   */
  async registersAt_(log: HostLogState, t: number, cache: Map<number, AuthorityRegisters>): Promise<AuthorityRegisters> {
    if (t >= log.authority.timeMs) return log.authority
    const fold = await this.authorityFold_(log)
    if (t > fold.latestTimeMs) return log.authority
    const cached = cache.get(t)
    if (cached !== undefined) return cached
    const registers = await this.registersBefore_(log, t)
    cache.set(t, registers)
    return registers
  }
}
