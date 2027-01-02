import { PAGE } from '@chronolog/authority'
import { bytesToHex, hexToBytes, NO_STEP, perfCount, sameStep, sha256Sync, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { type DomainFoldEngine, type DomainRows, encodeKernelCbor, type SharedMap } from '@chronolog/kernel'
import { isBatch } from './batch-config.js'
import { contentRootOf } from './content-bytes.js'
import { AuthorityRegisters } from './authority-registers.js'
import type { ExportCache, ExportCacheStats } from './domain-exports.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionCommands } from './log-session-commands.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFinalReads } from './log-session-final-reads.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionReads } from './log-session-reads.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionVoting } from './log-session-voting.js'
import type { OwnVote } from './own-votes.js'
import { laterSigners, type LogSigners, rootsList, signersOf, type WrongRoot } from './signed-root.js'
import { type GivenRoot, MAX_ROOTS } from './vote-book.js'

/** So long after it folded or heard votes a session compares the roots that others signed with its own, and at most so many of a domain, the latest ones. */
const COMPARE_AFTER_MS = 1_000, MAX_COMPARED = 16

/** What `SessionRoots` uses of the session. */
export interface SessionRootsParts extends Pick<SessionBase, 'authorityRoots' | 'genesis' | 'identity' | 'logId' | 'modulePrograms' | 'states' | 'votes'> {
  readonly claims: Pick<SessionClaims, 'due_'>
  readonly idle: Pick<SessionIdle, 'foreground_'>
  readonly programs: Pick<SessionPrograms, 'caughtUp_'>
  readonly reads: Pick<SessionReads, 'getEngine' | 'settledEngine'>
  readonly final: Pick<SessionFinalReads, 'answerOfModule_'>
  readonly commands: Pick<SessionCommands, 'logRows_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_' | 'pictureAt_' | 'stale_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord_' | 'lanes_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'workedOut_'>
  readonly voting: Pick<SessionVoting, 'votesGoOut_' | 'votesRead_'>
  readonly folding: Pick<SessionFolding, 'settledEngines_' | 'settledHistory_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'folding_'>
  readonly refolding: Pick<SessionRefolding, 'whileRunning_'>
  readonly past: Pick<SessionPast, 'past_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'domainOf' | 'engines_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** The roots of states: computing them, signing them, and comparing others' with them. */
export class SessionRoots {
  readonly #parts: SessionRootsParts

  constructor(parts: SessionRootsParts) {
    this.#parts = parts
  }

  readonly #bindingsRoots = new Map<string, { readonly programs: SharedMap<string>; readonly root: string }>()

  /** The digest of what each topic of a domain runs, made anew when one runs another program. */
  #bindingsRootOf(engine: DomainFoldEngine): string {
    const programs = engine.topicPrograms(), last = this.#bindingsRoots.get(engine.domain)
    if (last !== undefined && programs.changedSince(last.programs).next().done === true) return last.root
    const root = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v2', engine.domain, [...programs]])))
    this.#bindingsRoots.set(engine.domain, { programs, root })
    return root
  }

  /** The commitments of `engines` (the live ones by default) and the authority as of `grantsAtMs`. */
  computeCommitmentParts_(engines: ReadonlyMap<string, DomainFoldEngine> = this.#parts.domains.engines_, grantsAtMs = Number.MAX_SAFE_INTEGER): {
    readonly authorityRoot: string | null
    readonly bindingsRoot: string
    readonly stateRoot: string
  } {
    const rootEntries: Array<[string, string]> = []
    const bindingEntries: Array<[string, string]> = []
    for (const [domain, engine] of [...engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      rootEntries.push([domain, bytesToHex(this.#parts.states.root(domain, engine.whole.rows(), grantsAtMs))])
      bindingEntries.push([domain, this.#bindingsRootOf(engine)])
    }
    const bindingsRoot = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v2', bindingEntries])))
    const view = this.#parts.authority.view_, whoMay = view?.whoMay(grantsAtMs)
    // Everybody who is in, with their words on the page
    const authorityRoot = whoMay === undefined
      ? null
      : bytesToHex(sha256Sync(encodeKernelCbor([
          'chronolog/authority-cut/v2',
          view!.members(grantsAtMs).map(who => [who, [...whoMay.words(who, PAGE)].sort()]),
        ])))
    const stateRoot = bytesToHex(sha256Sync(encodeKernelCbor([
      'chronolog/session-state/v2',
      rootEntries,
      authorityRoot,
      bindingsRoot,
      [],
    ])))
    return {
      authorityRoot,
      bindingsRoot,
      stateRoot,
    }
  }

  /** Canonical SHA-256 state commitment across all domains, authority cut, bindings, and local Prolly views. */
  computeStateRoot(): string {
    this.#parts.life.assertOpen_()
    return this.computeCommitmentParts_().stateRoot
  }

  readonly #wrongRoots: WrongRoot[] = []
  readonly #wrongRootListeners = new Set<(wrong: WrongRoot) => void>()

  /** The roots that enough of the log's signers signed and that this device's own reading of the log contradicts, oldest first. One of those signers lied, or lost its key. */
  get wrongRoots(): readonly WrongRoot[] { return this.#wrongRoots }

  onWrongRoot(listener: (wrong: WrongRoot) => void): () => void {
    this.#wrongRootListeners.add(listener)
    return () => { this.#wrongRootListeners.delete(listener) }
  }

  noteWrongRoot_(wrong: WrongRoot): void {
    if (this.#wrongRoots.some(w => w.domain === wrong.domain && w.stateRoot === wrong.stateRoot && w.throughMs === wrong.throughMs)) return
    this.#wrongRoots.push(wrong)
    for (const listener of [...this.#wrongRootListeners]) {
      try { listener(wrong) } catch { /* a listener's failure is its own */ }
    }
  }

  /** The roots that were compared with this device's own, and those that never can be. */
  readonly #compared = new Set<string>()

  /** How many roots that others signed were compared with this device's own. */
  get rootsCompared(): number { return this.#rootsCompared }
  #rootsCompared = 0

  /** Compare the roots that others signed with this device's own (`#compareRoots`), once nothing else goes on. */
  compareSoon_(): void {
    this.#parts.claims.due_.in('compare', COMPARE_AFTER_MS, () => {
      // What it lacks today it may have at the next look
      void this.#parts.refolding.whileRunning_(() => this.#compareRoots()).catch((error: unknown) => { throwHostFault(error); perfCount('session.root.not-compared') })
    })
  }

  /**
   * Whether the entries come to the roots that others signed, for each cut up to which this device has them all. Whoever signed another
   * one said of the log what it doesn't hold (`wrongRoots`), and any one device that has the entries finds that out, on a page with one
   * signer as with a committee. Nothing waits for this. Of the past it folds one state at a time, the latest cut first.
   */
  async #compareRoots(): Promise<void> {
    if (this.#parts.idle.foreground_ > 0 || this.#parts.live.folding_.size > 0) { this.compareSoon_(); return }
    const { lists } = this.signers_()
    for (const domain of this.#parts.domains.allDomains_()) {
      const signers = Object.entries(lists.get(rootsList(lists, domain))?.signers ?? {}).filter(([by]) => by !== this.#parts.identity.id)
      const given = new Map<string, { readonly at: GivenRoot; readonly by: string[] }>()
      for (const [by, { since, until }] of signers) for (const at of this.#parts.votes.held_(domain)?.rootsBy(by) ?? []) {
        if (at.under.number < since || Math.max(at.atMs, at.through) >= until * 60_000) continue
        const key = `${domain}\0${at.through}/${at.authority}/${at.root}`, one = given.get(key)
        if (one !== undefined) one.by.push(by)
        else if (!this.#compared.has(key)) given.set(key, { at, by: [by] })
      }
      for (const [key, { at, by }] of [...given].sort(([, a], [, b]) => b.at.through - a.at.through || b.at.authority - a.at.authority).slice(0, MAX_COMPARED)) {
        const own = await this.#rootAsOf(domain, at.through, at.authority)
        if (own === 'later') continue
        if (this.#compared.size >= MAX_ROOTS) this.#compared.clear()
        this.#compared.add(key)
        if (own.root !== null) this.#rootsCompared++
        if (own.root === at.root) await this.#standFor(domain, at)
        if (own.root !== null && own.root !== at.root) this.noteWrongRoot_({ domain, stateRoot: at.root, throughMs: at.through, authorityMs: at.authority, signedBy: by })
        if (own.folded) { this.compareSoon_(); return }
      }
    }
  }

  /** Give this device's vote to a root that another signer gave and that it found right, where it takes more than one: each of them has the checkpoint then. */
  async #standFor(domain: string, { under, through, authority, root }: GivenRoot): Promise<void> {
    const signers = this.signers_(), list = signers.lists.get(rootsList(signers.lists, domain)), book = this.#parts.votes.held_(domain), self = this.#parts.identity.id
    if (list === undefined || book === undefined || !Object.hasOwn(list.signers, self) || !sameStep(under, signers.signers.step)) return
    // It has said so already, or something of later
    if ([...book.rootsBy(self)].some(r => r.through >= through && sameStep(r.under, under))) return
    const weights = new Map(Object.entries(list.signers).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }]))
    if (book.latestRoot({ under, signers: weights, enough: list.need, only: { through, authority, root } }) !== null) return
    const picture = await this.#parts.bases.pictureAt_?.(domain, through).catch((error: unknown) => { throwHostFault(error); return undefined })
    await this.voteRoot(domain, { through, authority, root: hexToBytes(root), ...(picture === undefined ? {} : { picture: hexToBytes(contentRootOf(picture)) }) })
  }

  /** What this device's own entries give as `domain`'s root at a cut. Null where they never will: they lie before what it started from, or what the state left out then is not known any more. `later`: not yet. */
  async #rootAsOf(domain: string, throughMs: number, authorityMs: number): Promise<{ readonly root: string | null; readonly folded: boolean } | 'later'> {
    const view = this.#parts.authority.view_, decided = this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, never = { root: null, folded: false }
    const rights = () => this.#parts.authorityRoots.rootOf(view!.atTime(throughMs).registers)
    if (domain === AUTHORITY_DOMAIN) {
      if (view === null || decided === null || decided < authorityMs) return 'later'
      return authorityMs < view.startsAtMs || (this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY) >= throughMs || throughMs !== authorityMs ? never
        : { root: rights(), folded: false }
    }
    const state = await this.stateAsOf_(domain, throughMs, authorityMs)
    if (state === 'later' || state === null) return state ?? never
    const { engine, count, positionMs, folded } = state
    const exportedRows = engine.whole === engine ? await this.rowsWithExports_(domain, engine, positionMs) : null
    const root = exportedRows !== null ? this.#parts.states.signedRoot(domain, exportedRows, positionMs, this.#parts.commands.logRows_(domain, count)) : null
    return root === null && !folded ? 'later' : { root: root === null ? null : bytesToHex(root), folded }
  }

  /** The state after `domain`'s first `count` entries settled here, which are all up to a cut. `folded`: again, for this. Null and `later` as in `#rootAsOf`. */
  async stateAsOf_(domain: string, throughMs: number, authorityMs: number): Promise<{ readonly engine: DomainFoldEngine; readonly count: number; readonly positionMs: number; readonly folded: boolean } | 'later' | null> {
    const view = this.#parts.authority.view_, decided = this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, never = null
    if (view === null || decided === null || decided < authorityMs) return 'later'
    if (authorityMs < view.startsAtMs || (this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY) >= throughMs) return never
    // What was withdrawn since is in that state and not in this device's
    if (view.lastWithdrawalMs(domain) > authorityMs) return never
    return this.#parts.folding.withDomainLock_(domain, async () => {
      const settled = this.#parts.folding.settledEngines_.get(domain), rows = this.#parts.folding.settledHistory_.get(domain) ?? [], through = this.#parts.decisions.workedOut_(domain)?.finalThroughMs ?? null
      if (settled === undefined || through === null || settled.applied !== rows.length || this.#parts.authority.lacksHistory_(domain) !== null || this.#parts.bases.stale_.has(domain)) return 'later'
      const chain = this.#parts.lanes.laneRecord_(domain) === undefined ? this.#parts.bases.checkpointBases_.get(domain)?.log.chain ?? null : this.#parts.lanes.lanes_.chainRow(domain), ordered = chain?.throughMs != null
      if (ordered ? chain.atMs < throughMs : through < throughMs) return 'later'
      const count = ordered ? (chain.atMs === throughMs ? rows.length : 0) : rows.findLastIndex(r => (r.entry.head.at ?? 0) <= throughMs) + 1, now = count === rows.length
      // Where somebody orders the domain, or did, only the state as it stands is at hand
      if (!now && chain !== null) return never
      const positionMs = Math.max(throughMs, chain?.authorityMs ?? throughMs), at = now ? null : await (await this.#parts.past.past_()).foldAt(domain, { t: throughMs, id: 'g' })
      if (at !== null && at.pending !== null) return never
      const engine = await this.#parts.programs.caughtUp_(at?.engine ?? settled.engine, domain, throughMs, positionMs)
      await engine.mergeAdds()
      return { engine, count, positionMs, folded: !now }
    })
  }

  /** Cache of materialized state-tree exports keyed by `(topicStateKey, exportName)`. */
  #exportCache: ExportCache | null = null

  /** Telemetry counters for state-tree export materialization cache hits/misses. */
  exportCacheStats(): ExportCacheStats { return this.#exportCache?.stats() ?? { hits: 0, misses: 0, size: 0 } }

  /** Read a materialized state-tree export value of a topic (hitting `ExportCache`). */
  async readExport(topic: string, exportName: string): Promise<unknown> {
    const domain = this.#parts.domains.domainOf(topic)
    const engine = this.#parts.reads.settledEngine(domain) ?? this.#parts.reads.getEngine(domain)
    const rows = await this.rowsWithExports_(domain, engine, Number.MAX_SAFE_INTEGER)
    const data = rows.exports.get(topic)?.get(exportName)
    if (data === undefined) return undefined
    if (data.layout === 'value') return data.value
    return data.kind === 'list' ? data.records : Object.fromEntries(data.records)
  }

  /** Materializes any declared state-tree exports for `engine` at root/checkpoint time. */
  async rowsWithExports_(domain: string, engine: DomainFoldEngine, positionMs: number): Promise<DomainRows> {
    const programs = this.#parts.modulePrograms
    const rows = engine.rows()
    if (programs === null || ![...rows.topics].some(topic => {
      const hash = rows.programs.get(topic), program = hash === undefined ? undefined : programs.get(hash, domain)
      return program !== undefined && !isBatch(program) && program.exports !== undefined
    })) return rows
    const { ExportCache, materializeDomainExports } = await import('./domain-exports.js')
    return materializeDomainExports(
      domain,
      rows,
      hash => programs.get(hash, domain),
      async (topic, queryName, input) => {
        const envelope = queryName === null ? input : (input !== null && typeof input === 'object' && !Array.isArray(input) && 'query' in (input as Record<string, unknown>) ? input : { query: queryName, arguments: input ?? {} })
        const answer = await this.#parts.final.answerOfModule_(engine, domain, topic, envelope, positionMs)
        return answer?.value ?? null
      },
      this.#exportCache ??= new ExportCache(),
    )
  }

  /** What a chain of steps shown to this device came to, where that is later than what its authority says. */
  #shownSigners: LogSigners | null = null

  takeSigners_(signers: LogSigners): void { this.#shownSigners = signers }

  /** Who signs for the log, by the last step known here. */
  signers_(): LogSigners {
    const own = signersOf(this.#parts.logId, this.#parts.authority.view_?.latest().registers ?? AuthorityRegisters.initial(authorityGenesisOf(this.#parts.genesis)))
    return this.#shownSigners === null ? own : laterSigners(own, this.#shownSigners)
  }

  /**
   * Sign `root` as `domain`'s as of `root.through` (docs/FINALITY.md): in this key's one chain of votes there, and in one vote with
   * the listings due in the same moment. Null where this key signs no roots for the domain by the log's last step (its list
   * `roots`, which has nothing to do with who closes the domain), and while another session votes for it.
   */
  async voteRoot(domain: string, root: { readonly through: number; readonly authority: number; readonly root: Uint8Array; readonly picture?: Uint8Array }): Promise<OwnVote | null> {
    this.#parts.life.assertOpen_()
    if (!this.#parts.voting.votesRead_) return null
    const vote = await this.#parts.votes.vote_(domain, atMs => {
      const registers = this.#parts.authority.view_?.latest().registers, lists = registers?.signerLists, signer = lists?.get(rootsList(lists, domain))?.signers[this.#parts.votes.self_]
      // One cut gets one root of a key (`TwoRoots`), also where a later build makes another of the same state
      for (const r of this.#parts.votes.held_(domain)?.rootsBy(this.#parts.votes.self_) ?? []) {
        if (r.through === root.through && r.authority === root.authority && sameStep(r.under, registers?.signers.step ?? NO_STEP) && r.root !== bytesToHex(root.root)) return null
      }
      return signer !== undefined && Math.max(atMs, root.through) < signer.until * 60_000 ? { root } : null
    })
    if (vote !== null) this.#parts.voting.votesGoOut_()
    return vote
  }
}

/** What `LogSession` hands on to `SessionRoots`. */
export type SessionRootsCalls = Pick<SessionRoots, 'computeStateRoot' | 'wrongRoots' | 'onWrongRoot' | 'rootsCompared' | 'exportCacheStats' | 'readExport' | 'voteRoot'>
