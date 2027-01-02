import { ROOT_TOPIC } from '@chronolog/canonical'
import { FoldInterruptedError } from '@chronolog/kernel'
import type { DerivationAnswer, DerivationAttestation, DerivationStep, DerivationTable, VerifyTally } from '@chronolog/materializer/derivation-table'
import type { DemandTarget } from './log-demand.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import { type ActUntil, commandTopics, MAX_PENDING_PASSES, verifyForRelease } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { FoldItem, KeptFactSteps } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionTables } from './log-session-tables.js'

const FACT_BASIS_ORDER = ['overturned', 'pending', 'claimed', 'proven', 'verified'] as const

/** The step bases a kept fold may name. */
const STEP_BASES: ReadonlySet<string> = new Set(['executed', 'claimed', 'proven', 'verified', 'overturned', 'pending'])

interface KeptOutput { readonly drvHash: string; readonly basis: DerivationStep['basis']; readonly readsRoot: string; readonly outputRoot: string }

/** How a kept step's answer is known: run here (also once a contradicted claim was run), from a claim, or from a proof. */
function keptAnswerBasis(basis: DerivationStep['basis']): DerivationAnswer['basis'] {
  return basis === 'executed' || basis === 'overturned' ? 'executed' : basis === 'proven' ? 'proven' : 'claimed'
}

/** How what one entry folded to was obtained (`LogSession.factAttestation`). */
export interface FactAttestation {
  readonly factId: string
  readonly domain: string
  readonly basis: DerivationStep['basis']
  /** The signers of the claims its steps took or were contradicted in. */
  readonly claimers: readonly string[]
  /** The receipt of a proof one of its steps adopted. */
  readonly proofRef?: string
  readonly steps: readonly DerivationStep[]
}

/** What `SessionSteps` uses of the session. */
export interface SessionStepsParts extends Pick<SessionBase, 'entries' | 'meter'> {
  readonly claims: Pick<SessionClaims, 'derivationAccess_'>
  readonly tables: Pick<SessionTables, 'answers_' | 'derivationTables_' | 'overturnedDomains_' | 'tableAnswers_'>
  readonly content: Pick<SessionContent, 'fetchContent'>
  readonly work: Pick<SessionFoldWork, 'interrupted_' | 'pendingSteps_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngineNow_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly earlier: Pick<SessionOwnBases, 'domainOfFact_' | 'foldAnew_' | 'holdFact'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_'>
  readonly life: Pick<SessionLife, 'notifyChange_'>
}

/** What each entry's fold rested on: the steps behind it, how their answers are known, and checking them. */
export class SessionSteps {
  readonly #parts: SessionStepsParts

  constructor(parts: SessionStepsParts) {
    this.#parts = parts
  }

  /**
   * The steps behind an entry to verify or check: an entry kept folded from before a reopen is folded
   * again first (its domain from its base), so its answers are held here to run.
   */
  async #foldedStepsOf(factId: string): Promise<{ readonly domain: string; readonly steps: Map<string, DerivationTable> }> {
    await this.#parts.earlier.holdFact(factId)
    const domain = this.#parts.earlier.domainOfFact_(factId)
    if (domain === undefined) throw new Error(`DEMAND_UNKNOWN_TARGET:${factId}`)
    if (!this.foldedHere_.has(factId) && this.keptSteps_.has(factId)) {
      await this.#parts.folding.withDomainLock_(domain, async () => {
        this.#parts.live.dropFolds_(domain)
        await this.#parts.folding.rebuildDomainEngineNow_(domain)
      })
    }
    return this.#stepsOf(factId)!
  }

  /** Per entry folded here, the requests its fold used, and the table answering each. */
  readonly factSteps_ = new Map<string, Map<string, DerivationTable>>()

  /** The steps behind one entry: its recorded uses, and what is pending for it now. */
  #stepsOf(factId: string): { readonly domain: string; readonly steps: Map<string, DerivationTable> } | undefined {
    const domain = this.#parts.earlier.domainOfFact_(factId)
    if (domain === undefined) return undefined
    const steps = new Map(this.factSteps_.get(factId) ?? [])
    for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) {
      if (table.hasPending) for (const k of table.pendingFor(factId)) steps.set(k, table)
    }
    return { domain, steps }
  }

  /**
   * The derivation hashes of the steps this replica left unexecuted in `domain`
   * for now: its fold waits before the first of them (`interruptedFolds`, reason
   * `derivation-pending`).
   */
  pendingDerivations(name = ROOT_TOPIC): readonly string[] {
    const domain = this.#parts.domains.domainOf(name)
    const out = new Set<string>()
    for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) for (const h of table.pending()) out.add(h)
    return [...out].sort()
  }

  /**
   * Resolve steps this replica left pending in `domain` (all, or those named): from a claim that
   * arrived, else by running them here, and fold the domain on from the entry that waited. For the
   * local user acting on what they wait on. Returns how many it resolved.
   */
  resolvePending(name: string, drvHashes?: readonly string[]): Promise<number> {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.folding.withDomainLock_(domain, () => this.resolvePendingNow_(domain, drvHashes))
  }

  async resolvePendingNow_(domain: string, drvHashes?: readonly string[]): Promise<number> {
    let resolved = 0
    // A trusting replica holds none of a pending step's program or state: fetch what the run reaches for
    for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) if (table.hasPending) resolved += (await this.withContent_(() => table.resolvePending(drvHashes))).length
    if (resolved > 0 || this.#parts.work.interrupted_.get(domain)?.reason === 'derivation-pending') {
      await this.#parts.folding.rebuildDomainEngineNow_(domain)
      this.#parts.life.notifyChange_([domain])
    }
    return resolved
  }

  /**
   * This device acts on `domain` (its own write): run the steps its fold waits on, so the write folds
   * on the state every replica reaches. With `until`, only what `topics` rest on, until `done`:
   * the steps of entries that write them, or, where what they wait for is not known to be among those,
   * the step the fold stopped at. The others stay pending. Under the caller's domain lock.
   * Stops after `MAX_PENDING_PASSES`, or when a pass resolves nothing twice in a row. Returns
   * whether it resolved any.
   */
  async actOnPending_(domain: string, until?: ActUntil): Promise<boolean> {
    let idle = 0, any = false
    for (let pass = 0; pass < MAX_PENDING_PASSES && idle < 2 && until?.done() !== true; pass++) {
      const stopped = this.#parts.work.interrupted_.get(domain)?.derivation
      const steps = this.#parts.work.pendingSteps_.get(domain) ?? []
      const known = this.#parts.entries.known.get(domain)
      const own = until === undefined ? [] : steps.filter(s => { const entry = known?.get(s.factId); return entry !== undefined && commandTopics(entry).some(t => until.topics.includes(t)) })
      const wanted = own.length > 0 ? own.map(s => s.derivation) : stopped === undefined ? [] : until === undefined ? steps.map(s => s.derivation) : [stopped]
      if (wanted.length === 0) break
      if (await this.resolvePendingNow_(domain, wanted) > 0) { idle = 0; any = true } else idle++
    }
    return any
  }

  /** Until nothing unfinished may change `topics`. */
  untilFolded_(domain: string, topics: readonly string[]): ActUntil {
    return { topics, done: () => this.#parts.domains.engines_.get(domain)?.unfinished(topics) !== true }
  }

  /**
   * How the derivation answers this replica holds were obtained, for one topic, one domain or the
   * whole log: run here, taken from claims (and whose), from proofs, and which claims it checked.
   */
  attestation(target: { readonly domain?: string; readonly topic?: string } = {}): DerivationAttestation {
    let executed = 0, claimed = 0, proven = 0, verified = 0, overturned = 0, pending = 0
    const claimers = new Set<string>(), asked = target.domain === undefined ? undefined : this.#parts.domains.domainOf(target.domain)
    for (const [domain, tables] of this.#parts.tables.derivationTables_) {
      if (asked !== undefined && domain !== asked) continue
      for (const table of tables) {
        if (target.topic !== undefined && !this.#parts.tables.tableAnswers_(table, domain, target.topic)) continue
        const a = table.attestation()
        executed += a.executed
        claimed += a.claimed
        proven += a.proven
        verified += a.verified
        overturned += a.overturned
        pending += a.pending
        for (const c of a.claimers) claimers.add(c)
      }
    }
    // The steps of entries a fold kept from before a reopen (not folded here since): each derivation once
    const counted = new Set<string>()
    for (const [factId, steps] of this.keptSteps_) {
      if (this.foldedHere_.has(factId)) continue
      const domain = this.#parts.earlier.domainOfFact_(factId)
      if (domain === undefined || (asked !== undefined && domain !== asked)) continue
      const held = this.#parts.entries.known.get(domain)?.get(factId)
      if (target.topic !== undefined && (held === undefined || !commandTopics(held).includes(target.topic))) continue
      for (const step of steps) {
        if (counted.has(step.drvHash)) continue
        counted.add(step.drvHash)
        if (step.basis === 'executed') executed += 1
        else if (step.basis === 'claimed') claimed += 1
        else if (step.basis === 'proven') proven += 1
        else if (step.basis === 'verified') verified += 1
        else if (step.basis === 'overturned') overturned += 1
        else pending += 1
        for (const c of step.claimers) claimers.add(c)
      }
    }
    return { executed, claimed, proven, verified, overturned, pending, claimers: [...claimers].sort() }
  }

  /**
   * How what one entry folded to was obtained (a trust badge on a result): each derivation step its
   * fold used, and the entry's `basis`, the first that applies of `overturned` (a claim it used was
   * contradicted here; the run's answer is used now), `pending`, `claimed`, `proven`, `verified`,
   * `executed` (also when its fold used no step). An entry kept folded from before a reopen shows the
   * steps kept with that fold; one behind the step its domain's fold stops at is `pending`. Null for
   * an entry this replica does not hold (one under the checkpoint it started from: that checkpoint
   * stands for it), or holds unfolded.
   */
  factAttestation(factId: string): FactAttestation | null {
    const found = this.#stepsOf(factId)
    if (found === undefined) return null
    const kept = this.foldedHere_.has(factId) ? undefined : this.keptSteps_.get(factId)
    // Folded ahead of the step its domain's fold stops at, or waiting for a step of its own there
    const ahead = this.#parts.domains.engines_.get(found.domain)?.ahead.getOutcome(factId, 0) !== undefined || this.#parts.work.pendingSteps_.get(found.domain)?.some(s => s.factId === factId) === true
    if (!this.foldedHere_.has(factId) && kept === undefined && !ahead) {
      // It rests on a step that waits: it waits with it
      return this.#parts.work.interrupted_.has(found.domain) ? { factId, domain: found.domain, basis: 'pending', claimers: [], steps: [] } : null
    }
    const steps: DerivationStep[] = kept !== undefined ? [...kept] : []
    for (const [execKey, table] of kept !== undefined ? [] : found.steps) {
      const step = table.step(execKey)
      if (step !== undefined) steps.push(step)
    }
    steps.sort((a, b) => a.drvHash < b.drvHash ? -1 : a.drvHash > b.drvHash ? 1 : 0)
    const basis = FACT_BASIS_ORDER.find(b => steps.some(s => s.basis === b)) ?? 'executed'
    const claimers = [...new Set(steps.flatMap(s => s.claimers))].sort()
    const proofRef = steps.find(s => s.proofRef !== undefined)?.proofRef
    return { factId, domain: found.domain, basis, claimers, ...(proofRef === undefined ? {} : { proofRef }), steps }
  }

  /** Entries this session folded itself. */
  readonly foldedHere_ = new Set<string>()
  /** Steps of entries kept folded from before a reopen (`LogFoldSnapshot.steps`), until folded again. */
  readonly keptSteps_ = new Map<string, readonly DerivationStep[]>()
  /** The answers those steps used (`readsRoot`, `outputRoot`), until the entry is folded again. */
  readonly keptOutputs_ = new Map<string, readonly KeptOutput[]>()

  /** The steps of `items` as a fold snapshot keeps them. */
  keepSteps_(items: readonly FoldItem[]): KeptFactSteps {
    const claimers: string[] = []
    const index = new Map<string, number>()
    const at = (c: string) => { let i = index.get(c); if (i === undefined) { index.set(c, i = claimers.length); claimers.push(c) } return i }
    const facts: Record<string, KeptFactSteps['facts'][string]> = {}
    for (const { id } of items) {
      const a = this.foldedHere_.has(id) ? this.factAttestation(id) : null
      const steps = a !== null ? a.steps : this.keptSteps_.get(id)
      if (steps === undefined || steps.length === 0) continue
      // The answer each step used, so a warm reopen holds it without folding again
      const answers = new Map<string, { readonly readsRoot: string; readonly outputRoot: string }>()
      if (a !== null) {
        for (const execKey of this.factSteps_.get(id)?.keys() ?? []) {
          const answer = this.#parts.tables.answers_.get(execKey)
          if (answer !== undefined) answers.set(answer.keys.drvHash, answer)
        }
      } else for (const o of this.keptOutputs_.get(id) ?? []) answers.set(o.drvHash, o)
      facts[id] = steps.map(s => {
        const answer = answers.get(s.drvHash)
        return {
          drvHash: s.drvHash, basis: s.basis, claimers: s.claimers.map(at), ...(s.proofRef === undefined ? {} : { proofRef: s.proofRef }),
          ...(answer === undefined ? {} : { readsRoot: answer.readsRoot, outputRoot: answer.outputRoot }),
        }
      })
    }
    return { claimers, facts }
  }

  /** Take the steps a restored fold snapshot kept (a malformed entry is skipped). */
  restoreSteps_(kept: KeptFactSteps | undefined): void {
    if (kept === undefined || typeof kept !== 'object' || !Array.isArray(kept.claimers)) return
    const claimer = (i: unknown): string[] => typeof i === 'number' && typeof kept.claimers[i] === 'string' ? [kept.claimers[i]] : []
    for (const [id, steps] of Object.entries(kept.facts ?? {}) as [string, unknown][]) {
      if (!Array.isArray(steps)) continue
      const out: DerivationStep[] = []
      const outputs: KeptOutput[] = []
      for (const raw of steps as unknown[]) {
        const s = raw as { readonly drvHash?: unknown; readonly basis?: unknown; readonly claimers?: unknown; readonly proofRef?: unknown; readonly readsRoot?: unknown; readonly outputRoot?: unknown } | null
        if (s === null || typeof s !== 'object' || typeof s.drvHash !== 'string' || typeof s.basis !== 'string' || !STEP_BASES.has(s.basis)) continue
        out.push({ drvHash: s.drvHash, basis: s.basis as DerivationStep['basis'], claimers: Array.isArray(s.claimers) ? (s.claimers as unknown[]).flatMap(claimer) : [],
          ...(typeof s.proofRef === 'string' ? { proofRef: s.proofRef } : {}) })
        if (typeof s.readsRoot === 'string' && typeof s.outputRoot === 'string') outputs.push({ drvHash: s.drvHash, basis: s.basis as DerivationStep['basis'], readsRoot: s.readsRoot, outputRoot: s.outputRoot })
      }
      this.keptSteps_.set(id, out)
      if (outputs.length > 0) this.keptOutputs_.set(id, outputs)
      else this.keptOutputs_.delete(id)
    }
  }

  /**
   * Run here every claimed answer behind a topic, a domain or the whole log (the user's Verify),
   * whatever the verification policy. A claim the run contradicts is reported
   * (`derivationEvidence`) and its domain folds again. Returns how many answers it ran and how many
   * of them it overturned. A replica that never executes (`claims-only`) runs nothing.
   */
  async verify(target: DemandTarget = {}): Promise<{ readonly verified: number; readonly overturned: number; readonly fuel: number }> {
    let verified = 0, overturned = 0
    const fuelBefore = this.#parts.meter.snapshot().fuel
    // An entry's Verify runs the claimed answers its fold used, and only those
    const ofFact = target.factId === undefined ? null : await this.#foldedStepsOf(target.factId)
    for (const domain of [...this.#parts.tables.derivationTables_.keys()].sort()) {
      if (target.domain !== undefined && domain !== target.domain) continue
      if (ofFact != null && domain !== ofFact.domain) continue
      await this.#parts.folding.withDomainLock_(domain, async () => {
        for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) {
          if (!table.executes || !table.hasClaimed) continue
          if (target.topic !== undefined && !this.#parts.tables.tableAnswers_(table, domain, target.topic)) continue
          if (ofFact != null && ![...ofFact.steps.values()].includes(table)) continue
          // One tally across the reruns after a fetch: a step verified before the fault stays counted
          const tally: VerifyTally = { verified: 0, overturned: [] }
          const run = await this.withContent_(() => table.verifyClaimed(ofFact == null ? undefined : a => ofFact.steps.get(a.keys.execKey) === table, tally))
          verified += run.verified + run.overturned.length
          overturned += run.overturned.length
        }
        if (!this.#parts.tables.overturnedDomains_.has(domain)) return
        await this.#parts.earlier.foldAnew_(domain)
        this.#parts.tables.overturnedDomains_.delete(domain)
        this.#parts.life.notifyChange_([domain])
      })
    }
    return { verified, overturned, fuel: this.#parts.meter.snapshot().fuel - fuelBefore }
  }

  /**
   * Check again the proofs behind an entry, a topic, a domain or the whole log (the user's "check the
   * proof"): each proven answer is adopted anew with this replica's verifier. One that no longer
   * verifies is dropped, and its domain folds again (the step is answered another way).
   */
  async checkProofs(target: DemandTarget = {}): Promise<{ readonly checked: number; readonly failed: number }> {
    let checked = 0, failed = 0
    const ofFact = target.factId === undefined ? null : await this.#foldedStepsOf(target.factId)
    for (const domain of [...this.#parts.tables.derivationTables_.keys()].sort()) {
      if (target.domain !== undefined && domain !== target.domain) continue
      if (ofFact != null && domain !== ofFact.domain) continue
      await this.#parts.folding.withDomainLock_(domain, async () => {
        let dropped = 0
        for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) {
          if (target.topic !== undefined && !this.#parts.tables.tableAnswers_(table, domain, target.topic)) continue
          const run = await this.withContent_(() => table.recheckProofs(ofFact == null ? undefined : k => ofFact.steps.get(k) === table))
          checked += run.checked
          failed += run.failed
          dropped += run.failed
        }
        if (dropped === 0) return
        await this.#parts.earlier.foldAnew_(domain)
        this.#parts.life.notifyChange_([domain])
      })
    }
    return { checked, failed }
  }

  /**
   * Run `work` (executing derivations outside a fold: verification), fetching from the log the
   * content it reaches for and does not hold, as the fold does, and running it again. A replica that
   * trusted a claim holds none of the step's program or state until it runs the step here. A node
   * the log does not hold, or one already fetched for, fails the work.
   */
  async withContent_<T>(work: () => Promise<T>): Promise<T> {
    const tried = new Set<string>()
    for (;;) {
      try { return await work() } catch (err) {
        const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly within?: unknown; readonly nodes?: unknown } : {}
        // What is read of a larger tree comes with all of it, in one round trip
        const within = rec.code === 'MISSING_DEPENDENCY' && typeof rec.within === 'string' ? rec.within : null
        // Nodes read alone (a run's package roots) come alone, in one round trip
        const alone = (err instanceof FoldInterruptedError ? err.nodes
          : rec.code === 'MISSING_DEPENDENCY' && Array.isArray(rec.nodes) && (within === null || tried.has(within)) ? rec.nodes as readonly string[] : []).filter(h => !tried.has(`alone:${h}`))
        if (alone.length > 0 && tried.size < 4096) {
          // Under their own keys: a later read of such a package whole still fetches its tree
          for (const h of alone) tried.add(`alone:${h}`)
          await this.#parts.content.fetchContent(alone, undefined, { links: false })
          continue
        }
        const missing = err instanceof FoldInterruptedError && err.reason === 'missing-content' ? [...err.missing, ...err.trees]
          : rec.code === 'MISSING_DEPENDENCY' && typeof rec.hash === 'string' ? [within ?? rec.hash] : []
        const fresh = missing.filter(h => !tried.has(h))
        if (fresh.length === 0 || tried.size >= 4096) throw err
        for (const h of fresh) tried.add(h)
        await this.#parts.content.fetchContent(fresh)
      }
    }
  }

  /** The derivation answers this replica holds, by derivation: the output it uses and how it knows it. */
  derivationOutputs(): readonly { readonly drvHash: string; readonly outputRoot: string; readonly readsRoot: string; readonly basis: DerivationAnswer['basis'] }[] {
    const out = new Map<string, { readonly drvHash: string; readonly outputRoot: string; readonly readsRoot: string; readonly basis: DerivationAnswer['basis'] }>()
    for (const a of this.#parts.tables.answers_.values()) out.set(`${a.keys.drvHash}:${a.readsRoot}`, { drvHash: a.keys.drvHash, outputRoot: a.outputRoot, readsRoot: a.readsRoot, basis: a.basis })
    // A fold kept from before a reopen holds the answers it used without folding again
    for (const [factId, kept] of this.keptOutputs_) {
      if (this.foldedHere_.has(factId)) continue
      for (const o of kept) {
        const key = `${o.drvHash}:${o.readsRoot}`
        if (!out.has(key)) out.set(key, { drvHash: o.drvHash, outputRoot: o.outputRoot, readsRoot: o.readsRoot, basis: keptAnswerBasis(o.basis) })
      }
    }
    return [...out.values()]
      .sort((a, b) => a.drvHash < b.drvHash ? -1 : a.drvHash > b.drvHash ? 1 : a.readsRoot < b.readsRoot ? -1 : a.readsRoot > b.readsRoot ? 1 : 0)
  }

  /** Under the domain lock, resolve pending steps and run the claimed answers the verification policy picks, before a result leaves (`verifyForRelease`). */
  verifyForRelease_(domain: string, release: 'final' | 'checkpoint' = 'final'): Promise<boolean> {
    return verifyForRelease(this.#parts.claims.derivationAccess_, domain, release)
  }
}

/** What `LogSession` hands on to `SessionSteps`. */
export type SessionStepsCalls = Pick<SessionSteps, 'pendingDerivations' | 'resolvePending' | 'attestation' | 'factAttestation' | 'verify' | 'derivationOutputs' | 'checkProofs'>
