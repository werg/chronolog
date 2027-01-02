import { computeTotalFuel, DEFAULT_COST_SCHEDULE, FoldInterruptedError, meteredUsage } from '@chronolog/kernel'
import type { DerivationAnswer, DerivationTable, SettledAnswer } from '@chronolog/materializer/derivation-table'
import type { JsonValue } from '@chronolog/protocol'
import type { BindRegister } from './authority-registers.js'
import { domainLabel } from './domain-records.js'
import { bindingDerivations, isDeterministicSandboxCode } from './log-programs.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase, SessionModules } from './log-session-parts.js'
import type { SessionSteps } from './log-session-steps.js'
import type { DerivationEvidence } from './log-session-types.js'

/** What `SessionTables` uses of the session. */
export interface SessionTablesParts extends Pick<SessionBase, 'deriveOptions' | 'entries' | 'logId' | 'meter' | 'now' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host'>
  readonly claims: Pick<SessionClaims, 'abortable_' | 'askForClaims_' | 'buildsFor_' | 'claimAllowed_' | 'claimsFromMs_' | 'demand' | 'derivationClaims_' | 'derivations_' | 'ensureDerivations_' | 'fetchClaimNodes_' | 'fetchForRun_' | 'noteSpeed_' | 'othersFact_' | 'owed_' | 'waitsForAuthor_' | 'whenDue_'>
  readonly steps: Pick<SessionSteps, 'factSteps_'>
  readonly idle: Pick<SessionIdle, 'idleAdvice_' | 'idleImage_' | 'idleProgram_'>
  readonly content: Pick<SessionContent, 'blobOf_' | 'fetchContent' | 'imageNamed'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly domains: Pick<SessionDomains, 'engines_' | 'specs_'>
}

/** The derivation tables of the programs that run here, and the answers they gave. */
export class SessionTables {
  readonly #parts: SessionTablesParts

  constructor(parts: SessionTablesParts) {
    this.#parts = parts
  }

  /** The program each derivation table answers for (one per domain and program: topics bound alike share it). */
  readonly #tablePrograms = new WeakMap<object, string>()

  /** Whether a derivation table answers for `topic`: it is bound to its program. */
  tableAnswers_(table: object, domain: string, topic: string): boolean {
    const hash = this.#tablePrograms.get(table)
    return hash !== undefined && this.#parts.domains.engines_.get(domain)?.getBinding(topic) === hash
  }

  /** The topics of `domain` a derivation table answers for: those bound to its program. */
  tableTopics_(table: object, domain: string): readonly string[] {
    const hash = this.#tablePrograms.get(table)
    const bound = this.#parts.domains.engines_.get(domain)?.topicPrograms()
    return hash === undefined || bound === undefined ? [] : [...bound].flatMap(([topic, h]) => h === hash ? [topic] : [])
  }

  /** The latest derivation answer this replica learned for a descriptor (`cas:sha256-…`): what a run of it read last. */
  latestAnswer_(fn: string): DerivationAnswer | undefined {
    return this.latestAnswers_.get(fn)
  }

  /** Every derivation answer this replica's folds learned, and how it knows it (`basis`: executed, claimed or proven). */
  derivationAnswers(): readonly SettledAnswer[] {
    return [...this.answers_.values()]
  }

  /** Derivation answers this session's folds learned, by execution key: how each is known (executed or claimed). */
  readonly answers_ = new Map<string, SettledAnswer>()
  /** The latest of them for each descriptor, whole (`latestAnswer`). */
  readonly latestAnswers_ = new Map<string, DerivationAnswer>()

  readonly overturnedDomains_ = new Set<string>()

  /** Each domain's derivation tables (one per granted binding). */
  readonly derivationTables_ = new Map<string, Set<DerivationTable>>()
  /** What claims this session saw contradicted: disputes, equivocations, overturned answers. */
  readonly evidence_: DerivationEvidence[] = []

  /** Claims this session found contradicted (the evidence a challenge carries), oldest first. */
  get derivationEvidence(): readonly DerivationEvidence[] {
    return [...this.evidence_]
  }

  /** Claims this device disproved by running them, kept in the store: never taken again. */
  readonly disproved_ = new Set<string>()

  privateContentBridge: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
  } | null = null

  /** What opens content that people sealed (wired by `LogApplicationSession`). */
  setPrivateContentBridge(bridge: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
  } | null): void {
    this.privateContentBridge = bridge
  }

  /** The derivation table that the program of `binding` runs with, where it has steps of its own. */
  async deriveHost_(binding: BindRegister, modules: SessionModules): Promise<DerivationTable | undefined> {
    const derive = this.#parts.deriveOptions
    const descriptors = bindingDerivations(binding)
    if (descriptors === null) return undefined
    await this.#parts.claims.ensureDerivations_()
    const claims = this.#parts.claims.derivationClaims_!
    const label = domainLabel(this.#parts.domains.specs_.get(binding.domain))
    const isPrivate = label !== 'public'
    const evidence = (e: DerivationEvidence) => { this.evidence_.push(e) }
    const table: DerivationTable = new this.#parts.claims.derivations_!.DerivationTable({
      cas: modules.cas,
      partition: isPrivate ? 'private' : 'public',
      memoScope: label ?? 'public',
      ...(isPrivate ? {
        privateContent: {
          get: ref => this.privateContentBridge ? this.privateContentBridge.get(ref) : Promise.reject(new FoldInterruptedError({ reason: 'host-fault', detail: 'PRIVATE_CONTENT_UNAVAILABLE' })),
        },
      } : {}),
      sandbox: modules.sandbox,
      allowed: new Set(descriptors),
      // Private domains honor configured derive policy (e.g. `derive: 'submitters'` adopts sealed
      // private execution claims inside encrypted entries and falls back to local execution otherwise).
      policy: derive?.policy ?? { mode: 'execute' },
      ...(derive?.processProofs === undefined ? {} : { processProofs: derive.processProofs }),
      proofs: drvHash => claims.proofs(drvHash, label),
      claims: drvHash => claims.claims(drvHash, label).filter(c => this.#parts.claims.claimAllowed_(c)),
      // Another device's step stays unexecuted for a while where its author may spare this device the run
      ...(derive?.policy.mode !== 'trust' ? {} : { defer: {
        now: this.#parts.now,
        // Not while the user acts on a topic the table answers for: its steps run as they fold
        forMs: (factId: string | undefined, cold: boolean): number =>
          factId === undefined || !this.#parts.claims.othersFact_(binding.domain, factId) || this.#parts.claims.demand.actsOn(binding.domain, this.tableTopics_(table, binding.domain))
            ? 0 : this.#parts.claims.waitsForAuthor_(binding.domain, factId, cold),
      } }),
      fetchClaimNodes: (hashes, sealed) => this.#parts.claims.fetchClaimNodes_(binding.domain, hashes, sealed),
      fetchMissing: missing => this.#parts.claims.fetchForRun_(modules.cas, binding.domain, missing),
      imageNamed: hash => this.#parts.content.imageNamed(hash),
      builds: this.#parts.claims.buildsFor_(binding.domain, binding.topics),
      fetchProgram: async ref => {
        const node = await modules.cas.get(ref.slice('cas:sha256-'.length), 'public')
        // The program and packages with all they link: about one answer per byte budget
        if (node !== null) await this.#parts.content.fetchContent(node.links)
      },
      // A run's program, package roots, checkpoint metadata/adaptive memory, and earlier drive files
      // (DerivationTable restricts private domains to public program/image/package hashes only)
      prefetchRun: (hashes, request) => this.#parts.content.fetchContent(hashes, undefined,
        { isPublic: !isPrivate, ...(request?.links === false ? { links: false } : request?.closure !== undefined ? { closure: request.closure } : {}) }),
      ...(this.#parts.host.host?.fetchBlob !== undefined ? {
        fetchBlob: (rootHash: string, opts?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) =>
          this.#parts.content.blobOf_(this.#parts.host.host!, rootHash, opts),
      } : {}),
      onHostHolds: hashes => { for (const h of hashes) this.#parts.host.at_.holds.add(h) },
      earlierAnswer: fn => this.latestAnswer_(fn),
      // What this device runs to prepare its own write can be aborted (`submit` with a signal).
      abortFor: factId => factId === undefined ? undefined : this.#parts.claims.abortable_.get(factId),
      ...(derive?.runLane === undefined ? {} : { runLane: derive.runLane }),
      logId: this.#parts.logId,
      isDeterministicCode: isDeterministicSandboxCode,
      onRun: () => this.#parts.meter.add('instantiations'),
      onUsage: (usage, ms) => { this.#parts.meter.add('fuel', computeTotalFuel(meteredUsage(usage), DEFAULT_COST_SCHEDULE)); this.#parts.claims.noteSpeed_(usage, ms) },
      onVerify: () => this.#parts.meter.add('verifiedSteps'),
      onPending: (_, forMs) => { this.#parts.meter.add('pendingSteps'); this.#parts.claims.askForClaims_(); this.#parts.claims.whenDue_(forMs) },
      ...(isPrivate ? {} : {
        onResumeAdvice: hotPages => this.#parts.idle.idleAdvice_(binding, table, hotPages),
        onBlindResume: (root, memoryBytes) => this.#parts.idle.idleImage_(root, memoryBytes),
      }),
      onAnswer: a => {
        this.#parts.meter.add(a.basis === 'executed' ? 'executedSteps' : a.basis === 'claimed' ? 'trustedSteps' : 'provenSteps')
        // A process this replica follows by claims: its program may come while idle
        if (!isPrivate && a.basis === 'claimed' && a.profile === 'wasi-proc-v3') this.#parts.idle.idleProgram_(binding, a.request.fn)
        this.answers_.set(a.keys.execKey, this.#parts.claims.derivations_!.settledAnswer(a))
        // The latest is the last
        this.latestAnswers_.delete(a.request.fn)
        this.latestAnswers_.set(a.request.fn, a)
      },
      onUse: (a, factId) => {
        // What a simulation or a branch runs is for no entry of the log
        const entry = factId === undefined ? undefined : this.#parts.entries.known.get(binding.domain)?.get(factId)
        if (factId === undefined || entry === undefined) return
        let steps = this.#parts.steps.factSteps_.get(factId)
        if (steps === undefined) this.#parts.steps.factSteps_.set(factId, steps = new Map<string, DerivationTable>())
        steps.set(a.keys.execKey, table)
        if (a.basis !== 'executed') return
        this.#parts.claims.owed_.ran(JSON.stringify([binding.domain, a.keys.execKey]), { domain: binding.domain, answer: a, factId, by: entry.by, forLater: entry.head.at! >= this.#parts.claims.claimsFromMs_ })
      },
      onDispute: d => evidence({ kind: 'dispute', domain: binding.domain, topic: binding.topics[0]!, drvHash: d.drvHash, outputs: d.outputs }),
      onEquivocation: (signerHex, drvHash, readsRoot) => evidence({ kind: 'equivocation', domain: binding.domain, topic: binding.topics[0]!, drvHash, signerHex, readsRoot }),
      isDisproved: key => this.disproved_.has(key),
      onOverturn: o => {
        this.#parts.meter.add('overturnedSteps')
        // Kept, so a reopened replica never shows the false answer again before verifying
        this.disproved_.add(o.disproof)
        this.#parts.store?.putDisproof({ disproof: o.disproof, domain: binding.domain, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, claimers: o.claimers })
        // Verification can stop on the next answer. Invalidate now, before that await.
        this.#parts.live.dropFolds_(binding.domain)
        this.overturnedDomains_.add(binding.domain)
        evidence({ kind: 'overturn', domain: binding.domain, topic: binding.topics[0]!, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, executedOutputRoot: o.executedOutputRoot, claimers: o.claimers })
      },
    })
    let tables = this.derivationTables_.get(binding.domain)
    if (tables === undefined) this.derivationTables_.set(binding.domain, tables = new Set())
    tables.add(table)
    this.#tablePrograms.set(table, binding.programHash)
    return table
  }
}

/** What `LogSession` hands on to `SessionTables`. */
export type SessionTablesCalls = Pick<SessionTables, 'derivationAnswers' | 'derivationEvidence' | 'setPrivateContentBridge' | 'privateContentBridge'>
