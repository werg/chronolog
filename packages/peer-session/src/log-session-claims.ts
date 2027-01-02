import { claimedBy, claimAllowed, commandTopics, type DerivationModule, ensureDerivations, ingestClaims, type LogSessionDerivationsAccess, policyFor, sampled, strictest } from './log-session-derivations.js'
import { CLAIMS_LATEST_MS, ASKED_MS, type ClaimAsk, claimAsk, type ClaimPeers, CLAIMS_TOGETHER_MOST_MS, type ClaimsTaken, OwedClaims, waitsForClaim } from './claims-needed.js'
import { isJoined } from './datalog-authority.js'
import { type PrincipalId, reportFault, templateOf } from '@chronolog/canonical'
import { claimsIn } from '@chronolog/derivations'
import { computingFuel, DEFAULT_COST_SCHEDULE, type LogEntry, meteredUsage, type UsageVector } from '@chronolog/kernel'
import type { DerivationClaimIndex, MissingContent, ProgramBuildClaim, ProgramBuilds, SettledAnswer, WasmContinuationCompileOptions } from '@chronolog/materializer/derivation-table'
import type { JsonValue } from '@chronolog/protocol'
import { type ContentAddressedStore, parseCasRef, tryParseCasRef } from '@chronolog/records'
import { domainLabel } from './domain-records.js'
import { DueWork } from './due-work.js'
import { LogDemand } from './log-demand.js'
import { bindingDerivations } from './log-programs.js'
import { resultRoots } from './log-result-nodes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import { authoring } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionReads } from './log-session-reads.js'
import type { SessionSteps } from './log-session-steps.js'
import type { SessionTables } from './log-session-tables.js'
import type { SessionWriting } from './log-session-writing.js'

/** Shorter runs say little about how fast this device computes: most of their time is taken by what comes before them. */
const SPEED_RUN_MS = 200

/** Whether an entry says what its author's run found. */
export const claimed = ({ notes }: LogEntry): boolean => notes.some(({ relation }) => relation === 'claim')

/** What a run computed, where it says so. */
function fuelRun({ usage, output }: SettledAnswer & { readonly output?: JsonValue }): number | undefined {
  const used = usage ?? (output as { readonly usage?: UsageVector } | null)?.usage
  return used === undefined ? undefined : computingFuel(meteredUsage(used), DEFAULT_COST_SCHEDULE)
}

/** What `SessionClaims` uses of the session. */
export interface SessionClaimsParts extends Pick<SessionBase, 'claimed' | 'deriveOptions' | 'entries' | 'identity' | 'logId' | 'modulePrograms' | 'now' | 'options' | 'states' | 'store'> {
  readonly guests: Pick<SessionGuests, 'guestCredentialNotes'>
  readonly tables: Pick<SessionTables, 'answers' | 'derivationTables' | 'evidence' | 'latestAnswers' | 'overturnedDomains' | 'tableAnswers' | 'tableTopics'>
  readonly steps: Pick<SessionSteps, 'actOnPending' | 'checkProofs' | 'factSteps' | 'resolvePending' | 'resolvePendingNow' | 'untilFolded' | 'verify' | 'withContent'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'fetchContentInto'>
  readonly programs: Pick<SessionPrograms, 'bindings' | 'syncBindings' | 'trialOf'>
  readonly reads: Pick<SessionReads, 'hasTopic'>
  readonly authority: Pick<SessionAuthority, 'view'>
  readonly work: Pick<SessionFoldWork, 'fold' | 'pendingSteps' | 'retries'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine' | 'settledHistory' | 'withDomainLock'>
  readonly live: Pick<SessionLiveFolds, 'heldByOwn' | 'nextFoldMove'>
  readonly earlier: Pick<SessionOwnBases, 'domainOfFact' | 'foldAnew'>
  readonly writing: Pick<SessionWriting, 'authoringAccess'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines' | 'readRules' | 'specOf' | 'specs'>
  readonly life: Pick<SessionLife, 'closing' | 'notifyChange' | 'whileOpen'>
}

/** Claims of what programs answered: which are taken, asked for, waited for and made, and what this device needs now (`demand`). */
export class SessionClaims {
  readonly #parts: SessionClaimsParts

  constructor(parts: SessionClaimsParts) {
    this.#parts = parts
    this.claimsFromMs = parts.now() - CLAIMS_LATEST_MS
    this.#claimBacklog = parts.options.modules === undefined ? null : []
    this.owed = new OwedClaims({
      id: parts.identity.id, now: parts.now, online: () => this.claimPeers?.online() ?? null,
      mayClaim: id => parts.authority.view === null || (isJoined(parts.authority.view.latest().registers, id) && parts.authority.view.canDecideDerivation(id, Number.MAX_SAFE_INTEGER)),
      claimedBy: run => claimedBy(this.derivationAccess, run),
    })
  }

  /**
   * What this device's user needs now: leases that observe or act on domains and topics
   * (`demand.observe({ topic })`, `lease.act()`, `demand.verify(target)`). Acting runs the steps the
   * target rests on that wait for a claim now, and later ones as they fold.
   */
  readonly demand: LogDemand = new LogDemand({
    domainOf: target => {
      const named = target.topic ?? target.domain, domain = target.factId !== undefined ? this.#parts.earlier.domainOfFact(target.factId) : named === undefined ? undefined : this.#parts.domains.domainOf(named)
      const nowhere = target.topic !== undefined && this.#parts.domains.readRules && !this.#parts.reads.hasTopic(target.topic)
      if (domain === undefined || nowhere || (target.domain !== undefined && this.#parts.domains.domainOf(target.domain) !== domain) || !this.#parts.domains.specs.has(domain)) {
        throw new Error(`DEMAND_UNKNOWN_TARGET:${target.factId ?? target.topic ?? target.domain ?? ''}`)
      }
      return domain
    },
    acted: (domain, topic) => this.#parts.folding.withDomainLock(domain, async () => {
      const hashes = new Set<string>()
      for (const table of this.#parts.tables.derivationTables.get(domain) ?? []) {
        if (!table.hasPending || (topic !== undefined && !this.#parts.tables.tableAnswers(table, domain, topic))) continue
        for (const h of table.pending()) hashes.add(h)
      }
      if (hashes.size > 0) await this.#parts.steps.resolvePendingNow(domain, [...hashes])
      // What the target rests on besides, as for a write here
      await this.#parts.steps.actOnPending(domain, topic === undefined ? undefined : this.#parts.steps.untilFolded(domain, [topic]))
    }),
    verify: target => this.#parts.steps.verify(target),
    checkProof: target => this.#parts.steps.checkProofs(target),
  })

 // `${group}@${epoch}` -> this member's pseudonym seed
  /** Execution claims in the entries this session knows, by derivation (`chronolog:derive`). */
  derivationClaims: DerivationClaimIndex | null = null
  /** Claim-carrying entries indexed by factId so replica claim filtering can verify guest credentials and withdrawals. */
  readonly claimFacts = new Map<string, { readonly domain: string; readonly entry: LogEntry; readonly timeMs: number }>()
  /** Entries seen before the derivation module loaded (`ensureDerivations` indexes them then). */
  #claimBacklog: { readonly entry: LogEntry; readonly label: string }[] | null = null
  derivations: DerivationModule | null = null

  // The first missing execution result can bring its siblings with it. Bound this
  // index to recent public evidence and never traverse process-memory trees.
  readonly #claimGroups = new Map<string, readonly string[]>()

  /** `sealed`: of a private `domain`, where claimers say that copies lie. */
  async fetchClaimNodes(domain: string, hashes: readonly string[], sealed: readonly (readonly [string, string])[] = []): Promise<void> {
    if (sealed.length > 0) return this.#parts.states.openClaimed(domain, sealed)
    const isPublic = domainLabel(this.#parts.domains.specs.get(domain)) === 'public'
    const group = hashes.length > 0 && hashes.length < 24 ? this.#claimGroups.get(hashes[0]!) : undefined
    if (group && hashes.every(h => group.includes(h))) {
      const batch = [...new Set([...hashes, ...group])].slice(0, 24)
      if (batch.length > hashes.length) {
        try { await this.#parts.content.fetchContent(batch, undefined, { links: false, isPublic }); return }
        catch { /* An absent sibling must not block a required node. */ }
      }
    }
    await this.#parts.content.fetchContent(hashes, undefined, { links: false, isPublic })
  }

  /** What a run in `domain` lacks: the run waits for it. What nobody gives, or the service may not be asked for, its fold asks for once more. */
  async fetchForRun(cas: ContentAddressedStore, domain: string, missing: MissingContent, signal?: AbortSignal): Promise<void> {
    const isPublic = domainLabel(this.#parts.domains.specs.get(domain)) === 'public', hashes = 'tree' in missing ? [missing.tree] : missing.nodes
    // The run may be a trial's, which may have the name from a private domain
    if (isPublic) await this.#parts.states.refuseForeign(hashes)
    await this.#parts.content.fetchContentInto(cas, hashes, { isPublic, ...('tree' in missing ? {} : { links: false }), ...(signal === undefined ? {} : { signal }) })
  }

  /** Brings single nodes that a live run of `topic` lacks here (`openLiveTopic`), by the rules for a step of the log. */
  async fetchForTopic(topic: string, nodes: readonly string[]): Promise<void> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas !== undefined) await this.fetchForRun(cas, this.#parts.domains.domainOf(topic), { nodes })
  }

  /** Index an entry's execution claims (kept until the derivation module loads). */
  ingestClaims(domain: string, entry: LogEntry): void {
    ingestClaims(this.derivationAccess, domain, entry)
    if (claimed(entry)) this.#parts.work.retries.lift(domain)
    const group = domainLabel(this.#parts.domains.specs.get(domain)) === 'public' ? resultRoots([entry]) : []
    if (group.length > 2) {
      for (const hash of group) this.#claimGroups.set(hash, group)
      while (this.#claimGroups.size > 1024) this.#claimGroups.delete(this.#claimGroups.keys().next().value!)
    }
    // A claim for a step left pending here: the domain folds again from the entry that waits on it
    const drvHashes = claimsIn(entry).map(claim => claim.derivationHash)
    if (drvHashes.length === 0) return
    for (const [domain, tables] of this.#parts.tables.derivationTables) {
      for (const table of tables) {
        if (!table.hasPending) continue
        if (drvHashes.flatMap(h => table.forgetPending(h)).length > 0) {
          void this.#parts.folding.rebuildDomainEngine(domain).then(() => this.#parts.life.notifyChange([domain]), () => {})
        }
      }
    }
  }

  /** Builds this device made (build key to the stored program), kept in its store. */
  readonly ownBuilds = new Map<string, string>()
  /** The build a run's pinned packages named for a key (`ProgramBuilds.find`), to compare one made here with. */
  readonly #pinnedBuilds = new Map<string, string>()

  /**
   * The builds (`ProgramBuilds`, keyed by `buildKey`) a run for `topic` of `domain` takes instead
   * of compiling: a side module's `dlopen`, a main or job program, a sliced run's `io` build, a
   * pip-installed extension.
   *  - `find`: this device's own build, else, under `trust`, the program that enough trusted
   *    signers (`threshold`, `derivation_deciders`) claimed alike; claims that disagree are not
   *    taken. The verification policy (`modules.derive.verify`, as for a checkpoint: lazy unless
   *    set) picks claimed builds to compile anyway.
   *  - `built`: keep a build made here (local store), report a claim it contradicts
   *    (`derivationEvidence`, `overturn`), and claim it on a public domain with the next runs that
   *    this device claims there (`OwedClaims`).
   *  - `claims`: who claimed which build of a key (signers allowed to claim, trusted or not), one
   *    entry per signer and build at its earliest claim, earliest first.
   * The caller checks what it takes against the key (`isContinuationBuildOf`).
   */
  async programBuilds(topic: string): Promise<ProgramBuilds> {
    await this.ensureDerivations()
    const domain = this.#parts.domains.domainOf(topic)
    return this.buildsFor(domain, [topic, templateOf(topic, domain) ?? topic])
  }

  /**
   * The continuation program `compileWasmContinuation(source, compile)` gives, taken from
   * `programBuilds` when it holds it (fetched from the log as needed and checked) and compiled,
   * kept and claimed otherwise. `compiled` says which.
   */
  async buildContinuation(topic: string, source: Uint8Array, compile: WasmContinuationCompileOptions) {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    const partition = domainLabel(this.#parts.domains.specOf(this.#parts.domains.domainOf(topic))) === 'public' ? 'public' as const : 'private' as const
    const builds = await this.programBuilds(topic)
    return this.derivations!.buildContinuationProgram({ cas, partition, source, compile, builds, fetch: async hashes => { await this.#parts.content.fetchContent(hashes) } })
  }

  /** `names`: what a binding names. The strictest check asked for any of them holds. */
  buildsFor(domain: string, names: readonly string[]): ProgramBuilds {
    const topic = names[0]!
    return {
      find: (key, pinned) => {
        const own = this.ownBuilds.get(key)
        if (own !== undefined) return own.slice('cas:sha256-'.length)
        // A pinned build is vouched for by the run's pin, on an executing replica too; a claimed one
        // only under `trust`. The verification policy may have this device build either again.
        if (pinned !== undefined) this.#pinnedBuilds.set(key, pinned)
        const claimed = pinned ?? this.#claimedBuild(key)?.outputRoot
        if (claimed === undefined) return undefined
        const policy = strictest(names.map(name => policyFor(this.#parts.deriveOptions?.verify, domain, name, 'checkpoint')))
        const seed = typeof policy === 'object' ? policy.seed ?? this.#parts.identity.publicKeyHex : ''
        if (policy === 'always' || (typeof policy === 'object' && sampled(seed, key, policy.sample))) return undefined
        return tryParseCasRef(claimed) ?? claimed
      },
      built: (key, programRef, format) => {
        const pinned = this.#pinnedBuilds.get(key)
        const claimed = this.#claimedBuild(key)
        if (pinned !== undefined && pinned !== programRef) {
          this.#parts.tables.evidence.push({ kind: 'overturn', domain, topic, drvHash: key, claimedOutputRoot: pinned, executedOutputRoot: programRef, claimers: [], pinned: true })
        }
        if (claimed !== null && claimed.outputRoot !== programRef) {
          this.#parts.tables.evidence.push({ kind: 'overturn', domain, topic, drvHash: key, claimedOutputRoot: claimed.outputRoot, executedOutputRoot: programRef, claimers: claimed.claimers })
        }
        this.ownBuilds.set(key, programRef)
        // The next page takes it from the store alone, so it has to be there. A failed write is said there
        const keep = (): void => { if (this.#parts.life.closing === null) this.#parts.store?.putBuild(key, programRef) }, cas = this.#parts.modulePrograms!.options.cas
        if (cas.storing) void cas.stored([parseCasRef(programRef)]).then(kept => { if (kept) keep() })
        else keep()
        if (domainLabel(this.#parts.domains.specOf(domain)) === 'public') this.owed.built(key, { domain, programRef, format })
      },
      own: key => this.ownBuilds.get(key)?.slice('cas:sha256-'.length),
      keep: (key, programRef) => {
        this.ownBuilds.set(key, programRef)
        const keep = (): void => { if (this.#parts.life.closing === null) this.#parts.store?.putBuild(key, programRef) }, cas = this.#parts.modulePrograms!.options.cas
        if (cas.storing) void cas.stored([parseCasRef(programRef)]).then(kept => { if (kept) keep() })
        else keep()
      },
      claims: key => {
        const first = new Map<string, ProgramBuildClaim>()
        for (const c of this.derivationClaims?.claims(key) ?? []) {
          if (c.runtime?.startsWith(this.derivations?.BUILD_FORMAT_PREFIX ?? '\0') !== true || !this.claimAllowed(c)) continue
          const id = `${c.signerHex}:${c.outputRoot}`
          const atMs = c.atMs ?? null
          const held = first.get(id)
          if (held === undefined || (atMs !== null && (held.atMs === null || atMs < held.atMs))) first.set(id, { signerHex: c.signerHex, outputRoot: c.outputRoot, atMs })
        }
        const order = (c: ProgramBuildClaim) => c.atMs ?? Number.MAX_SAFE_INTEGER
        return [...first.values()].sort((a, b) => order(a) - order(b) || (a.signerHex < b.signerHex ? -1 : a.signerHex > b.signerHex ? 1 : a.outputRoot < b.outputRoot ? -1 : 1))
      },
    }
  }

  /** The build `key` enough trusted signers claimed alike (`trust` only): null with none, or with claims that disagree. */
  #claimedBuild(key: string): { readonly outputRoot: string; readonly claimers: readonly string[] } | null {
    const policy = this.#parts.deriveOptions?.policy
    if (policy === undefined || policy.mode !== 'trust') return null
    const byOutput = new Map<string, Set<string>>()
    for (const c of this.derivationClaims?.claims(key) ?? []) {
      if (c.runtime?.startsWith(this.derivations?.BUILD_FORMAT_PREFIX ?? '\0') !== true || !this.claimAllowed(c)) continue
      if (policy.trustedSigners !== '*' && !policy.trustedSigners.has(c.signerHex)) continue
      let signers = byOutput.get(c.outputRoot)
      if (signers === undefined) byOutput.set(c.outputRoot, signers = new Set())
      signers.add(c.signerHex)
    }
    const only = byOutput.size === 1 ? [...byOutput][0]! : null
    return only !== null && only[1].size >= policy.threshold ? { outputRoot: only[0], claimers: [...only[1]].sort() } : null
  }

  /** Whether `factId` is an entry of `domain` another device signed (one this replica may leave pending). */
  othersFact(domain: string, factId: string): boolean {
    const entry = this.#parts.entries.known.get(domain)?.get(factId)
    return entry !== undefined && entry.by !== this.#parts.identity.id
  }

  /** Who else is there, for `claims-needed.ts`. Null: nobody can know. */
  claimPeers: ClaimPeers | null = null
  #askedAt = Number.NEGATIVE_INFINITY

  /** What this device ran for entries of the log and could claim. */
  readonly owed: OwedClaims
  /** What it reads of entries older than this is history: nobody signs anything for having read it. */
  readonly claimsFromMs: number

  /** The device `by` waits for what others ran (`ClaimPeers.ask`). */
  claimsAsked(by: PrincipalId, ask: ClaimAsk): void {
    this.owed.asked(by, ask)
    this.claimsDue()
  }

  /** Others came or left (`ClaimPeers.online`). */
  claimPeersChanged(): void {
    this.owed.peersChanged()
    this.claimsDue()
  }

  askForClaims(): void {
    const policy = this.#parts.deriveOptions?.policy
    if (this.claimPeers === null || policy === undefined || policy.mode === 'execute' || this.#parts.now() - this.#askedAt < ASKED_MS / 2) return
    this.#askedAt = this.#parts.now()
    this.claimPeers.ask(claimAsk(policy.mode !== 'claims-only', policy.threshold, policy.trustedSigners, this.claimPeers.online()))
  }

  #computeSpeed: number | null = null

  noteSpeed(usage: UsageVector, ms: number): void {
    const fuel = computingFuel(meteredUsage(usage), DEFAULT_COST_SCHEDULE)
    if (ms >= SPEED_RUN_MS) this.#computeSpeed = Math.max(this.#computeSpeed ?? 0, fuel / ms)
  }

  /** For how long to leave the runs of the write `factId` to its author, who is there and makes them too (`claims-needed.ts`). */
  waitsForAuthor(domain: string, factId: string, cold: boolean): number {
    const entry = this.#parts.entries.known.get(domain)?.get(factId), policy = this.#parts.deriveOptions?.policy
    if (entry === undefined || policy?.mode !== 'trust' || policy.threshold > 1 || !(policy.trustedSigners === '*' || policy.trustedSigners.has(entry.by)) ||
      this.claimPeers?.online()?.has(entry.by) !== true || !this.claimAllowed({ signerHex: entry.by, factId })) return 0
    const wait = waitsForClaim(this.#expectedFuel(domain, commandTopics(entry)), this.#computeSpeed, cold)
    // One of long ago whose claim never came is not waited for again
    return this.#parts.now() - entry.head.at! < wait ? wait : 0
  }

  readonly due = new DueWork()

  /** Look again after `ms` whether a step that waits for its claim has to run here: no sync may come by then. */
  whenDue(ms: number): void {
    // Each has its own time: the first look decides nothing for the others
    this.due.in(`step ${Math.ceil(this.#parts.now() + ms)}`, ms + 1, () => { void this.#parts.life.whileOpen(() => this.resolveDuePending()).catch(() => undefined) })
  }

  /** What the programs of these topics are expected to compute, by what they last did here or where it was claimed; 0 where nobody knows. */
  #expectedFuel(domain: string, topics: readonly string[]): number {
    const bound = new Set(this.#parts.programs.bindings().filter(b => b.domain === domain && b.topics.some(topic => topics.includes(topic))).flatMap(b => bindingDerivations(b) ?? []))
    for (const [fn, answer] of [...this.#parts.tables.latestAnswers].reverse()) {
      const fuel = fuelRun(answer)
      if (bound.has(fn) && fuel !== undefined) return fuel
    }
    return 0
  }

  /** What the runs of the last `entries` final entries of `domain` computed: what a device that starts before them computes again. Of those this device folded since it opened. */
  tailFuel(domain: string, entries: number): number {
    if (entries <= 0) return 0
    let fuel = 0
    for (const { factId } of (this.#parts.folding.settledHistory.get(domain) ?? []).slice(-entries)) for (const execKey of this.#parts.steps.factSteps.get(factId)?.keys() ?? []) {
      const answer = this.#parts.tables.answers.get(execKey)
      if (answer !== undefined) fuel += fuelRun(answer) ?? 0
    }
    return fuel
  }

  /** Resolve pending steps that waited long enough for a claim, and those a lease acts on, on sync and when the time is over. */
  async resolveDuePending(): Promise<void> {
    // Who runs nothing waits on, and whoever could claim it may only have come by now
    if (this.#parts.deriveOptions?.policy.mode === 'claims-only' && [...this.#parts.tables.derivationTables.values()].some(tables => [...tables].some(t => t.hasPending))) this.askForClaims()
    for (const [domain, tables] of this.#parts.tables.derivationTables) {
      const due = [...tables].flatMap(t => t.hasPending ? t.pending(true) : [])
      // A long run of this device goes first, and no sync waits for that
      if (due.length > 0 && this.#parts.live.heldByOwn(domain)) { void this.#parts.life.whileOpen(() => this.#parts.steps.resolvePending(domain, due)).catch(reportFault); continue }
      if (due.length > 0) await this.#parts.steps.resolvePending(domain, due)
      // The user acts in this domain: its fold must not stop before what they act on, as for a write
      const acting = this.demand.held().filter(l => l.acting && l.domain === domain)
      if (acting.length > 0 && this.#parts.work.pendingSteps.has(domain)) {
        const topics = acting.flatMap(l => l.topic ?? [])
        await this.#parts.folding.withDomainLock(domain, () => this.#parts.steps.actOnPending(domain, topics.length < acting.length ? undefined : this.#parts.steps.untilFolded(domain, topics)))
      }
    }
  }

  /** Whether an indexed claim's signer held `decide` on the page (`canDecideDerivation`). */
  claimAllowed(claim: { readonly signerHex: string; readonly factId: string }): boolean {
    return claimAllowed(this.derivationAccess, claim)
  }

  /** Load `chronolog:derive` (once), and index the claims seen so far. */
  ensureDerivations(): Promise<void> {
    return ensureDerivations(this.derivationAccess)
  }

  /** Writes this device prepares that an abort may stop, by entry id (`simulate`). */
  readonly abortable = new Map<string, AbortSignal>()

  /** Per domain, how many bytes the runs were worth that this device left unclaimed since its last claim. */
  readonly #worthLeft = new Map<string, number>()

  readonly #claimedListeners = new Set<() => void>()

  /** When claims go out, by itself: `OwedClaims` says when. No sync sends them earlier. */
  claimsDue(): void {
    this.due.drop('claims')
    if (this.#parts.life.closing !== null || this.owed.size === 0) return
    const at = this.owed.dueAt(), ms = Math.max(0, at - this.#parts.now())
    if (at === Number.POSITIVE_INFINITY) return
    this.due.in('claims', ms, () => {
      this.#claim(() => this.owed.take(Math.max(at, this.#parts.now()))).then(claims => {
        if (this.#parts.life.closing !== null) return
        if (claims > 0) for (const tell of this.#claimedListeners) tell()
        // Somebody may wait for more, or it is another device's turn first
        this.claimsDue()
        // Where it fails they are owed on, and the next fold or sync tries again
      }, () => undefined)
    }, { awaited: ms <= CLAIMS_TOGETHER_MOST_MS })
  }

  /** `listener` hears each time claims went into the outbox by themselves: they go to the service with the next `publishPending` or sync. */
  onClaimed(listener: () => void): () => void {
    this.#claimedListeners.add(listener)
    return () => { this.#claimedListeners.delete(listener) }
  }

  /**
   * Claim all that this device ran and nobody claimed: one entry of claims per domain. Returns how many claims it queued. That happens by itself where somebody
   * needs it (`claimsDue`), so no app calls this: it is for `close` (`leaving`: only what the others would lack), and for tests that want the claims now.
   */
  publishAttestations({ leaving = false }: { readonly leaving?: boolean } = {}): Promise<number> {
    return this.#parts.life.whileOpen(() => this.#claim(() => this.owed.take(this.#parts.now(), leaving ? { leaving } : { all: true })))
  }

  #claim(take: () => ClaimsTaken): Promise<number> {
    // One after the other, so that whoever asks finds those too that are being signed
    const run = this.#claiming.then(async () => {
      const taken = take()
      return taken.runs.size + taken.builds.size === 0 ? 0 : (await import('./derivation-claims.js')).claimTaken(this.derivationAccess, this.owed, taken)
    })
    this.#claiming = run.catch(() => 0)
    return run
  }

  #claiming: Promise<number> = Promise.resolve(0)

  #derivationAccessView?: LogSessionDerivationsAccess

  get derivationAccess(): LogSessionDerivationsAccess {
    if (this.#derivationAccessView !== undefined) return this.#derivationAccessView
    const parts = this.#parts
    const session = this
    return this.#derivationAccessView = {
      claimFacts: this.claimFacts,
      now: parts.now,
      withContent: work => parts.steps.withContent(work),
      get derivationClaims() { return session.derivationClaims },
      set derivationClaims(value) { session.derivationClaims = value },
      get claimBacklog() { return session.#claimBacklog },
      set claimBacklog(value) { session.#claimBacklog = value },
      get authorityView() { return parts.authority.view },
      identity: parts.identity,
      get derivations() { return session.derivations },
      set derivations(value) { session.derivations = value },
      engines: parts.domains.engines,
      syncBindings: (...args) => parts.programs.syncBindings(...args),
      claimed: parts.claimed,
      worthLeft: this.#worthLeft,
      abortable: this.abortable,
      fold: (...args) => parts.work.fold(...args),
      trialOf: (...args) => parts.programs.trialOf(...args),
      domainSpecs: parts.domains.specs,
      guestCredentialNotes: spec => parts.guests.guestCredentialNotes(spec),
      logId: parts.logId,
      commitAuthored: (domain, draft) => authoring.now !== null
        ? authoring.now.commitAuthored(parts.writing.authoringAccess, domain, draft, {})
        : authoring().then(m => m.commitAuthored(parts.writing.authoringAccess, domain, draft, {})),
      derivationTables: parts.tables.derivationTables,
      overturnedDomains: parts.tables.overturnedDomains,
      foldAnew: domain => parts.earlier.foldAnew(domain),
      actOnPending: (domain, until) => parts.steps.actOnPending(domain, until),
      pendingSteps: parts.work.pendingSteps,
      nextFoldMove: domain => parts.live.nextFoldMove(domain),
      withDomainLock: (domain, fn) => parts.folding.withDomainLock(domain, fn),
      verifyPolicy: parts.deriveOptions?.verify,
      topicsOf: (table, domain) => parts.tables.tableTopics(table, domain),
    }
  }
}

/** What `LogSession` hands on to `SessionClaims`. */
export type SessionClaimsCalls = Pick<SessionClaims, 'demand' | 'fetchForTopic' | 'programBuilds' | 'buildContinuation' | 'claimPeers' | 'claimsAsked' | 'claimPeersChanged' | 'tailFuel' | 'onClaimed' | 'publishAttestations'>
