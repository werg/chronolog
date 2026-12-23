import { domainLabel } from './domain-records.js'
import type { FoldScratch, VerificationPolicy, VerifySetting } from './log-session-types.js'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { commandRequestKey } from '@chronolog/protocol'
import { FoldInterruptedError, type DomainFoldEngine, type FoldedFact, type PendingStep } from '@chronolog/kernel'
import {
  computeFactId,
  computeIntentId,
  type FoldRow,
  type AuthorityOracle,
  type CommandOutcomeRecord,
  type SignedFact,
  type FactPart,
  type UnsignedFact,
} from '@chronolog/kernel'
import type { LogAuthorityView } from './log-authority-view.js'
import type {
  DerivationClaimIndex,
  DerivationTable,
  DerivationAnswer,
} from '@chronolog/materializer/derivation-table'
import type * as DerivationTableModule from '@chronolog/materializer/derivation-table'
import { buildClaimPart } from '@chronolog/derivations'
import type { DomainRecord } from './log-session-types.js'
import type { LogSession } from './log-session.js'

/**
 * `chronolog:derive` and the machine behind it load with the first binding that may derive: a
 * passive entry that imports this module never loads the machine bridge.
 */
export type DerivationModule = typeof DerivationTableModule

let derivationModule: Promise<DerivationModule> | null = null

const loadDerivationModule = (): Promise<DerivationModule> => {
  derivationModule ??= import('@chronolog/materializer/derivation-table')
  derivationModule.catch(() => { derivationModule = null })
  return derivationModule
}

/**
 * Load ahead what runs processes. A page that shows a machine calls it at its start, so that the first
 * run waits for nothing; any other page never loads it.
 */
export async function preloadProcesses(): Promise<void> {
  await loadDerivationModule()
}

export interface LogSessionDerivationsAccess {
  readonly claimFacts: Map<string, { readonly domain: string; readonly fact: SignedFact; readonly timeMs: number }>
  readonly now: () => number
  /** Run work that executes derivations, fetching the content it reaches for (`LogSession.#withContent`). */
  withContent<T>(work: () => Promise<T>): Promise<T>
  derivationClaims: DerivationClaimIndex | null
  claimBacklog: SignedFact[] | null
  readonly authorityView: LogAuthorityView | null
  readonly identity: LogSession['identity']
  derivations: DerivationModule | null
  readonly engines: Map<string, DomainFoldEngine>
  /** How many facts the live fold holds, at rest; null while one goes on. */
  foldedCount(domain: string): number | null
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  readonly derivationUses: Map<string, { answers: Map<string, DerivationAnswer>; tables: Map<string, DerivationTable> }>
  /** The writes this device prepares that an abort may stop, by fact id (`DerivationTableOptions.abortFor`). */
  readonly abortable: Map<string, AbortSignal>
  fold(engine: DomainFoldEngine, rows: readonly FoldRow[], tried?: Set<string>, scratch?: FoldScratch): Promise<readonly CommandOutcomeRecord[]>
  makeAuthorityOracle(): AuthorityOracle
  readonly pendingAttestations: Map<string, { readonly domain: string; readonly answer: DerivationAnswer; readonly intentId?: string }>
  /** Side module builds compiled here to claim, by build key (`sideBuildKey`). */
  readonly pendingBuildClaims: Map<string, { readonly domain: string; readonly programRef: string; readonly format: string }>
  readonly domainSpecs: Map<string, DomainRecord>
  readonly getGroupKey: LogSession['getGroupKey']
  guestCredentialParts(spec: DomainRecord): readonly FactPart[]
  readonly logId: LogSession['logId']
  commitAuthored(domain: string, unsigned: UnsignedFact, options: {
    readonly nowMs: number
    readonly attest: boolean | 'deferred'
    readonly currentEpoch?: number
    /** Content ids declared beyond what the parts carry (`#declarations`). */
    readonly content?: readonly string[]
  }): Promise<{
    readonly fact: SignedFact
    readonly factId: string
    readonly provisionalOutcome: CommandOutcomeRecord | undefined
    readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  }>
  readonly derivationTables: Map<string, Set<DerivationTable>>
  readonly overturnedDomains: Set<string>
  /** Fold a domain again after an answer proved false, under the caller's lock. */
  foldAnew(domain: string): Promise<void>
  /** Run the steps left pending that the domain's fold (or `until`) waits on, folding on, under the caller's lock. */
  actOnPending(domain: string, until?: ActUntil): Promise<boolean>
  /** The steps each stopped fold waits for. */
  readonly pendingSteps: ReadonlyMap<string, readonly PendingStep[]>
  /** The next time the fold of `domain` going on finishes a fact or ends (undefined: none is going on). */
  nextFoldMove(domain: string): Promise<void> | undefined
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  /** Which claimed answers this replica runs itself (`modules.derive.verify`). */
  readonly verifyPolicy: VerifySetting | undefined
  /** The topics of `domain` a derivation table answers for (topics bound to one program share a table). */
  topicsOf(table: DerivationTable, domain: string): readonly string[]
}

/** Index a fact's execution claims (kept until the derivation module loads). */
export function ingestClaims(session: LogSessionDerivationsAccess, domain: string, fact: SignedFact, timeMs?: number): void {
  if (fact.parts.some(p => p.kind === 'assertion' && p.relation === 'claim')) {
    session.claimFacts.set(computeFactId(fact), { domain, fact, timeMs: timeMs ?? fact.authorTime ?? session.now() })
  }
  if (session.derivationClaims !== null) session.derivationClaims.ingest(fact)
  else session.claimBacklog?.push(fact)
}

/** Whether an indexed claim's signer held `decide` on the page (`canDecideDerivation`). */
export function claimAllowed(session: LogSessionDerivationsAccess, claim: { readonly signerHex: string; readonly factId: string }): boolean {
  if (session.authorityView === null) return true
  const meta = session.claimFacts.get(claim.factId)
  if (meta !== undefined && session.authorityView.withdrawn(meta.domain, claim.factId)) return false
  return session.authorityView.canDecideDerivation(
    claim.signerHex,
    Number.MAX_SAFE_INTEGER,
    meta !== undefined ? { fact: meta.fact, timeMs: meta.timeMs } : undefined,
  )
}

/** Whether this session's signer holds `decide` on the page, so it may publish execution claims. */
export function canIAttest(session: LogSessionDerivationsAccess, fact: Pick<SignedFact, 'author' | 'parts' | 'target'>, timeMs: number): boolean {
  if (session.authorityView === null) return true
  return session.authorityView.canDecideDerivation(bytesToHex(session.identity.publicKey), Number.MAX_SAFE_INTEGER, { fact, timeMs })
}

/** Load `chronolog:derive` (once), and index the claims seen so far. */
export async function ensureDerivations(session: LogSessionDerivationsAccess): Promise<void> {
  if (session.derivations !== null || session.claimBacklog === null) return
  const module = await loadDerivationModule()
  if (session.derivations !== null) return
  session.derivations = module
  const index = new module.DerivationClaimIndex()
  for (const fact of session.claimBacklog) index.ingest(fact)
  session.claimBacklog = null
  session.derivationClaims = index
}

export interface PreparedFold {
  readonly factId: string
  readonly base: DomainFoldEngine
  /** How many facts `base` held. */
  readonly items: number
  readonly engine: DomainFoldEngine
  readonly authorityVersion: number
  readonly result: readonly CommandOutcomeRecord[]
  readonly folded: FoldedFact
  readonly tables: Map<string, DerivationTable>
}

export interface AttestedFold {
  readonly answers: Map<string, DerivationAnswer>
  readonly prepared?: PreparedFold
}

/**
 * Fold `fact` on a copy of what this device shows, while the domain folds on, recording only
 * requests actually executed here. An answer taken from another writer is theirs.
 */
export async function attestDerivations(session: LogSessionDerivationsAccess, domain: string, fact: SignedFact, nowMs: number, signal?: AbortSignal): Promise<AttestedFold> {
  for (;;) {
    try { return await attestNow(session, domain, fact, nowMs, signal) } catch (err) {
      // It rests on a fact that is not folded yet: what it would compute without that one is not
      // this device's to claim
      if (!(err instanceof FoldInterruptedError) || err.reason !== 'fact-unfinished') throw err
      const move = session.nextFoldMove(domain)
      if (move !== undefined) await move
      else if (!await session.withDomainLock(domain, () => session.actOnPending(domain, once(commandTopics(fact))))) return { answers: new Map() }
      signal?.throwIfAborted()
    }
  }
}

async function attestNow(session: LogSessionDerivationsAccess, domain: string, fact: SignedFact, nowMs: number, signal?: AbortSignal): Promise<AttestedFold> {
  const used = new Map<string, DerivationAnswer>()
  const live = session.engines.get(domain)!
  const view = session.authorityView
  const authorityVersion = view?.version ?? -1
  // Use exactly the live fold's authority position, including expiring grants.
  // A backdated write must still be inserted in order by a rebuild.
  const at = fact.authorTime ?? nowMs
  const current = at >= (view?.latestTimeMs ?? 0)
  const position = current ? at : Number.MAX_SAFE_INTEGER
  const items = session.foldedCount(domain)
  const engine = live.trial()
  await session.syncBindings(engine, domain, position)
  const factId = computeFactId(fact)
  const tables = new Map<string, DerivationTable>()
  let result: readonly CommandOutcomeRecord[]
  const folded: FoldedFact[] = []
  session.derivationUses.set(factId, { answers: used, tables })
  if (signal !== undefined) session.abortable.set(factId, signal)
  try {
    // The isolated preflight demand-pages the same content as ordinary folding. A cold
    // author may know a descriptor before its code; unavailable content still interrupts
    // before any fact is authored, and advisory prefetch never determines correctness.
    result = await session.fold(engine, [{
      fact,
      authorityPosition: position,
      authority: session.makeAuthorityOracle(),
      timeMs: at,
      committed: one => { folded.push(one) },
    }])
  } finally {
    session.derivationUses.delete(factId)
    if (signal !== undefined) session.abortable.delete(factId)
  }
  for (const [key, answer] of used) if (answer.basis !== 'executed') used.delete(key)
  // Claim ingestion may change a trusted answer. Only executed answers
  // are stable across admission of this very fact.
  return { answers: used, ...(current && items !== null && folded[0] !== undefined && tables.size === used.size && {
    prepared: { factId, base: live, items, engine, result, folded: folded[0], tables, authorityVersion },
  }) }
}

/** What a device acts on: the topics, and whether what it waits for there is folded (`actOnPending`). */
export interface ActUntil {
  readonly topics: readonly string[]
  done(): boolean
}

/** One pass for `topics`. */
export function once(topics: readonly string[]): ActUntil {
  let passes = 0
  return { topics, done: () => passes++ > 0 }
}

/** The topics `fact` writes commands to. */
export function commandTopics(fact: SignedFact): readonly string[] {
  return fact.parts.flatMap(p => p.kind === 'command' ? [p.topic] : [])
}

/** Whether two facts write the same topics with the same commands: a fact written again does. */
export function sameCommands(a: SignedFact, b: SignedFact): boolean {
  const commands = (fact: SignedFact) => JSON.stringify(fact.parts.flatMap(p => p.kind === 'command' ? [[p.topic, p.command]] : []))
  return commands(a) === commands(b)
}

const intents = new WeakMap<SignedFact, string>()

/**
 * The request `fact` carries: its command id, else its intent id. Programs see it as `tx.operationId`,
 * the person's operation goes by it, and a fact written again for this one is signed with it.
 */
export function requestIdOf(fact: SignedFact): string {
  if (fact.commandId !== undefined) return fact.commandId
  let id = intents.get(fact)
  if (id === undefined) intents.set(fact, id = computeIntentId(fact))
  return id
}

/** The hash by which the log names what `fact` asks for: the ids of its effects are made from it, as `ctx.effectId` makes them. */
export const requestHash = (logId: string, fact: SignedFact): string =>
  commandRequestKey({ logId, topic: 'application', partition: fact.label === 'public' ? 'public' : `encrypted/${fact.label}`, author: bytesToHex(fact.author), commandId: requestIdOf(fact) })

/** The steps a stopped fold waits for: that of the fact it stopped at, then those behind it. */
export function stepsOf(err: FoldInterruptedError): readonly PendingStep[] {
  return [...(err.factId !== undefined && err.derivation !== undefined ? [{ factId: err.factId, derivation: err.derivation }] : []), ...err.behind]
}

/** Steps left pending that one write of this device runs in a row before it folds (each pass folds the domain on). */
export const MAX_PENDING_PASSES = 64

/**
 * What an execution claim says of its run besides the output: the read set (`reads`), and for a
 * machine run the pages it touched (`hotPages`, advice a replica that runs the next step prefetches
 * by; no claim key, output or read set commits to it: docs/LAZY_MEMORY.md, D).
 */
export function claimContext(a: Pick<DerivationAnswer, 'readsRoot' | 'hotPagesRef' | 'outputContentRef' | 'readsContentRef'>): {
  readonly reads: string
  readonly hotPages?: string
  readonly outputContentRef?: unknown
  readonly readsContentRef?: unknown
} {
  return {
    reads: a.readsRoot,
    ...(a.hotPagesRef !== undefined ? { hotPages: a.hotPagesRef } : {}),
    ...(a.outputContentRef !== undefined ? { outputContentRef: a.outputContentRef } : {}),
    ...(a.readsContentRef !== undefined ? { readsContentRef: a.readsContentRef } : {}),
  }
}

/**
 * Sign and queue an execution claim for each derivation this device executed while folding and
 * has not claimed yet (`modules.derive.attest`): one claims-only fact per domain. Returns how
 * many claims it queued.
 */
export async function publishAttestations(session: LogSessionDerivationsAccess): Promise<number> {
  const mine = bytesToHex(session.identity.publicKey)
  const byDomain = new Map<string, FactPart[]>()
  for (const [key, { domain, answer: a, intentId }] of session.pendingAttestations) {
    if (session.derivationUses.has(domain)) continue
    session.pendingAttestations.delete(key)
    const spec = session.domainSpecs.get(domain)
    if (spec === undefined) continue
    const label = domainLabel(spec)
    if (label !== 'public' && (a.outputContentRef === undefined || a.readsContentRef === undefined)) continue
    const claimed = session.derivationClaims?.claims(a.keys.drvHash, label).some(c => c.signerHex === mine && c.runtime === a.profile && c.readsRoot === a.readsRoot && c.outputRoot === a.outputRoot) ?? false
    if (claimed) continue
    let parts = byDomain.get(domain)
    if (parts === undefined) byDomain.set(domain, parts = [])
    parts.push(buildClaimPart({
      kind: 'execution',
      derivationHash: a.keys.drvHash,
      outputRoot: a.outputRoot,
      runtime: a.profile,
      ...(intentId !== undefined ? { intentId } : {}),
      context: claimContext(a),
    }))
  }
  // A build is a derivation too: its key, the program it gave, the build format
  for (const [key, { domain, programRef, format }] of session.pendingBuildClaims) {
    session.pendingBuildClaims.delete(key)
    const spec = session.domainSpecs.get(domain)
    if (spec === undefined || domainLabel(spec) !== 'public') continue
    if (session.derivationClaims?.claims(key, 'public').some(c => c.signerHex === mine && c.runtime === format && c.outputRoot === programRef) === true) continue
    let parts = byDomain.get(domain)
    if (parts === undefined) byDomain.set(domain, parts = [])
    parts.push(buildClaimPart({ kind: 'execution', derivationHash: key, outputRoot: programRef, runtime: format }))
  }
  let queued = 0
  for (const [domain, parts] of byDomain) {
    const spec = session.domainSpecs.get(domain)!
    const nowMs = session.now()
    const currentEpoch = domainLabel(spec) === 'public' ? undefined : (session.getGroupKey(domainLabel(spec))?.epoch ?? 1)
    const credential = session.guestCredentialParts(spec)
    const allParts = credential.length > 0 ? [...parts, ...credential] : parts
    const target = { kind: 'log' as const, logId: session.logId }
    if (!canIAttest(session, { author: session.identity.publicKey, parts: allParts, target }, nowMs)) continue
    await session.commitAuthored(domain, {
      v: 1,
      author: session.identity.publicKey,
      authorTime: nowMs,
      target,
      label: domainLabel(spec),
      ...(currentEpoch !== undefined ? { epoch: currentEpoch } : {}),
      parts: allParts,
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, { nowMs, attest: false, ...(currentEpoch !== undefined ? { currentEpoch } : {}) })
    queued += parts.length
  }
  return queued
}

/**
 * Under the domain lock, before a final read (`release`: `queryFinal`, the effects released from it)
 * or a checkpoint leaves the replica: resolve what this replica left pending (`deferUnclaimedMs`: a
 * claim that arrived meanwhile, else a run here), and run the claimed answers its verification
 * policy picks (`policyFor`). A contradicted answer folds the domain again, and a corrected prefix
 * can reach new requests, so the rebuilt fold is checked as well. False when a claims-only replica
 * would have to run something.
 */
export async function verifyForRelease(session: LogSessionDerivationsAccess, domain: string, release: 'final' | 'checkpoint' = 'final'): Promise<boolean> {
  for (;;) {
    await session.actOnPending(domain)
    for (const table of session.derivationTables.get(domain) ?? []) {
      // A table that answers for several topics runs what the strictest of their policies picks
      const topics = session.topicsOf(table, domain)
      const policy = strictest((topics.length > 0 ? topics : [undefined]).map(topic => policyFor(session.verifyPolicy, domain, topic, release)))
      if (policy === 'never' || !table.hasClaimed) continue
      if (!table.executes) return false
      const seed = typeof policy === 'object' ? policy.seed ?? session.identity.publicKeyHex : ''
      await session.withContent(() => table.verifyClaimed(policy === 'always' ? undefined : answer => sampled(seed, answer.keys.drvHash, policy.sample)))
    }
    if (!session.overturnedDomains.has(domain)) return true
    await session.foldAnew(domain)
    session.overturnedDomains.delete(domain)
  }
}

/**
 * The verification policy for a topic's claimed answers: the most specific setting (topic, then
 * domain, then default) or, when none is set, `always` before a final read leaves the replica (an
 * effect is irreversible) and `never` for a checkpoint (lazy: readers check what they use).
 */
export function policyFor(setting: VerifySetting | undefined, domain: string, topic: string | undefined, release: 'final' | 'checkpoint'): VerificationPolicy {
  const fallback = release === 'final' ? 'always' : 'never'
  if (setting === undefined) return fallback
  if (setting === 'never' || setting === 'always' || 'sample' in setting) return setting
  const own = (m: Readonly<Record<string, VerificationPolicy>> | undefined, key: string | undefined) =>
    m !== undefined && key !== undefined && Object.hasOwn(m, key) ? m[key] : undefined
  return own(setting.topics, topic) ?? own(setting.domains, domain) ?? setting.default ?? fallback
}

/** The strictest of `policies`: `never` < `{ sample: n }` < `{ sample: m }` (m < n) < `always`. */
export function strictest(policies: readonly VerificationPolicy[]): VerificationPolicy {
  const rank = (p: VerificationPolicy) => p === 'never' ? 0 : p === 'always' ? Infinity : 1 / p.sample
  return policies.reduce((a, b) => rank(b) > rank(a) ? b : a, 'never')
}

/** Whether the replica seeded `seed` audits `drvHash` under a one-in-`n` sample: a fixed pick per seed and derivation. */
export function sampled(seed: string, drvHash: string, n: number): boolean {
  const digest = sha256Sync(utf8(`chronolog/derive/sample/v1:${seed}:${drvHash}`))
  return new DataView(digest.buffer, digest.byteOffset, 4).getUint32(0) % n === 0
}
