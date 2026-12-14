import type { ForeignImportCut } from './log-session-types.js'
import { bytesToHex } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import {
  computeFactId,
  type ApplyBatchParams,
  type ApplyBatchResult,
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
import type { NotificationViewSpec } from './log-session-identity.js'
import type { DomainSpec } from './log-session-types.js'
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

export interface LogSessionDerivationsAccess {
  readonly claimFacts: Map<string, { readonly fact: SignedFact; readonly timeMs: number }>
  readonly now: () => number
  /** Run work that executes derivations, fetching the content it reaches for (`LogSession.#withContent`). */
  withContent<T>(work: () => Promise<T>): Promise<T>
  derivationClaims: DerivationClaimIndex | null
  claimBacklog: SignedFact[] | null
  readonly authorityView: LogAuthorityView | null
  readonly identity: LogSession['identity']
  derivations: DerivationModule | null
  readonly engines: Map<string, DomainFoldEngine>
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  readonly derivationUses: Map<string, { factId: string; answers: Map<string, DerivationAnswer> }>
  fold(engine: DomainFoldEngine, params: ApplyBatchParams, tried?: Set<string>, fetchMissing?: (hashes: readonly string[]) => Promise<number>): Promise<ApplyBatchResult>
  makeAuthorityOracle(foreignImports?: Readonly<Record<string, ForeignImportCut>>): AuthorityOracle
  readonly latestForeignCut: Map<string, ForeignImportCut>
  readonly pendingAttestations: Map<string, { readonly domain: string; readonly answer: DerivationAnswer; readonly intentId?: string }>
  readonly domainSpecs: Map<string, DomainSpec>
  readonly getGroupKey: LogSession['getGroupKey']
  guestCredentialParts(spec: DomainSpec): readonly FactPart[]
  readonly logId: LogSession['logId']
  commitAuthored(domain: string, unsigned: UnsignedFact, options: {
    readonly nowMs: number
    readonly attest: boolean | 'deferred'
    readonly currentEpoch?: number
    readonly authoredView?: NotificationViewSpec
    readonly overrideNoticeTags?: readonly string[]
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
  rebuildDomainEngineNow(domain: string): Promise<void>
}

/** Index a fact's execution claims (kept until the derivation module loads). */
export function ingestClaims(session: LogSessionDerivationsAccess, fact: SignedFact, timeMs?: number): void {
  if (fact.parts.some(p => p.kind === 'assertion' && p.relation === 'claim')) {
    session.claimFacts.set(computeFactId(fact), { fact, timeMs: timeMs ?? fact.authorTime ?? session.now() })
  }
  if (session.derivationClaims !== null) session.derivationClaims.ingest(fact)
  else session.claimBacklog?.push(fact)
}

/** Whether an indexed claim is authorized by the log's per-log `derivation_deciders` policy. */
export function claimAllowed(session: LogSessionDerivationsAccess, claim: { readonly signerHex: string; readonly factId: string }): boolean {
  if (session.authorityView === null) return true
  if (session.authorityView.withdrawn(claim.factId, Number.MAX_SAFE_INTEGER)) return false
  const meta = session.claimFacts.get(claim.factId)
  return session.authorityView.canDecideDerivation(
    claim.signerHex,
    Number.MAX_SAFE_INTEGER,
    meta !== undefined ? { fact: meta.fact, timeMs: meta.timeMs } : undefined,
  )
}

/** Whether this session's signer is permitted by the log's `derivation_deciders` policy to publish execution claims. */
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

/**
 * Under the caller's domain lock, fold `fact` on a copy of live state, recording only
 * requests actually executed here. An answer taken from another writer is theirs.
 */
export async function attestDerivations(session: LogSessionDerivationsAccess, domain: string, fact: SignedFact, nowMs: number): Promise<Map<string, DerivationAnswer>> {
  const used = new Map<string, DerivationAnswer>()
  const live = session.engines.get(domain)!
  await session.syncBindings(live, domain, Number.MAX_SAFE_INTEGER)
  const engine = live.clone()
  session.derivationUses.set(domain, { factId: computeFactId(fact), answers: used })
  try {
    // The isolated preflight demand-pages the same content as ordinary folding. A cold
    // author may know a descriptor before its code; unavailable content still interrupts
    // before any fact is authored, and advisory prefetch never determines correctness.
    await session.fold(engine, {
      facts: [fact],
      authorityPosition: Number.MAX_SAFE_INTEGER,
      authority: session.makeAuthorityOracle(Object.fromEntries(session.latestForeignCut.entries())),
      statementTimeMs: nowMs,
      isSettled: false,
    })
  } finally {
    session.derivationUses.delete(domain)
  }
  for (const [key, answer] of used) if (answer.basis !== 'executed') used.delete(key)
  return used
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
    const claimed = session.derivationClaims?.claims(a.keys.drvHash).some(c => c.signerHex === mine && c.runtime === a.profile && c.readsRoot === a.readsRoot && c.outputRoot === a.outputRoot) ?? false
    if (claimed || !session.domainSpecs.has(domain)) continue
    let parts = byDomain.get(domain)
    if (parts === undefined) byDomain.set(domain, parts = [])
    parts.push(buildClaimPart({
      kind: 'execution',
      derivationHash: a.keys.drvHash,
      outputRoot: a.outputRoot,
      runtime: a.profile,
      ...(intentId !== undefined ? { intentId } : {}),
      context: { reads: a.readsRoot },
    }))
  }
  let queued = 0
  for (const [domain, parts] of byDomain) {
    const spec = session.domainSpecs.get(domain)!
    const nowMs = session.now()
    const currentEpoch = spec.label === 'public' ? undefined : (session.getGroupKey(spec.label)?.epoch ?? 1)
    const credential = session.guestCredentialParts(spec)
    const allParts = credential.length > 0 ? [...parts, ...credential] : parts
    const target = { kind: 'log' as const, logId: session.logId }
    if (!canIAttest(session, { author: session.identity.publicKey, parts: allParts, target }, nowMs)) continue
    await session.commitAuthored(domain, {
      v: 1,
      author: session.identity.publicKey,
      authorTime: nowMs,
      target,
      label: spec.label,
      ...(currentEpoch !== undefined ? { epoch: currentEpoch } : {}),
      parts: allParts,
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)),
    }, { nowMs, attest: false, ...(currentEpoch !== undefined ? { currentEpoch } : {}) })
    queued += parts.length
  }
  return queued
}

/** Under the domain lock, independently execute every claim before releasing a result.
 * A corrected prefix can reach new requests, so check the rebuilt fold as well. */
export async function verifyForRelease(session: LogSessionDerivationsAccess, domain: string): Promise<boolean> {
  for (;;) {
    for (const table of session.derivationTables.get(domain) ?? []) {
      if (!table.hasClaimed) continue
      if (!table.executes) return false
      await session.withContent(() => table.verifyClaimed())
    }
    if (!session.overturnedDomains.has(domain)) return true
    await session.rebuildDomainEngineNow(domain)
    session.overturnedDomains.delete(domain)
  }
}
