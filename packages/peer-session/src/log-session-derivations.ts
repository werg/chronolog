import { domainLabel } from './domain-records.js'
import type { FoldScratch, VerificationPolicy, VerifySetting } from './log-session-types.js'
import { hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { commandRequestKey } from '@chronolog/protocol'
import { FoldInterruptedError, type DomainFoldEngine, type FoldedFact, type PendingStep } from '@chronolog/kernel'
import type { AuthorityOracle, CommandOutcomeRecord, EntryDraft, EntryStatement, FactLabel, FoldRow, LogEntry } from '@chronolog/kernel'
import type { GuestEntry } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type {
  DerivationClaimIndex,
  DerivationTable,
  DerivationAnswer,
} from '@chronolog/materializer/derivation-table'
import type * as DerivationTableModule from '@chronolog/materializer/derivation-table'
import { claimNote } from '@chronolog/derivations'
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

/** What this device wants to write, and its date. */
export interface OwnDraft extends EntryDraft { readonly at: number }

export interface LogSessionDerivationsAccess {
  readonly claimFacts: Map<string, { readonly domain: string; readonly entry: LogEntry }>
  readonly now: () => number
  /** Run work that executes derivations, fetching the content it reaches for (`LogSession.#withContent`). */
  withContent<T>(work: () => Promise<T>): Promise<T>
  derivationClaims: DerivationClaimIndex | null
  claimBacklog: { readonly entry: LogEntry; readonly label: string }[] | null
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
  readonly pendingAttestations: Map<string, { readonly domain: string; readonly answer: DerivationAnswer; readonly factId?: string }>
  /** Side module builds compiled here to claim, by build key (`sideBuildKey`). */
  readonly pendingBuildClaims: Map<string, { readonly domain: string; readonly programRef: string; readonly format: string }>
  readonly domainSpecs: Map<string, DomainRecord>
  readonly logId: string
  guestCredentialNotes(spec: DomainRecord): readonly EntryStatement[]
  commitAuthored(domain: string, draft: OwnDraft, options: { readonly attest: boolean | 'deferred' }): Promise<{
    readonly entry: LogEntry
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

/** Index an entry's execution claims (kept until the derivation module loads). */
export function ingestClaims(session: LogSessionDerivationsAccess, domain: string, entry: LogEntry): void {
  if (!entry.notes.some(note => note.relation === 'claim')) return
  session.claimFacts.set(entry.id, { domain, entry })
  const label = domainLabel(session.domainSpecs.get(domain))!
  if (session.derivationClaims !== null) session.derivationClaims.ingest(entry, label)
  else session.claimBacklog?.push({ entry, label })
}

/** Whether an indexed claim's signer held `decide` on the page (`canDecideDerivation`). */
export function claimAllowed(session: LogSessionDerivationsAccess, claim: { readonly signerHex: string; readonly factId: string }): boolean {
  if (session.authorityView === null) return true
  const meta = session.claimFacts.get(claim.factId)
  if (meta !== undefined && session.authorityView.withdrawn(meta.domain, claim.factId)) return false
  return session.authorityView.canDecideDerivation(
    claim.signerHex,
    Number.MAX_SAFE_INTEGER,
    meta === undefined ? undefined : { entry: meta.entry },
  )
}

/** Whether this session's signer holds `decide` on the page, so it may publish execution claims. */
export function canIAttest(session: LogSessionDerivationsAccess, entry: GuestEntry): boolean {
  if (session.authorityView === null) return true
  return session.authorityView.canDecideDerivation(session.identity.id, Number.MAX_SAFE_INTEGER, { entry })
}

/** Load `chronolog:derive` (once), and index the claims seen so far. */
export async function ensureDerivations(session: LogSessionDerivationsAccess): Promise<void> {
  if (session.derivations !== null || session.claimBacklog === null) return
  const module = await loadDerivationModule()
  if (session.derivations !== null) return
  session.derivations = module
  const index = new module.DerivationClaimIndex()
  for (const { entry, label } of session.claimBacklog) index.ingest(entry, label)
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
 * Fold `entry` on a copy of what this device shows, while the domain folds on, recording only
 * requests actually executed here. An answer taken from another writer is theirs.
 */
export async function attestDerivations(session: LogSessionDerivationsAccess, domain: string, entry: LogEntry, signal?: AbortSignal): Promise<AttestedFold> {
  for (;;) {
    try { return await attestNow(session, domain, entry, signal) } catch (err) {
      // It rests on a fact that is not folded yet: what it would compute without that one is not
      // this device's to claim
      if (!(err instanceof FoldInterruptedError) || err.reason !== 'fact-unfinished') throw err
      const move = session.nextFoldMove(domain)
      if (move !== undefined) await move
      else if (!await session.withDomainLock(domain, () => session.actOnPending(domain, once(commandTopics(entry))))) return { answers: new Map() }
      signal?.throwIfAborted()
    }
  }
}

async function attestNow(session: LogSessionDerivationsAccess, domain: string, entry: LogEntry, signal?: AbortSignal): Promise<AttestedFold> {
  const used = new Map<string, DerivationAnswer>()
  const live = session.engines.get(domain)!
  const view = session.authorityView
  const authorityVersion = view?.version ?? -1
  // Use exactly the live fold's authority position, including expiring grants.
  // A backdated write must still be inserted in order by a rebuild.
  const at = entry.head.at!
  const current = at >= (view?.latestTimeMs ?? 0)
  const position = current ? at : Number.MAX_SAFE_INTEGER
  const items = session.foldedCount(domain)
  const engine = live.trial()
  await session.syncBindings(engine, domain, position)
  const factId = entry.id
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
      entry,
      authorityPosition: position,
      authority: session.makeAuthorityOracle(),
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

/** The topics an entry writes commands to, those of one it takes over included. */
export const commandTopics = (entry: Pick<LogEntry, 'commands' | 'takes'>): readonly string[] => commandsOf(entry).map(c => c.topic)

/** The commands an entry carries out: its own, or those of the entry it takes over. */
export const commandsOf = (entry: Pick<LogEntry, 'commands' | 'takes'>) => entry.takes?.entry.commands ?? entry.commands

/** Whether two entries write the same topics with the same commands: one written again does. */
export function sameCommands(a: LogEntry, b: LogEntry): boolean {
  const commands = (entry: LogEntry) => JSON.stringify(entry.commands.map(c => [c.topic, c.command]))
  return commands(a) === commands(b)
}


/** The hash by which the log names what `entry` asks for: the ids of its effects are made from it, as `ctx.effectId` makes them. */
export const requestHash = (logId: string, label: FactLabel, entry: LogEntry): string =>
  commandRequestKey({ logId, topic: 'application', partition: label === 'public' ? 'public' : `encrypted/${label}`, author: entry.by, commandId: entry.request!.id })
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
 * has not claimed yet (`modules.derive.attest`): one entry with nothing but claims per domain. Returns how
 * many claims it queued.
 */
export async function publishAttestations(session: LogSessionDerivationsAccess): Promise<number> {
  const mine = session.identity.id
  const byDomain = new Map<string, EntryStatement[]>()
  for (const [key, { domain, answer: a, factId }] of session.pendingAttestations) {
    if (session.derivationUses.has(domain)) continue
    session.pendingAttestations.delete(key)
    const spec = session.domainSpecs.get(domain)
    if (spec === undefined) continue
    const label = domainLabel(spec)
    if (label !== 'public' && (a.outputContentRef === undefined || a.readsContentRef === undefined)) continue
    const claimed = session.derivationClaims?.claims(a.keys.drvHash, label).some(c => c.signerHex === mine && c.runtime === a.profile && c.readsRoot === a.readsRoot && c.outputRoot === a.outputRoot) ?? false
    if (claimed) continue
    let notes = byDomain.get(domain)
    if (notes === undefined) byDomain.set(domain, notes = [])
    notes.push(claimNote({
      kind: 'execution',
      derivationHash: a.keys.drvHash,
      outputRoot: a.outputRoot,
      runtime: a.profile,
      // Which entry's command it ran: who is no member claims only for their own (`#guestOf` in the service)
      context: { ...claimContext(a), ...(factId === undefined ? {} : { of: factId }) },
    }))
  }
  // A build is a derivation too: its key, the program it gave, the build format
  for (const [key, { domain, programRef, format }] of session.pendingBuildClaims) {
    session.pendingBuildClaims.delete(key)
    const spec = session.domainSpecs.get(domain)
    if (spec === undefined || domainLabel(spec) !== 'public') continue
    if (session.derivationClaims?.claims(key, 'public').some(c => c.signerHex === mine && c.runtime === format && c.outputRoot === programRef) === true) continue
    let notes = byDomain.get(domain)
    if (notes === undefined) byDomain.set(domain, notes = [])
    notes.push(claimNote({ kind: 'execution', derivationHash: key, outputRoot: programRef, runtime: format }))
  }
  let queued = 0
  for (const [domain, claims] of byDomain) {
    const at = session.now(), notes = [...claims, ...session.guestCredentialNotes(session.domainSpecs.get(domain)!)]
    if (!canIAttest(session, { by: mine, head: { log: hexToBytes(session.logId), domain, by: hexToBytes(mine), at }, notes, family: null })) continue
    await session.commitAuthored(domain, { at, notes }, { attest: false })
    queued += claims.length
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
