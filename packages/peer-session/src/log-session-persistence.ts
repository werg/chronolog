import { readsCheckpointFormat, type LogCheckpointBase, sameCheckpointBase } from './log-session-checkpoint-format.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { AnchorChainHead, AnchorStatement } from './log-anchors.js'
import { computeFactId, type SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, AuthorityRegisters } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogSessionStore, StoredCertificate, StoredOutboxItem, StoredQuotaRefusal } from './log-session-store.js'
import type { CheckpointSequence } from './log-session-lane.js'
import type { SettledBatch } from './sequence-runtime.js'
import type { DomainRecord, LogChangeSource, DomainLogGenesis, LogCheckpoint, PendingOutboxItem } from './log-session-types.js'
import { assertGenesisV2, computeGenesisLogId } from './log-session-genesis.js'
import type { LogSession } from './log-session.js'
import { readableFoldSnapshot, type LogFoldSnapshot } from './log-session-fold-snapshot.js'

export interface LogSessionPersistenceAccess {
  /** Builds this device made, by build key. */
  readonly ownBuilds: Map<string, string>
  readonly serviceCursors: Map<string, string>
  readonly anchorCursors: Map<string, string>
  readonly checkpointBases: Map<string, LogCheckpointBase>
  /** The checkpoints this device offers peers (`LogSession.peerCheckpoint`). */
  readonly peerCheckpoints: Map<string, LogCheckpoint>
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** This device's own folds as reopened, each tried once by the domain's first fold. */
  readonly foldSnapshots: Map<string, LogFoldSnapshot>
  /** Judge by the kept history behind the authority base `stateRoot`; false when it is not that base's. */
  takeAuthorityHistory(stateRoot: string, facts: readonly SignedFact[]): boolean
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], source?: 'service' | 'store'): Promise<{ added: number; locked: boolean }>
  /** Take statements from the store into their books without folding (signatures not checked again); returns the domains that took any. */
  takeStoredAnchors(statements: readonly AnchorStatement[]): Set<string>
  /** Start a domain's chains at its checkpoint's heads, before its statements are read. */
  startChains(domain: string, heads: readonly AnchorChainHead[] | undefined): void
  /** Start a `settled-sequence` domain's heights at its checkpoint's position, before its certificates are read. */
  startLane(domain: string, sequence: CheckpointSequence | undefined): void
  /** Take certificates, settled batches and void entries this device's store kept, judged before they were written; returns the domains that took any. */
  restoreLanes(certificates: readonly StoredCertificate[], batches: ReadonlyMap<string, readonly SettledBatch[]>, voided: ReadonlyMap<string, readonly string[]>): Set<string>
  readonly store: LogSessionStore | null
  readonly logId: LogSession['logId']
  genesis: DomainLogGenesis | null
  ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  readonly domainSpecs: Map<string, DomainRecord>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  ingestClaims(fact: SignedFact, timeMs?: number): void
  readonly pendingOutbox: PendingOutboxItem[]
  /** Take over a sibling's unsent writes once it is gone (`OutboxWriters.watch`). */
  watchWriter(writer: string): void
  /** Claims this device disproved (`StoredDisproof.disproof`), never taken again. */
  readonly disproved: Set<string>
  /** A quota refusal read back from the store (`StoredQuotaRefusal`): re-authored unless it was. */
  restoreQuotaRefusal(item: StoredQuotaRefusal): void
  /** A fact read back from this device's store: one this device wrote is looked at once its signers decide it. */
  restoreOwnWrite(domain: string, factId: string, fact: SignedFact, origin: number | null): void
  rebuildDomainEngine(domain: string): Promise<void>
  /** Drop a domain's kept folds, so its next rebuild folds from its base (a disproof arrived). */
  dropFolds(domain: string): void
  readonly setGroupKey: LogSession['setGroupKey']
  changeSource: LogChangeSource
  notifyChange(domains: readonly string[]): void
}

/**
 * Whether a fact read back from the store is the one stored under its key: its id (the SHA-256 of
 * the signed fact, signature included) is the key. The store's integrity rule: what this device
 * (or a sibling session over the same store) wrote, it verified before writing, so on reading it
 * back nothing is verified again; a record must still be bound to its key (a torn, truncated or
 * misfiled record is dropped, and the service or a peer supplies the fact again). Whoever can write
 * the store can replace its keys, cursors and facts anyway: a signature check there would protect
 * nothing that this check does not.
 */
function storedFactIntact(id: string, fact: SignedFact): boolean {
  try { return computeFactId(fact) === id } catch { return false }
}

function queueStored(session: LogSessionPersistenceAccess, item: StoredOutboxItem): void {
  session.pendingOutbox.push({
    domain: item.domain,
    fact: item.fact,
    factId: item.factId,
    seq: item.seq,
    ...(item.authoredEpoch !== undefined ? { authoredEpoch: item.authoredEpoch } : {}),
    ...(item.writer !== undefined ? { writer: item.writer } : {}),
    ...(item.envelope !== undefined ? { envelope: item.envelope } : {}),
  })
}

export async function restore(session: LogSessionPersistenceAccess): Promise<void> {
  const loaded = await session.store?.load()
  if (loaded === undefined || loaded === null) return
  const genesis = loaded.genesis as DomainLogGenesis
  assertGenesisV2(genesis)
  if (genesis.logId !== session.logId || computeGenesisLogId(genesis) !== session.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
  session.genesis = genesis
  for (const [key, programRef] of loaded.builds) session.ownBuilds.set(key, programRef)
  for (const k of loaded.groupKeys) {
    if (k.pseudonymSeed !== undefined) session.pseudonymSeeds.set(`${k.group}@${k.epoch}`, k.pseudonymSeed)
    let byEpoch = session.groupKeys.get(k.group)
    if (!byEpoch) session.groupKeys.set(k.group, (byEpoch = new Map<number, Uint8Array>()))
    byEpoch.set(k.epoch, k.key)
  }
  // Before any fold: a claim disproved in an earlier session is never shown again
  for (const d of loaded.disproofs) if (typeof d.disproof === 'string') session.disproved.add(d.disproof)
  for (const [d, c] of loaded.serviceCursors) { session.serviceCursors.set(d, c.entries); session.anchorCursors.set(d, c.anchors) }
    // A base is the state the domain's cursor stands on: one this version cannot read, or whose
    // state no longer hashes to its root, goes with its cursor (the domain is read from the start)
    for (const [d, b] of loaded.checkpointBases) {
      if (b !== null && readsCheckpointFormat(b.format) && b.logId === session.logId && b.domain === d) {
        if (d === AUTHORITY_DOMAIN) {
          if (!b.authority) { session.serviceCursors.delete(d); session.anchorCursors.delete(d); session.store?.dropCheckpointBase(d); continue }
          try {
            const registers = AuthorityRegisters.fromRecord(b.authority.registers)
            session.ensureAuthorityView(genesis).installBase({
              throughMs: b.throughMs,
              entryCount: b.entryCount,
              registers,
              ...(b.authority.inlineBodies !== undefined ? { inlineBodies: b.authority.inlineBodies } : {}),
              ...(Array.isArray(b.authority.programBindings) ? { programBindings: b.authority.programBindings } : {}),
            })
          } catch {
            session.serviceCursors.delete(d); session.anchorCursors.delete(d); session.store?.dropCheckpointBase(d); continue
          }
        }
        session.checkpointBases.set(d, b)
        session.startChains(d, b.anchorHeads)
        session.startLane(d, b.sequence)
      }
      else { session.serviceCursors.delete(d); session.anchorCursors.delete(d); session.store?.dropCheckpointBase(d) }
    }
    if (loaded.authorityHistory !== null && !session.takeAuthorityHistory(loaded.authorityHistory.stateRoot, loaded.authorityHistory.facts)) session.store?.dropAuthorityHistory()
    // Offered to peers as stored: a peer checks the claim and the bundle itself
    for (const [d, c] of loaded.peerCheckpoints) if (session.domainSpecs.has(d)) session.peerCheckpoints.set(d, c)
    // A kept starting point for the past this version cannot read, or whose state no longer hashes
    // to its root, is dropped
    for (const { domain, throughMs, base } of loaded.pastCheckpoints) {
      if (base !== null && readsCheckpointFormat(base.format) && base.logId === session.logId && base.domain === domain && base.throughMs === throughMs) session.keepPastCheckpoint(base)
      else session.store?.dropPastCheckpoint(domain, throughMs)
    }
    session.takeStoredAnchors(loaded.anchors)
    session.restoreLanes(loaded.certificates, loaded.batches, loaded.voidEntries)
    for (const domain of [AUTHORITY_DOMAIN, ...session.domainSpecs.keys()]) await session.ingestEntries(domain, loaded.received.filter(e => e.domain === domain), 'store')
  for (const [domain,facts] of loaded.facts) {
    const known = session.knownFacts.get(domain)
    if (!known) continue
    for (const [id, fact] of facts) {
      if (!known.has(id)) {
        if (!storedFactIntact(id, fact)) continue
        known.set(id, fact)
        session.ingestClaims(fact)
      }
      const origin = loaded.origins.get(id)
      if (origin !== undefined) session.restoreOwnWrite(domain, id, known.get(id)!, origin)
    }
  }
  // Taken after the facts, so only the fold of everything held tries them
  for (const [domain, snapshot] of loaded.foldSnapshots) {
    if (session.domainSpecs.has(domain) && readableFoldSnapshot(snapshot, session.logId, domain)) session.foldSnapshots.set(domain, snapshot)
    else session.store?.dropFoldSnapshot(domain)
  }
  for (const item of loaded.outbox) queueStored(session, item)
  for (const q of loaded.quotaRefusals) if (storedFactIntact(q.factId, q.fact)) session.restoreQuotaRefusal(q)
  for (const domain of session.domainSpecs.keys()) await session.rebuildDomainEngine(domain)
}

/**
 * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
 * facts, group keys and anchor statements. Their outbox stays theirs to send while they live
 * (`takeOutbox` after that). Returns the domains that changed, and notifies change listeners about them.
 */
export async function syncFromStore(session: LogSessionPersistenceAccess): Promise<readonly string[]> {
  const loaded = await session.store?.load()
  if (loaded === undefined || loaded === null) return []
  for (const k of loaded.groupKeys) {
    const byEpoch = session.groupKeys.get(k.group)
    if (byEpoch?.has(k.epoch) === true) continue
    // With its seed, or the write-back would drop the seed the sibling stored
    session.setGroupKey(k.group, k.epoch, k.key, k.pseudonymSeed)
  }
  for (const { writer } of loaded.outbox) if (writer !== undefined) session.watchWriter(writer)
  const changed: string[] = []
  session.changeSource = 'store'
  try {
    session.genesis ??= loaded.genesis as DomainLogGenesis
    if (session.genesis.logId !== session.logId || computeGenesisLogId(session.genesis) !== session.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
    const anchored = session.takeStoredAnchors(loaded.anchors)
    // A sibling's settled batches are its own fold's record: this session settles its certificates itself
    for (const domain of session.restoreLanes(loaded.certificates, new Map(), loaded.voidEntries)) anchored.add(domain)
    const authority = await session.ingestEntries(AUTHORITY_DOMAIN,loaded.received.filter(e => e.domain === AUTHORITY_DOMAIN), 'store')
    // A sibling's cursors only page the service: take the further one's place (pulling again is
    // harmless). Not past a checkpoint this session does not stand on: that cursor skips the facts
    // the sibling's base holds, so this session would fold the tail alone
    const advance = (domain:string) => {
      const next = loaded.serviceCursors.get(domain)
      if (!next || session.serviceCursors.has(domain)) return false
      const stored = loaded.checkpointBases.get(domain)
      if (domain !== AUTHORITY_DOMAIN && (stored === null || !sameCheckpointBase(stored, session.checkpointBases.get(domain)))) return false
      session.serviceCursors.set(domain, next.entries)
      session.anchorCursors.set(domain, next.anchors)
      return true
    }
    const authorityAdvanced = advance(AUTHORITY_DOMAIN) || anchored.has(AUTHORITY_DOMAIN)
    // A claim a sibling disproved is not taken here either: its domain folds again without it
    const disproved = new Set<string>()
    for (const d of loaded.disproofs) {
      if (typeof d.disproof !== 'string' || session.disproved.has(d.disproof)) continue
      session.disproved.add(d.disproof)
      disproved.add(d.domain)
    }
    for (const domain of session.domainSpecs.keys()) {
      const known = session.knownFacts.get(domain)!
      const received = await session.ingestEntries(domain, loaded.received.filter(e => e.domain === domain), 'store')
      let added = received.added
      for (const [id,f] of loaded.facts.get(domain) ?? []) {
        if (known.has(id) || !storedFactIntact(id, f)) continue
        known.set(id,f)
        session.ingestClaims(f)
        added++
      }
      if (!received.locked && advance(domain) || added || authority.added || authorityAdvanced || anchored.has(domain) || disproved.has(domain)) {
        if (disproved.has(domain)) session.dropFolds(domain)
        await session.rebuildDomainEngine(domain)
        changed.push(domain)
      }
    }
  if (changed.length > 0) session.notifyChange(changed)
  } finally {
    session.changeSource = 'local'
  }
  return changed
}

/**
 * Queue the unsent writes of a sibling session that is gone (`OutboxWriters`), behind this session's
 * own. A write it got out before it could forget it goes out again as the same fact, in the
 * envelope kept with it, which the service answers with the entry it has. Returns whether any came.
 */
export async function takeOutbox(session: LogSessionPersistenceAccess, writer: string): Promise<boolean> {
  await syncFromStore(session)
  const left = ((await session.store?.load())?.outbox ?? [])
    .filter(item => item.writer === writer && !session.pendingOutbox.some(own => own.factId === item.factId))
  for (const item of left) queueStored(session, item)
  if (left.length > 0) session.notifyChange([...new Set(left.map(item => item.domain))])
  return left.length > 0
}
