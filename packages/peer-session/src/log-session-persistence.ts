import type { LogKeys } from './log-keys.js'
import { LOG_CHECKPOINT_FORMAT, type LogCheckpointBase, sameCheckpointBase, type LogBase } from './log-session-checkpoint-format.js'
import { NO_LOG_ROWS } from './log-rows.js'
import type { DomainStates } from './log-session-states.js'
import { keptEntry, type EntryLogs, type KeptEntry } from './entry-log.js'
import type { SeatSecrets } from './seat-secrets.js'
import type { LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { AuthorityRegisters } from './authority-registers.js'
import type { FoldsOnto } from './authority-fold.js'
import type { AuthorityCheckpointBase } from './log-authority-view.js'
import { loadAfter, type AddedToRestored, type LoadedSessionState, type LogSessionStore, type StoredCertificate, type StoredOutboxItem, type StoredRefusal } from './log-session-store.js'
import type { ContactTime, GivenUp } from './contact-clock.js'
import type { SettledBatch } from './sequence-runtime.js'
import type { DomainRecord, LogChangeSource, LogCheckpoint, PendingOutboxItem } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { readableFoldSnapshot, type LogFoldSnapshot, type OwnBase } from './log-session-fold-snapshot.js'

export interface LogSessionPersistenceAccess {
  /** Builds this device made, by build key. */
  readonly ownBuilds: Map<string, string>
  readonly serviceCursors: Map<string, string>
  /** The host in use, where it isn't the one the log was opened at (`ServiceCursor.host`). */
  readonly otherHost: string | undefined
  /** What is here was read at another host. */
  readElsewhere(): void
  readonly voteCursors: Map<string, string>
  addedToRestored(added: AddedToRestored | null): void
  interpreterThere(there: boolean): void
  builtinsThere(there: boolean): void
  /** Take the votes on `domain` that this device's store kept. */
  takeStoredVotes(domain: string, votes: readonly KeptEntry[]): Promise<void>
  readonly checkpointBases: Map<string, LogBase>
  readonly states: DomainStates
  /** The checkpoints this device offers peers (`LogSession.peerCheckpoint`). */
  readonly peerCheckpoints: Map<string, LogCheckpoint>
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** This device's own folds as reopened, each tried once by the domain's first fold. */
  readonly foldSnapshots: Map<string, LogFoldSnapshot>
  /** Take the authority's entries from the store: they were checked before they were kept. How many were new. */
  /** `made`: the changes made here that the store had before it was read. */
  takeStoredAuthority(entries: readonly KeptEntry[], made?: readonly KeptEntry[]): Promise<number>
  changesMade(): readonly KeptEntry[]
  /** Start `domain` from this device's own base (`OwnBase`), which lies on `published`. */
  startFromOwn(domain: string, base: LogBase, record: OwnBase, published: LogBase | undefined): void
  /** The published checkpoint `domain` starts from, whatever own base lies on it. */
  publishedBase(domain: string): LogBase | undefined
  /** The domains whose own reading goes on behind what they show, and how many entries it had then. */
  readonly setAside: Map<string, number>
  ownBaseHolds(domain: string): Promise<boolean>
  /** `LogSession.holdEarlier`. */
  holdEarlier(domain: string): Promise<void>
  /** The domains whose votes may decide something else since they were last asked for. */
  takeVotesMoved(): readonly string[]
  /** Count of the votes on `domain` only those dated after the state it starts from. */
  startVotes(domain: string, throughMs: number): void
  /** Start a `settled-sequence` domain's heights at its checkpoint's position, before its certificates are read. */
  startLane(domain: string, base: LogBase): void
  /** Take certificates, settled batches and void entries this device's store kept, judged before they were written; returns the domains that took any. */
  /** The time in touch and the entries given up, as this device's store has them. */
  restoreOrderChanges(time: ContactTime | null, givenUp: readonly GivenUp[]): void
  /** The code that takes those is here. */
  readyOrders(): Promise<void>
  restoreLanes(certificates: readonly StoredCertificate[], batches: ReadonlyMap<string, readonly SettledBatch[]>, voided: ReadonlyMap<string, readonly string[]>): Set<string>
  readonly store: LogSessionStore | null
  readonly logId: LogSession['logId']
  begins: LoadedSessionState['begins']
  /** Begin the authority with this state of it. */
  startAuthority(base: AuthorityCheckpointBase): void
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly groupKeys: Map<string, Map<string, Uint8Array>>
  readonly seatSecrets: SeatSecrets
  readonly keys: LogKeys
  readonly domainSpecs: Map<string, DomainRecord>
  readonly entries: EntryLogs
  /** Loads what the folds of these need (`SessionLaws.readyFor_`). */
  readyFor(entries: readonly LogEntry[], registers?: FoldsOnto): Promise<void>
  readonly pendingOutbox: PendingOutboxItem[]
  /** Take over a sibling's unsent writes once it is gone (`OutboxWriters.watch`). */
  watchWriter(writer: string): void
  /** Claims this device disproved (`StoredDisproof.disproof`), never taken again. */
  readonly disproved: Set<string>
  /** A refusal read back from the store. */
  restoreRefusal(item: StoredRefusal): void
  /** An entry read back from this device's store: one this device wrote is looked at once its signers decide it. */
  restoreOwnWrite(domain: string, entry: LogEntry, origin: number | null): void
  rebuildDomainEngine(domain: string): Promise<void>
  /** This device's stored writes nobody was given yet (`StoredOutboxItem`), whichever session wrote them. */
  noteUnsent(outbox: readonly StoredOutboxItem[]): void
  /** A sibling session wrote `moved.factId` again (`LogSessionStore.moveAuthored`): the new entries stand for it here too. Whether this session's state changed. */
  takeMoved(moved: StoredRefusal, loaded: LoadedSessionState): boolean
  /** Drop a domain's kept folds, so its next rebuild folds from its base (a disproof arrived). */
  dropFolds(domain: string): void
  readonly setGroupKey: LogSession['setGroupKey']
  changeSource: LogChangeSource
  notifyChange(domains: readonly string[]): void
}

/**
 * What a kept row says, or null where it is torn or was filed by something else: such a row is dropped, and the service or a
 * link gives the entry again. Nothing is verified again: what this device (or a sibling session over the same store) wrote,
 * it checked before, and whoever can write the store can replace its keys, cursors and entries anyway.
 */
function storedEntry(row: KeptEntry): LogEntry | null {
  try { return keptEntry(row) } catch { return null }
}

/** Hold what the store kept of `domain`: how many entries were new here. */
async function holdStored(session: LogSessionPersistenceAccess, domain: string, rows: readonly KeptEntry[]): Promise<number> {
  const more = rows.flatMap(row => {
    const entry = session.entries.row(domain, row.copy) === undefined ? storedEntry(row) : null
    return entry === null ? [] : [{ row, entry }]
  })
  if (more.length > 0) await session.readyFor(more.map(({ entry }) => entry))
  return more.filter(({ row, entry }) => session.entries.row(domain, row.copy) === undefined && session.entries.hold(domain, row, entry)).length
}

/** Take up what a session over this store couldn't check or read yet. */
async function takeWaiting(session: LogSessionPersistenceAccess, waiting: readonly KeptEntry[]): Promise<void> {
  const byDomain = new Map<string, KeptEntry[]>()
  for (const row of waiting) byDomain.set(row.domain, [...byDomain.get(row.domain) ?? [], row])
  for (const [domain, rows] of byDomain) {
    if (domain === AUTHORITY_DOMAIN || session.domainSpecs.has(domain)) session.entries.restoreUnread(domain, rows.filter(row => row.unchecked !== true))
    await session.entries.take(domain, rows.filter(row => row.unchecked === true), 'store')
  }
  if (byDomain.size > 0) await session.entries.lookAgain()
}

function queueStored(session: LogSessionPersistenceAccess, { domain, factId, seq, row, writer }: StoredOutboxItem): void {
  const entry = storedEntry(row)
  if (entry !== null) session.pendingOutbox.push({ domain, factId, seq, row, entry, ...(writer !== undefined ? { writer } : {}) })
}

export async function restore(session: LogSessionPersistenceAccess): Promise<void> {
  const loaded = await session.store?.load()
  if (loaded === undefined || loaded === null) return
  if (loaded.genesis.logId !== session.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
  session.begins = loaded.begins
  for (const [key, programRef] of loaded.builds) session.ownBuilds.set(key, programRef)
  for (const k of loaded.groupKeys) {
    if (k.pseudonymSeed !== undefined) session.pseudonymSeeds.set(`${k.group}@${k.epoch}`, k.pseudonymSeed)
    let byEpoch = session.groupKeys.get(k.group)
    if (!byEpoch) session.groupKeys.set(k.group, (byEpoch = new Map<string, Uint8Array>()))
    byEpoch.set(k.epoch, k.key)
  }
  session.seatSecrets.restore(loaded.seatSecrets)
  session.keys.restore(loaded.keys)
  // Before any fold: a claim disproved in an earlier session is never shown again
  for (const d of loaded.disproofs) if (typeof d.disproof === 'string') session.disproved.add(d.disproof)
  session.addedToRestored(loaded.addedToRestored)
  session.interpreterThere(loaded.interpreterThere)
  session.builtinsThere(loaded.builtinsThere)
  for (const [d, entries] of loaded.setAside) session.setAside.set(d, entries)
  // What was read at another host says nothing of this one
  for (const [d, c] of loaded.serviceCursors) if (c.host === session.otherHost) { session.serviceCursors.set(d, c.entries); session.voteCursors.set(d, c.votes) } else session.readElsewhere()
    // A base is the state the domain's cursor stands on: one this version cannot read, or whose
    // state no longer hashes to its root, goes with its cursor (the domain is read from the start)
    const without = (d: string): void => {
      for (const cursors of [session.serviceCursors, session.voteCursors]) cursors.delete(d)
      session.store?.dropCheckpointBase(d)
    }
    const startAt = async (d: string, b: LogCheckpointBase | null): Promise<void> => {
      if (b === null || b.format !== LOG_CHECKPOINT_FORMAT || b.logId !== session.logId || b.domain !== d) { without(d); return }
      let base: LogBase
      try {
        if (d === AUTHORITY_DOMAIN) {
          const { registers, entryCount, inlineBodies, programBindings } = b.authority!
          await session.readyFor([], registers)
          session.startAuthority({
            throughMs: b.throughMs, entryCount, registers: AuthorityRegisters.fromRecord(registers),
            ...(inlineBodies !== undefined ? { inlineBodies } : {}),
            ...(Array.isArray(programBindings) ? { programBindings } : {}),
          })
          base = { ...b, log: NO_LOG_ROWS }
        } else base = { ...b, log: await session.states.log(d, b.state!) }
      } catch { without(d); return }
      session.checkpointBases.set(d, base)
      if (!loaded.ownBases.has(d)) { session.startVotes(d, b.throughMs); session.startLane(d, base) }
    }
    const lanes = (which: (domain: string) => boolean): void => {
      const of = [...loaded.domains].filter(([d]) => which(d))
      session.restoreLanes(of.flatMap(([, { certificates }]) => certificates), new Map(of.map(([d, { batches }]) => [d, batches])), new Map([...loaded.voidEntries].filter(([d]) => which(d))))
    }
    session.restoreOrderChanges(loaded.contactTime, loaded.givenUp)
    if ([...loaded.domains.values()].some(d => d.certificates.length + d.batches.length > 0)) await session.readyOrders()
    // The authority first: which key a private state is written under is a number, and the authority says whose
    const isAuthority = (d: string): boolean => d === AUTHORITY_DOMAIN, first = loaded.checkpointBases.get(AUTHORITY_DOMAIN)
    if (first !== undefined) await startAt(AUTHORITY_DOMAIN, first)
    lanes(isAuthority)
    await session.takeStoredAuthority(loaded.domains.get(AUTHORITY_DOMAIN)?.entries ?? [])
    for (const [d, b] of loaded.checkpointBases) if (!isAuthority(d)) await startAt(d, b)
    for (const [d, own] of loaded.ownBases) {
      // One whose state is not here any more is left again below (`ownBaseHolds`)
      const base = { ...own, log: await session.states.log(d, own.state!).catch(() => NO_LOG_ROWS) }
      session.startFromOwn(d, base, loaded.foldSnapshots.get(d)!.own!, session.checkpointBases.get(d))
      session.startVotes(d, own.throughMs)
      session.startLane(d, base)
    }
    lanes(d => !isAuthority(d))
    // Offered to peers as stored: a peer checks the claim and the bundle itself
    for (const [d, c] of loaded.peerCheckpoints) if (session.domainSpecs.has(d)) session.peerCheckpoints.set(d, c)
    // A kept starting point for the past this version cannot read, or whose state no longer hashes
    // to its root, is dropped
    for (const { domain, throughMs, base } of loaded.pastCheckpoints) {
      if (base !== null && base.format === LOG_CHECKPOINT_FORMAT && base.logId === session.logId && base.domain === domain && base.throughMs === throughMs) session.keepPastCheckpoint(base)
      else session.store?.dropPastCheckpoint(domain, throughMs)
    }
    for (const [domain, { votes }] of loaded.domains) await session.takeStoredVotes(domain, votes)
  for (const [domain, { entries, origins }] of loaded.domains) {
    if (!session.domainSpecs.has(domain)) continue
    await holdStored(session, domain, entries)
    const known = session.entries.known.get(domain)
    for (const [id, origin] of origins) { const entry = known?.get(id); if (entry !== undefined) session.restoreOwnWrite(domain, entry, origin) }
  }
  // Taken after the entries, so only the fold of everything held tries them
  for (const [domain, snapshot] of loaded.foldSnapshots) {
    if (session.domainSpecs.has(domain) && readableFoldSnapshot(snapshot, session.logId, domain)) session.foldSnapshots.set(domain, snapshot)
    else session.store?.dropFoldSnapshot(domain)
  }
  await takeWaiting(session, loaded.waiting)
  for (const item of loaded.outbox) queueStored(session, item)
  session.noteUnsent(loaded.outbox)
  for (const q of loaded.refusals) if (storedEntry(q.row) !== null) session.restoreRefusal(q)
  for (const domain of session.domainSpecs.keys()) {
    if (await session.ownBaseHolds(domain)) await session.rebuildDomainEngine(domain)
    else await session.holdEarlier(domain)
  }
}

/**
 * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
 * entries, group keys and votes. Their outbox stays theirs to send while they live (`takeOutbox`
 * after that). Returns the domains that changed, and notifies change listeners about them.
 */
export async function syncFromStore(session: LogSessionPersistenceAccess): Promise<readonly string[]> {
  await session.store?.flush()
  const made = session.changesMade()
  // From where this session stands, not from where the sibling would start
  const loaded = await session.store?.load(domain => { const base = domain === AUTHORITY_DOMAIN ? undefined : session.checkpointBases.get(domain); return base && loadAfter(base) })
  if (loaded === undefined || loaded === null) return []
  for (const k of loaded.groupKeys) {
    const byEpoch = session.groupKeys.get(k.group)
    if (byEpoch?.has(k.epoch) === true) continue
    // With its seed, or the write-back would drop the seed the sibling stored
    session.setGroupKey(k.group, k.key, k.pseudonymSeed)
  }
  session.seatSecrets.restore(loaded.seatSecrets)
  session.keys.restore(loaded.keys)
  for (const { writer } of loaded.outbox) if (writer !== undefined) session.watchWriter(writer)
  const changed: string[] = []
  session.changeSource = 'store'
  try {
    if (loaded.genesis.logId !== session.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
    const rows = [...loaded.domains.values()]
    // A sibling's settled batches are its own fold's record: this session settles its certificates itself
    session.restoreOrderChanges(loaded.contactTime, loaded.givenUp)
    if (rows.some(d => d.certificates.length > 0)) await session.readyOrders()
    const decided = session.restoreLanes(rows.flatMap(d => d.certificates), new Map(), loaded.voidEntries)
    const authority = await session.takeStoredAuthority(loaded.domains.get(AUTHORITY_DOMAIN)?.entries ?? [], made)
    // A sibling's cursors only page the service: take the further one's place (pulling again is
    // harmless). Not past a checkpoint this session does not stand on: that cursor skips the entries
    // the sibling's base holds, so this session would fold the tail alone
    const advance = (domain:string) => {
      const next = loaded.serviceCursors.get(domain)
      if (!next || next.host !== session.otherHost || session.serviceCursors.has(domain)) return false
      const stored = loaded.checkpointBases.get(domain)
      if (stored === null || !sameCheckpointBase(stored, session.publishedBase(domain))) return false
      session.serviceCursors.set(domain, next.entries)
      session.voteCursors.set(domain, next.votes)
      return true
    }
    for (const [domain, { votes }] of loaded.domains) await session.takeStoredVotes(domain, votes)
    for (const domain of session.takeVotesMoved()) decided.add(domain)
    const authorityAdvanced = advance(AUTHORITY_DOMAIN) || decided.has(AUTHORITY_DOMAIN)
    // A claim a sibling disproved is not taken here either: its domain folds again without it
    const disproved = new Set<string>()
    for (const d of loaded.disproofs) {
      if (typeof d.disproof !== 'string' || session.disproved.has(d.disproof)) continue
      session.disproved.add(d.disproof)
      disproved.add(d.domain)
    }
    await takeWaiting(session, loaded.waiting)
    session.noteUnsent(loaded.outbox)
    const moved = new Set<string>()
    for (const q of loaded.refusals) if (q.movedTo !== undefined && session.takeMoved(q, loaded)) moved.add(q.domain)
    for (const domain of session.domainSpecs.keys()) {
      const added = await holdStored(session, domain, loaded.domains.get(domain)?.entries ?? [])
      if (advance(domain) || added || authority || authorityAdvanced || decided.has(domain) || disproved.has(domain) || moved.has(domain)) {
        if (disproved.has(domain)) { await session.holdEarlier(domain); session.dropFolds(domain) }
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
 * own. A write it got out before it could forget it goes out again as the same copy, which the
 * service answers with the one it has. Returns whether any came.
 */
export async function takeOutbox(session: LogSessionPersistenceAccess, writer: string): Promise<boolean> {
  await syncFromStore(session)
  const left = ((await session.store?.load())?.outbox ?? [])
    .filter(item => item.writer === writer && !session.pendingOutbox.some(own => own.factId === item.factId))
  for (const item of left) queueStored(session, item)
  if (left.length > 0) session.notifyChange([...new Set(left.map(item => item.domain))])
  return left.length > 0
}
