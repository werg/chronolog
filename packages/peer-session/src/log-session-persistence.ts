import type { ReferenceResult } from '@chronolog/datalog'
import { verifySignedFact, type SignedFact } from '@chronolog/kernel'
import {
  AUTHORITY_DOMAIN,
  AuthorityRegisters,
  evaluateAuthority,
  sequencerChainOf,
  type AuthorityRegistersRecord,
  type SequencerTakeover,
} from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisAtEpoch } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import { decodeLogWire } from './log-wire.js'
import type {
  DomainSpec,
  LogChangeSource,
  DomainLogGenesis,
  ChainTip,
  PendingOutboxItem,
  SettledCommandRecord,
} from './log-session-types.js'
import { computeGenesisLogId, authorityGenesisOf } from './log-session-genesis.js'
import { LOG_CHECKPOINT_FORMAT, type LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'

export interface LogSessionPersistenceAccess {
  readonly store: LogSessionStore | null
  readonly logId: LogSession['logId']
  genesis: DomainLogGenesis | null
  takeovers: readonly SequencerTakeover[]
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  readonly now: () => number
  authorityView: LogAuthorityView | null
  newAuthorityView(genesis: DomainLogGenesis, base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult }): LogAuthorityView
  readonly domainSpecs: Map<string, DomainSpec>
  readonly checkpointBases: Map<string, LogCheckpointBase>
  ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView
  authorityCursor: number
  readonly staleCheckpoints: Set<string>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly settledFactIds: Map<string, Set<string>>
  ingestClaims(fact: SignedFact, timeMs?: number): void
  readonly cursors: Map<string, number>
  readonly chainTips: Map<string, ChainTip>
  readonly historyComplete: Set<string>
  readonly pendingOutbox: PendingOutboxItem[]
  rebuildDomainEngine(domain: string): Promise<void>
  readonly setGroupKey: LogSession['setGroupKey']
  changeSource: LogChangeSource
  notifyChange(domains: readonly string[]): void
}

export async function restore(session: LogSessionPersistenceAccess): Promise<void> {
  const loaded = await session.store?.load()
  if (loaded === undefined || loaded === null) return
  const genesis = loaded.genesis as DomainLogGenesis
  if (genesis.logId !== session.logId || computeGenesisLogId(genesis) !== session.logId) throw new Error('SESSION_STORE_GENESIS_MISMATCH')
  session.genesis = genesis
  session.takeovers = loaded.takeovers
  for (const k of loaded.groupKeys) {
    if (k.pseudonymSeed !== undefined) session.pseudonymSeeds.set(`${k.group}@${k.epoch}`, k.pseudonymSeed)
    let byEpoch = session.groupKeys.get(k.group)
    if (!byEpoch) session.groupKeys.set(k.group, (byEpoch = new Map<number, Uint8Array>()))
    byEpoch.set(k.epoch, k.key)
  }
  if (loaded.authorityBase !== null) {
    // A checkpoint's authority, verified when it was installed: the view goes on from it
    const b = loaded.authorityBase
    const chain = sequencerChainOf(genesis, session.takeovers, { nowMs: session.now() })
    const registers = AuthorityRegisters.fromRecord(decodeLogWire(b.registers) as AuthorityRegistersRecord)
    const evaluation = evaluateAuthority(authorityGenesisAtEpoch(authorityGenesisOf(genesis), chain, b.epoch), registers, b.timeMs)
    session.authorityView = session.newAuthorityView(genesis, { height: b.height, registers, evaluation })
  }
  // A base of another format is unreadable: the domain is pulled and folded again from the start
  const refolded = new Set<string>()
  for (const [domain, base] of loaded.domainBases) {
    if (!session.domainSpecs.has(domain)) continue
    if ((base.format as string | undefined) === LOG_CHECKPOINT_FORMAT) session.checkpointBases.set(domain, base)
    else {
      refolded.add(domain)
      session.store?.dropDomainFold(domain)
    }
  }
  if (loaded.authority.length > 0 || loaded.authorityCursor > 0) {
    session.ensureAuthorityView(genesis).ingest(loaded.authority)
    session.authorityCursor = loaded.authorityCursor
  }
  const withdrawnNow = session.authorityView?.latest().registers.withdrawn.size ?? 0
  for (const [domain, base] of session.checkpointBases) if ((base.withdrawn ?? 0) < withdrawnNow) session.staleCheckpoints.add(domain)
  for (const [domain, facts] of loaded.facts) {
    const known = session.knownFacts.get(domain)
    if (known === undefined) continue
    const settled = loaded.settlements.get(domain)
    const history = session.settledHistory.get(domain)!
    const ids = session.settledFactIds.get(domain)!
    for (const [factId, fact] of facts) {
      known.set(factId, fact)
      const st = refolded.has(domain) ? undefined : settled?.get(factId)
      session.ingestClaims(fact, st?.statementTimeMs)
      if (st === undefined) continue
      ids.add(factId)
      const cp = session.checkpointBases.get(domain)
      if (cp !== undefined && st.height <= cp.height) continue
      history.push({ height: st.height, position: st.position, factId, fact, statementTimeMs: st.statementTimeMs, links: st.links })
    }
    history.sort((a, b) => a.height - b.height || a.position - b.position)
  }
  for (const [domain, position] of loaded.cursors) if (session.cursors.has(domain) && !refolded.has(domain)) session.cursors.set(domain, position)
  for (const [domain, tip] of loaded.chainTips) {
    if (domain === AUTHORITY_DOMAIN || (session.cursors.has(domain) && !refolded.has(domain))) session.chainTips.set(domain, tip)
  }
  for (const domain of loaded.historyComplete) if (!refolded.has(domain)) session.historyComplete.add(domain)
  for (const item of loaded.outbox) {
    session.pendingOutbox.push({
      domain: item.domain,
      fact: item.fact,
      factId: item.factId,
      seq: item.seq,
      ...(item.authoredEpoch !== undefined ? { authoredEpoch: item.authoredEpoch } : {}),
    })
  }
  for (const domain of session.domainSpecs.keys()) await session.rebuildDomainEngine(domain)
}

/**
 * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
 * facts, group keys and settlements. Their outbox stays theirs to send. Returns the domains that
 * changed, and notifies change listeners about them.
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
  const changed: string[] = []
  session.changeSource = 'store'
  try {
  for (const [domain, facts] of loaded.facts) {
    const known = session.knownFacts.get(domain)
    if (known === undefined) continue
    const settled = loaded.settlements.get(domain)
    let added = 0
    for (const [id, f] of facts) {
      if (known.has(id) || !verifySignedFact(f)) continue
      known.set(id, f)
      session.ingestClaims(f, settled?.get(id)?.statementTimeMs)
      added += 1
    }
    if (added > 0) {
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
