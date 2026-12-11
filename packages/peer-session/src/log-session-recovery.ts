import { epochKeyCommitment } from '@chronolog/crypto'
import type { DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, type SequencerTakeover } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type {
  DomainSpec,
  DomainLogGenesis,
  StoredLogEntry,
  ChainTip,
  SettledCommandRecord,
} from './log-session-types.js'
import { type LogHistorySource, restoreLog } from './log-session-transfer.js'
import {
  LOG_HISTORY_FORMAT,
  LOG_HISTORY_MAX_STATEMENTS,
  LOG_HISTORY_MAX_FACTS,
  type LogHistoryRequest,
  type LogHistoryRun,
  type LogHistoryFact,
  type LogHistoryExport,
  historyFailure,
  HISTORY_FACT_ID,
} from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

export interface LogSessionRecoveryAccess {
  readonly store: LogSessionStore | null
  readonly genesis: DomainLogGenesis | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly domainSpecs: Map<string, DomainSpec>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly chainTips: Map<string, ChainTip>
  readonly historyComplete: Set<string>
  readonly takeovers: readonly SequencerTakeover[]
  readonly logId: LogSession['logId']
  unrestorable(): string | null
  syncClock(): Promise<void>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly identity: LogSession['identity']
  hostNow(): number
  readonly authorityView: LogAuthorityView | null
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly storeLockboxes: LogSession['storeLockboxes']
}

/**
 * The history this device verified and keeps (`LogSessionStore`), for anyone to check against
 * the log's sequencer without it (`verifyLogHistory`). `{ domain, fromHeight, toHeight }`: the
 * domain's statements in that range (from height 0, at most `LOG_HISTORY_MAX_STATEMENTS`) with
 * every entry they settle; `{ factIds }`: those facts (at most `LOG_HISTORY_MAX_FACTS`), each
 * signed by its author (the plaintext of a sealed one, as this device reads it: the export
 * discloses it), with the statement that settles it and that statement's entries once this
 * device holds it, or none while the write is on its way. The authority's chain from height 0
 * through the height those statements link (through its tip when an entry's body was withdrawn)
 * comes with them when this device holds it from height 0, so a verifier replays who held which
 * role. Fails with `LOG_HISTORY_NOT_HELD` for history this device does not keep.
 */
export async function exportHistory(session: LogSessionRecoveryAccess, request: LogHistoryRequest): Promise<LogHistoryExport> {
  const store = session.store
  if (store === null) throw historyFailure('notHeld', 'no device store keeps this log\'s history')
  // The genesis, checked against the log id, once this device took it (from its service if not yet)
  let genesis = session.genesis
  if (genesis === null && session.host !== null) genesis = await session.logGenesis().catch(() => null)
  if (genesis === null) throw historyFailure('notHeld', 'this device holds no genesis of the log yet: sync with its service first')
  await store.flush()
  const r = request as Partial<{ domain: unknown; fromHeight: unknown; toHeight: unknown; factIds: unknown }> | null
  const heights = new Map<string, Set<number>>()
  const want = (domain: string, height: number) => {
    const set = heights.get(domain) ?? new Set<number>()
    set.add(height)
    heights.set(domain, set)
  }
  const facts: LogHistoryFact[] = []
  if (r !== null && typeof r === 'object' && 'factIds' in r) {
    const ids = r.factIds
    if (!Array.isArray(ids) || ids.length === 0 || ids.length > LOG_HISTORY_MAX_FACTS || ids.some(id => typeof id !== 'string' || !HISTORY_FACT_ID.test(id))) {
      throw historyFailure('request', `name 1 to ${LOG_HISTORY_MAX_FACTS} fact ids (64 lowercase hex)`)
    }
    for (const id of new Set(ids as string[])) {
      let held: { domain: string; fact: SignedFact; settled: { height: number; position: number } | null } | null = null
      for (const domain of session.domainSpecs.keys()) {
        const rec = session.settledHistory.get(domain)?.find(s => s.factId === id)
        const fact = rec?.fact ?? session.knownFacts.get(domain)?.get(id)
        if (fact === undefined) continue
        // Settled where this device keeps the statement; otherwise still on its way here
        const kept = rec !== undefined && (session.chainTips.get(domain)?.height ?? -1) >= rec.height
        held = { domain, fact, settled: kept ? { height: rec.height, position: rec.position } : null }
        break
      }
      if (held === null) throw historyFailure('notHeld', `this device holds no fact ${id}`)
      if (held.settled !== null) want(held.domain, held.settled.height)
      facts.push(held)
    }
    if ([...heights.values()].reduce((n, s) => n + s.size, 0) > LOG_HISTORY_MAX_STATEMENTS) throw historyFailure('request', `the facts span more than ${LOG_HISTORY_MAX_STATEMENTS} statements`)
  } else {
    const domain = r?.domain
    if (typeof domain !== 'string' || (domain !== AUTHORITY_DOMAIN && !session.domainSpecs.has(domain))) throw historyFailure('request', 'name a domain of the log, or fact ids')
    const tip = session.chainTips.get(domain)?.height
    const from = r!.fromHeight ?? 0
    const to = r!.toHeight ?? (tip === undefined ? from : Math.min(tip, (from as number) + LOG_HISTORY_MAX_STATEMENTS - 1))
    if (typeof from !== 'number' || typeof to !== 'number' || !Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from < 0 || to < from || to - from >= LOG_HISTORY_MAX_STATEMENTS) {
      throw historyFailure('request', `name heights 0 <= fromHeight <= toHeight, at most ${LOG_HISTORY_MAX_STATEMENTS} statements`)
    }
    if (tip === undefined || to > tip) throw historyFailure('notHeld', `${domain}@${to} is past the chain this device verified`)
    for (let h = from; h <= to; h++) want(domain, h)
  }

  const statementAt = new Map<string, DomainSettlementStatement>()
  const statement = async (domain: string, height: number): Promise<DomainSettlementStatement> => {
    const key = `${domain}@${height}`
    let st = statementAt.get(key)
    if (st === undefined) {
      const [got] = await store.historyStatements(domain, height, height)
      if (got === null || got === undefined) throw historyFailure('notHeld', `this device keeps no statement ${key}`)
      st = got
      statementAt.set(key, st)
    }
    return st
  }
  const readRun = async (domain: string, wanted: ReadonlySet<number>): Promise<LogHistoryRun> => {
    const statements: DomainSettlementStatement[] = []
    const entries: StoredLogEntry[] = []
    for (const height of [...wanted].sort((a, b) => a - b)) {
      const st = await statement(domain, height)
      const lastTo = height === 0 ? 0 : (await statement(domain, height - 1)).to
      statements.push(st)
      if (st.from === lastTo + 1 && st.to >= st.from) {
        try {
          entries.push(...(await store.historyEntries(domain, st.from, st.to)))
        } catch (err) {
          throw historyFailure('notHeld', `this device keeps not every entry of ${domain}@${height} (${errorMessage(err)})`)
        }
      }
    }
    return { domain, statements, entries }
  }
  const runs: LogHistoryRun[] = []
  let authorityTop = -1
  for (const { domain } of genesis.domains) {
    const wanted = heights.get(domain)
    if (wanted === undefined) continue
    const run = await readRun(domain, wanted)
    for (const st of run.statements) authorityTop = Math.max(authorityTop, st.links.authorityHeight)
    // A withdrawn entry is shown withdrawn by the authority's latest state
    if (run.entries.some(e => e.publicFact === undefined && e.encryptedEnvelope === undefined)) authorityTop = Math.max(authorityTop, session.chainTips.get(AUTHORITY_DOMAIN)?.height ?? -1)
    runs.push(run)
  }
  // The authority's chain from height 0, so a verifier replays who held which role
  if (authorityTop >= 0 && session.historyComplete.has(AUTHORITY_DOMAIN) && (session.chainTips.get(AUTHORITY_DOMAIN)?.height ?? -1) >= authorityTop) {
    for (let h = 0; h <= authorityTop; h++) want(AUTHORITY_DOMAIN, h)
  }
  const authority = heights.get(AUTHORITY_DOMAIN)
  if (authority !== undefined) runs.unshift(await readRun(AUTHORITY_DOMAIN, authority))
  return { format: LOG_HISTORY_FORMAT, genesis, takeovers: session.takeovers, runs, facts }
}

/**
 * Give the log back to its service when the service lost it (answers `LOG_NOT_FOUND`: its store
 * was lost or the log deleted) but kept its sequencer identity: push the history this device
 * verified (`restoreLog`; this device must hold it whole, `canRestoreHost`, and be an admin of
 * the log), then store this device's own lockboxes again (for every group epoch key it holds).
 * The service does not get back what the history does not carry: other members' lockboxes (an
 * admitter seals them again), subscriptions, exported views, checkpoint claims and content.
 * Statements the service signed after this device's last sync are lost with it, so restore from
 * the replica that synced last. A service that holds the log answers `restored: false`.
 */
export async function restoreHost(session: LogSessionRecoveryAccess): Promise<{ readonly restored: boolean; readonly statements: number; readonly entries: number; readonly lockboxes: number }> {
  const host = session.host
  if (host === null) throw new Error('SESSION_NO_HOST')
  try {
    await host.genesisOf(session.logId)
    return { restored: false, statements: 0, entries: 0, lockboxes: 0 }
  } catch (err) {
    if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) throw err
  }
  const why = session.unrestorable()
  if (why !== null) throw new Error(`RESTORE_HISTORY_INCOMPLETE: ${why}`)
  const store = session.store!
  await store.flush()
  const tips = new Map([...session.chainTips].map(([domain, tip]) => [domain, tip.height]))
  const history: LogHistorySource = {
    genesis: session.genesis!,
    takeovers: session.takeovers,
    tipHeight: domain => tips.get(domain) ?? -1,
    statements: async (domain, fromHeight, toHeight) => {
      const got = await store.historyStatements(domain, fromHeight, toHeight)
      const missing = got.indexOf(null)
      if (missing >= 0) throw new Error(`RESTORE_HISTORY_MISSING:${domain}@${fromHeight + missing}`)
      return got as DomainSettlementStatement[]
    },
    entries: (domain, fromPosition, toPosition) => store.historyEntries(domain, fromPosition, toPosition),
  }
  await session.syncClock()
  const res = await session.withHostClock(() => restoreLog({ service: host, history, signer: session.identity, now: () => session.hostNow() }))
  // This device's own lockboxes, for every epoch key it holds that the log lists
  const registers = session.authorityView?.latest().registers
  const lockboxes: GroupLockbox[] = []
  for (const [group, byEpoch] of session.groupKeys) {
    const commitments = registers?.groups.get(group)?.commitments
    for (const [epoch, key] of byEpoch) {
      if (commitments?.get(epoch) !== epochKeyCommitment(key)) continue
      const pseudonymSeed = session.pseudonymSeeds.get(`${group}@${epoch}`)
      lockboxes.push(await sealGroupLockbox({
        logId: session.logId,
        group,
        epoch,
        epochKey: key,
        recipientPublicKeyHex: session.identity.publicKeyHex,
        recipientWrapPublicKey: session.identity.wrapPublicKey,
        ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
      }))
    }
  }
  for (let i = 0; i < lockboxes.length; i += 64) await session.storeLockboxes(lockboxes.slice(i, i + 64))
  return { restored: true, statements: res.statements, entries: res.entries, lockboxes: lockboxes.length }
}
