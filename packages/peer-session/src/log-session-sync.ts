import {
  computeStatementHash,
  type EncryptedFactEnvelope,
  type DomainSettlementStatement,
  type SignedFact,
  type FoldInterruption,
} from '@chronolog/kernel'
import { buildProllyTree } from '@chronolog/prolly'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN,
  sequencerChainOf,
  statementInChain,
  type SequencerTakeover,
  type HostRequestAction,
  type SignedHostRequest,
} from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import { encodeLogWire } from './log-wire.js'
import type {
  BootResponse,
  DomainSpec,
  DomainLogGenesis,
  StoredLogEntry,
  SubmitEntryResult,
  SessionSyncResult,
  ChainTip,
  StatementDivergence,
  ChainWalk,
  PendingOutboxItem,
} from './log-session-types.js'
import { SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, errorMessage } from './log-session-wire-limits.js'
import { entryFactId, deltaEntryOf } from './log-session-history-chain.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'

/** Statements settling no entry a session fetches by height in one walk at most (the next walk goes on). */
const MAX_CHAIN_FILL = 512

/** Refusals a later sync may get past: the item stays in the outbox. */
const RETRYABLE_SUBMIT_CODES: ReadonlySet<string> = new Set(['RATE_LIMITED', 'INGRESS_RATE_LIMITED', 'LOG_FROZEN_FOR_HANDOVER', 'LOG_HANDED_OVER', 'EPOCH_ROTATION_REQUIRED'])

/** The code of a failed service request (`CODE:detail` messages), for the sync result. */
function submitErrorCode(err: unknown): string {
  const message = errorMessage(err)
  const code = /^[A-Z][A-Z0-9_]+/.exec(message)?.[0]
  return code ?? 'SUBMIT_FAILED'
}

export interface LogSessionSyncAccess {
  readonly divergences: Map<string, StatementDivergence>
  logGenesis(): Promise<DomainLogGenesis>
  readonly now: () => number
  readonly chainTips: Map<string, ChainTip>
  noteDivergence(d: StatementDivergence): void
  readonly logId: LogSession['logId']
  readonly host: LogSession['host']
  readonly domainSpecs: Map<string, DomainSpec>
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  ingestStoredEntry(domain: string, entry: StoredLogEntry, statement?: DomainSettlementStatement, deferRebuild?: boolean): Promise<'new' | 'known' | 'locked' | 'invalid' | 'withdrawn'>
  readonly locked: Map<string, { readonly group: string; readonly epoch: number }>
  readonly authorityCursor: number
  readonly cursors: Map<string, number>
  keepHistory(domain: string, linked: readonly DomainSettlementStatement[], reached: number, entries: readonly { readonly entry: StoredLogEntry; readonly byReference: boolean }[]): void
  setCursor(domain: string, position: number, tip?: ChainTip | null): void
  service: LogServiceApi | null
  readonly resolveService: ((endpoint: string) => LogServiceApi) | null
  hostNow(): number
  skewMs: number
  readonly online: boolean
  readonly pendingOutbox: PendingOutboxItem[]
  readonly refusedWrites: Map<string, { readonly domain: string; readonly code: string; readonly reason?: string }>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly store: LogSessionStore | null
  recordSettledCommand(domain: string, fact: SignedFact, statement: DomainSettlementStatement, knownFactId?: string, position?: number): void
  readonly getGroupKey: LogSession['getGroupKey']
  wrapFactForEpoch(item: PendingOutboxItem, group: string, epoch: number, epochKey: Uint8Array): Promise<EncryptedFactEnvelope>
  publishDeclaredContent(facts: readonly SignedFact[]): Promise<void>
  obtainGroupKey(group: string, epoch: number): Promise<Uint8Array | null>
  pullAuthority(): Promise<number>
  readonly authorityView: LogAuthorityView | null
  authorityAllowsMe(action: string): boolean
  rewrappedTotal: number
  rebuildDomainEngine(domain: string): Promise<void>
  divergedRejection(domain: string): { factId: string; code: string; reason: string }
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly prunedDomains: Set<string>
  authorityReached(): number
  readonly interrupted: Map<string, FoldInterruption>
}

/**
 * Check a page's statements against `domain`'s verified chain: from the last statement verified,
 * each next height must name its predecessor's hash and settle the positions that follow on (or
 * none). Statements the page leaves out between are fetched by height (with `fill`). Entries of a
 * statement that does not link are not taken; a signed conflict marks the domain diverged.
 */
export async function walkChain(session: LogSessionSyncAccess,
  domain: string,
  cursor: number,
  entries: readonly StoredLogEntry[],
  statements: readonly DomainSettlementStatement[],
  takeovers: readonly SequencerTakeover[],
  fill: boolean,
): Promise<ChainWalk> {
  const settling = new Map<number, DomainSettlementStatement>()
  const linked: DomainSettlementStatement[] = []
  if (session.divergences.has(domain)) return { linked, settling, stop: { kind: 'diverged', reason: 'diverged' } }
  const chain = sequencerChainOf(await session.logGenesis(), takeovers, { nowMs: session.now() })
  const verified = await settlingStatements(session, domain, entries, statements, takeovers)
  const tip = session.chainTips.get(domain) ?? null
  const diverged = (d: Omit<StatementDivergence, 'domain'>): ChainWalk => {
    session.noteDivergence({ domain, ...d })
    return { linked, settling, stop: { kind: 'diverged', reason: d.kind } }
  }
  if (tip !== null && !statementInChain(chain, tip.statement)) {
    // Void only when a takeover the session can check ended its epoch below it; a service that
    // just leaves takeovers out cannot vouch for the tip, which is a gap, not a divergence
    const held = chain.lastHeights.get(tip.statement.epoch)?.get(domain)
    if (chain.sequencers.has(tip.statement.epoch) && held !== undefined && held < tip.height) {
      return diverged({ height: tip.height, kind: 'orphaned', verifiedHash: tip.hash, conflictingHash: tip.hash })
    }
    return { linked, settling, stop: { kind: 'invalid', reason: `chain tip ${tip.height} not in the sequencer chain this service gave` } }
  }
  const byHeight = new Map<number, DomainSettlementStatement>()
  const hashOf = new Map<DomainSettlementStatement, string>()
  const admit = (st: DomainSettlementStatement): string | null => {
    // Statements not signed in the chain are the service's noise, never evidence
    if (st.domain !== domain || st.log !== session.logId || !statementInChain(chain, st)) return null
    const hash = computeStatementHash(st)
    hashOf.set(st, hash)
    const other = byHeight.get(st.height)
    if (other !== undefined && hashOf.get(other) !== hash) return hash
    byHeight.set(st.height, st)
    return null
  }
  for (const st of statements) {
    const clash = admit(st)
    if (clash !== null) return diverged({ height: st.height, kind: 'conflict', verifiedHash: hashOf.get(byHeight.get(st.height)!)!, conflictingHash: clash })
  }
  if (tip !== null) {
    const same = byHeight.get(tip.height)
    if (same !== undefined && hashOf.get(same) !== tip.hash) {
      return diverged({ height: tip.height, kind: 'conflict', verifiedHash: tip.hash, conflictingHash: hashOf.get(same)! })
    }
  }
  let last = cursor
  for (const e of entries) if (e.position > last) last = e.position
  if (last <= cursor) return { linked, settling, stop: null }

  // Where the chain stands: the verified tip; before any, the domain's genesis statement (height
  // 0, no predecessor); a store from before chain tips anchors at the first statement going on
  // from its cursor
  let cur: { height: number; hash: string | null; to: number } | null = tip ?? (cursor === 0 ? { height: -1, hash: null, to: 0 } : null)
  if (cur === null) {
    const anchor = [...byHeight.values()].sort((a, b) => a.height - b.height).find(st => st.from === cursor + 1 && verified.get(st.height) === st)
    if (anchor === undefined) return { linked, settling, stop: { kind: 'gap', reason: `no statement settles position ${cursor + 1}` } }
    cur = { height: anchor.height - 1, hash: anchor.predecessor, to: cursor }
  }
  const maxPageHeight = Math.max(-1, ...byHeight.keys())
  let filled = 0
  while (cur.to < last) {
    const h: number = cur.height + 1
    let st = byHeight.get(h)
    if (st === undefined && fill && session.host && filled < MAX_CHAIN_FILL && h <= maxPageHeight) {
      // The page left out heights between: fetch them (a batch at a time)
      let upTo = h
      while (upTo < maxPageHeight && !byHeight.has(upTo + 1) && upTo - h < 15) upTo += 1
      const signed = session.domainSpecs.get(domain)?.label !== undefined && session.domainSpecs.get(domain)!.label !== 'public'
      const host = session.host
      const got = await Promise.all(
        Array.from({ length: upTo - h + 1 }, (_, i) =>
          Promise.resolve(host.getStatement(session.logId, domain, h + i, signed ? { reader: session.request('pull', session.logId, { domain }) } : undefined))
            // A failed fetch leaves a gap to pull again, never evidence
            .catch(() => null),
        ),
      )
      filled += got.length
      for (const g of got) {
        if (g === null) continue
        const clash = admit(g)
        if (clash !== null) return diverged({ height: g.height, kind: 'conflict', verifiedHash: hashOf.get(byHeight.get(g.height)!)!, conflictingHash: clash })
      }
      st = byHeight.get(h)
    }
    if (st === undefined) return { linked, settling, stop: { kind: 'gap', reason: `statement ${domain}@${h} missing` } }
    const hash = hashOf.get(st)!
    if (cur.hash === null) {
      // The domain's genesis statement (signed in the chain, so a conflict, but with nothing verified to set against it)
      if (st.predecessor !== null) return { linked, settling, stop: { kind: 'invalid', reason: `statement ${domain}@0 names a predecessor` } }
    } else if (st.predecessor !== cur.hash) {
      return diverged({ height: h, kind: 'predecessor', verifiedHash: cur.hash, conflictingHash: hash })
    }
    const carries = st.from === cur.to + 1 && st.to >= st.from
    const empty = st.from === cur.to && st.to === cur.to
    if (!carries && !empty) {
      return diverged({ height: h, kind: 'positions', verifiedHash: cur.hash ?? '', conflictingHash: hash })
    }
    if (carries) {
      // Its entries must all be on the page, with the delta root they commit to
      const settles = verified.get(h)
      if (settles === undefined || computeStatementHash(settles) !== hash) return { linked, settling, stop: { kind: 'gap', reason: `entries ${st.from}..${st.to} of ${domain}@${h} withheld or invalid` } }
      settling.set(h, st)
    }
    linked.push(st)
    cur = { height: h, hash, to: st.to }
  }
  return { linked, settling, stop: null }
}

/**
 * Take a page's entries past `cursor` that the walk settled, in position order and without a
 * gap, up to the first one this device holds no key for yet; then move the cursor, and the chain
 * tip with it, to where it got. Entries past the verified chain wait for the next pull.
 */
export async function ingestChainedPage(session: LogSessionSyncAccess,
  domain: string,
  cursor: number,
  entries: readonly StoredLogEntry[],
  walk: ChainWalk,
): Promise<{ readonly reached: number; readonly lockedAt?: number; readonly newCount: number; readonly touched: boolean }> {
  let reached = cursor
  let lockedAt: number | undefined
  let newCount = 0
  let touched = false
  const kept: { entry: StoredLogEntry; byReference: boolean }[] = []
  for (const entry of [...entries].sort((a, b) => a.position - b.position)) {
    if (entry.position <= reached) continue
    const statement = walk.settling.get(entry.statementHeight)
    if (entry.position !== reached + 1 || statement === undefined) break
    const ingested = await session.ingestStoredEntry(domain, entry, statement, true)
    if (ingested === 'locked') {
      lockedAt = entry.position
      const env = entry.encryptedEnvelope
      if (env !== undefined) session.locked.set(domain, { group: env.label, epoch: env.epoch })
      break
    }
    if (ingested === 'new') newCount += 1
    // The history keeps a public fact by reference to the fact kept; an envelope whole
    // A withdrawn fact's entry is kept as it came, without a body: a restore needs its place
    if (entry.encryptedEnvelope !== undefined || ingested === 'withdrawn') kept.push({ entry, byReference: false })
    else if (ingested !== 'invalid') kept.push({ entry, byReference: true })
    touched = true
    reached = entry.position
  }
  const tip = tipAt(session, domain, walk.linked, reached)
  const current = domain === AUTHORITY_DOMAIN ? session.authorityCursor : (session.cursors.get(domain) ?? 0)
  if (reached >= current && (reached !== current || tip?.hash !== session.chainTips.get(domain)?.hash)) {
    session.keepHistory(domain, walk.linked, reached, kept)
    session.setCursor(domain, reached, tip)
  }
  return { reached, ...(lockedAt !== undefined ? { lockedAt } : {}), newCount, touched }
}

/**
 * Link statements past a domain's verified tip that settle no entry (a domain's height 0 before
 * its first write, an exported view, an authority link height), up to `tipHeight`: fetched by
 * height, each in the sequencer chain, naming its predecessor and settling nothing. A pull never
 * carries them (it pages entries), and a replica that restores its service needs them.
 */
export async function linkEmptyTail(session: LogSessionSyncAccess, domain: string, tipHeight: number, takeovers: readonly SequencerTakeover[]): Promise<void> {
  const host = session.host
  if (host === null || session.divergences.has(domain)) return
  const tip = session.chainTips.get(domain) ?? null
  const cursor = domain === AUTHORITY_DOMAIN ? session.authorityCursor : (session.cursors.get(domain) ?? 0)
  let cur: { height: number; hash: string | null; to: number } | null = tip ?? (cursor === 0 ? { height: -1, hash: null, to: 0 } : null)
  if (cur === null || !Number.isSafeInteger(tipHeight) || tipHeight <= cur.height) return
  const chain = sequencerChainOf(await session.logGenesis(), takeovers, { nowMs: session.now() })
  const signed = domain !== AUTHORITY_DOMAIN && session.domainSpecs.get(domain)?.label !== 'public'
  const linked: DomainSettlementStatement[] = []
  let newTip: ChainTip | null = null
  for (let h = cur.height + 1; h <= tipHeight && linked.length < MAX_CHAIN_FILL; ) {
    const upTo = Math.min(tipHeight, h + 15)
    const got = await Promise.all(
      Array.from({ length: upTo - h + 1 }, (_, i) =>
        Promise.resolve(host.getStatement(session.logId, domain, h + i, signed ? { reader: session.request('pull', session.logId, { domain }) } : undefined)).catch(() => null),
      ),
    )
    for (const st of got) {
      const ok =
        st !== null &&
        st.log === session.logId &&
        st.domain === domain &&
        st.height === h &&
        statementInChain(chain, st) &&
        st.predecessor === cur.hash &&
        st.from === cur.to &&
        st.to === cur.to
      if (!ok) break
      const hash = computeStatementHash(st)
      linked.push(st)
      newTip = { height: st.height, hash, to: st.to, statement: st }
      cur = { height: st.height, hash, to: st.to }
      h += 1
    }
    if (h <= upTo) break
  }
  if (newTip === null) return
  session.keepHistory(domain, linked, cursor, [])
  session.setCursor(domain, cursor, newTip)
}

/** The chain tip a cursor at `reached` stands on: the last linked statement that settles nothing past it. */
export function tipAt(session: LogSessionSyncAccess, domain: string, linked: readonly DomainSettlementStatement[], reached: number): ChainTip | null {
  let tip = session.chainTips.get(domain) ?? null
  for (const st of linked) {
    if (st.to > reached) break
    tip = { height: st.height, hash: computeStatementHash(st), to: st.to, statement: st }
  }
  return tip
}

/**
 * Move to the service a handover named, when the log's takeover chain (checked from its genesis)
 * moved past the current service and its latest takeover names an endpoint whose service is that
 * sequencer. Needs `resolveService`. Returns whether the session moved.
 */
export async function followSuccessor(session: LogSessionSyncAccess): Promise<boolean> {
  const current = session.service
  if (current === null || session.resolveService === null) return false
  const takeovers = await current.takeoversOf(session.logId)
  const chain = sequencerChainOf(await session.logGenesis(), takeovers, { nowMs: session.hostNow() })
  if ((await current.info()).sequencerPublicKeyHex === chain.sequencerHex) return false
  const latest = takeovers[takeovers.length - 1]
  const endpoint = latest?.statement.context?.['successorEndpoint']
  if (typeof endpoint !== 'string' || latest!.statement.context?.['successorKey'] !== chain.sequencerHex) return false
  const next = session.resolveService(endpoint)
  if ((await next.info()).sequencerPublicKeyHex !== chain.sequencerHex) return false
  session.service = next
  session.skewMs = 0
  return true
}

/** Position alone cannot distinguish an empty successor statement or a conflicting history. */
export function atBootTip(tip: ChainTip | undefined, cursor: number, announced: DomainSettlementStatement | undefined): boolean {
  return tip !== undefined && announced !== undefined && cursor === announced.to && tip.to === cursor &&
    tip.height === announced.height && tip.hash === computeStatementHash(announced)
}

export async function syncWithHostOnce(session: LogSessionSyncAccess, afterBoot?: BootResponse): Promise<SessionSyncResult> {
  if (!session.host || !session.online) {
    return { pulledCount: 0, pushedCount: 0, rewrappedCount: 0, rejected: [] }
  }

  let pushedCount = 0
  let rewrappedCount = 0
  const rejected: Array<{ factId: string; code: string; reason?: string }> = []

  // 1. Flush offline outbox first so offline writes trigger rewrap retry if epoch rotated while offline
  // Each domain's items go in order, a batch (one statement) at a time
  // An item leaves the outbox once it settled or the service refused it for good; anything else
  // (no key yet, a failed request, an error part-way) stays for the next sync, in order
  const taken = session.pendingOutbox.splice(0)
  const done = new Set<PendingOutboxItem>()
  const byDomain = new Map<string, PendingOutboxItem[]>()
  for (const item of taken) {
    const list = byDomain.get(item.domain) ?? []
    list.push(item)
    byDomain.set(item.domain, list)
  }
  const refuse = (domain: string, item: PendingOutboxItem, code: string, reason?: string) => {
    rejected.push({ factId: item.factId, code, ...(reason !== undefined ? { reason } : {}) })
    if (RETRYABLE_SUBMIT_CODES.has(code)) return
    // Refused for good: the write leaves the outbox and this device's state (no ghost write that
    // only this device sees); its outcome stays readable by fact id
    done.add(item)
    session.refusedWrites.set(item.factId, { domain, code, ...(reason !== undefined ? { reason } : {}) })
    session.knownFacts.get(domain)?.delete(item.factId)
    session.store?.deleteFact(domain, item.factId)
    refusedDomains.add(domain)
  }
  const refusedDomains = new Set<string>()
  let authorityRefreshed = false
  const settle = (domain: string, item: PendingOutboxItem, res: SubmitEntryResult & { ok: true }) => {
    pushedCount += 1
    done.add(item)
    session.recordSettledCommand(domain, item.fact, res.statement, item.factId, res.entry.position)
  }
  try {
    for (const [domain, items] of byDomain) {
      const spec = session.domainSpecs.get(domain)!
      try {
        for (let at = 0; at < items.length; ) {
          const chunk: { item: PendingOutboxItem; publicFact?: SignedFact; encryptedEnvelope?: EncryptedFactEnvelope }[] = []
          let bytes = 0
          for (; at < items.length && chunk.length < SUBMIT_BATCH_ENTRIES; at++) {
            const item = items[at]!
            // A batch stays well inside a request body: a large fact goes in a batch of its own
            const size = encodeLogWire(item.fact).length
            if (chunk.length > 0 && bytes + size > LOG_BATCH_BYTES) break
            bytes += size
            if (spec.label === 'public') {
              chunk.push({ item, publicFact: item.fact })
              continue
            }
            // The newest key held that is at least the authored epoch: an offline write made before a
            // rotation this device already knows of goes out under the new key at once
            const newest = session.getGroupKey(spec.label)
            const epoch = Math.max(item.authoredEpoch ?? 1, newest?.epoch ?? 1)
            const key = session.getGroupKey(spec.label, epoch)?.key
            if (!key) {
              rejected.push({ factId: item.factId, code: 'MISSING_GROUP_KEY', reason: `No key for ${spec.label}@${epoch}` })
              continue
            }
            chunk.push({ item, encryptedEnvelope: await session.wrapFactForEpoch(item, spec.label, epoch, key) })
          }
          if (chunk.length === 0) continue
          await session.publishDeclaredContent(chunk.map(c => c.item.fact))
          const results = await session.host.submitEntries(session.logId, {
            domain,
            items: chunk.map(c => (c.publicFact !== undefined ? { publicFact: c.publicFact } : { encryptedEnvelope: c.encryptedEnvelope! })),
          })
          // Items the service wants under a newer epoch: open that key once, rewrap the SAME signed
          // facts and send them again as one batch
          const rewrap = new Map<number, PendingOutboxItem[]>()
          for (const [i, res] of results.entries()) {
            const item = chunk[i]!.item
            if (res.ok) {
              settle(domain, item, res)
            } else if (res.code === 'EPOCH_ROTATION_REQUIRED' && spec.label !== 'public') {
              const list = rewrap.get(res.minWriteEpoch) ?? []
              list.push(item)
              rewrap.set(res.minWriteEpoch, list)
            } else {
              refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
            }
          }
          for (const [epoch, list] of rewrap) {
            const newKey = await session.obtainGroupKey(spec.label, epoch)
            if (newKey === null) {
              // Only a principal the log no longer lets write has lost these writes; anyone else
              // waits for a member to seal the new key to it. Decide on the log's current authority
              // (the push runs before this sync's authority pull)
              if (!authorityRefreshed) {
                authorityRefreshed = true
                await session.pullAuthority()
              }
              if (session.authorityView !== null && !session.authorityAllowsMe('write')) {
                for (const item of list) refuse(domain, item, 'MEMBER_REMOVED_NO_KEY', `No key for epoch ${epoch}`)
              } else {
                for (const item of list) rejected.push({ factId: item.factId, code: 'AWAITING_GROUP_KEY', reason: `${spec.label}@${epoch}` })
              }
              continue
            }
            const envelopes: EncryptedFactEnvelope[] = []
            for (const item of list) envelopes.push(await session.wrapFactForEpoch(item, spec.label, epoch, newKey))
            const retried = await session.host.submitEntries(session.logId, { domain, items: envelopes.map(e => ({ encryptedEnvelope: e })) })
            for (const [i, res] of retried.entries()) {
              const item = list[i]!
              if (res.ok) {
                settle(domain, item, res)
                rewrappedCount += 1
                session.rewrappedTotal += 1
              } else {
                refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
              }
            }
          }
        }
      } catch (err) {
        // A failed request leaves this domain's remaining items queued, in order; other domains
        // and the pull below still run (a write that cannot go out never stops reading)
        rejected.push({ factId: `domain:${domain}`, code: submitErrorCode(err), reason: errorMessage(err) })
      }
    }
  } finally {
    session.pendingOutbox.unshift(...taken.filter(item => !done.has(item)))
    for (const item of done) session.store?.deleteOutbox(item.factId)
  }
  for (const domain of refusedDomains) await session.rebuildDomainEngine(domain)

  // 2. The authority first (commands fold under the authority heights they link), then every domain
  // A push (even one with a lost response) may already have advanced the host beyond boot.
  const boot = taken.length === 0 && atBootTip(session.chainTips.get(AUTHORITY_DOMAIN), session.authorityCursor, afterBoot?.domainStatements[AUTHORITY_DOMAIN])
    ? afterBoot : undefined
  if (boot === undefined) await session.pullAuthority()
  if (session.divergences.has(AUTHORITY_DOMAIN)) rejected.push(session.divergedRejection(AUTHORITY_DOMAIN))
  // A takeover may have orphaned a tip this device verified before it went offline.
  const bootChain = boot !== undefined && boot.takeovers.length > 0
    ? sequencerChainOf(await session.logGenesis(), boot.takeovers, { nowMs: session.now() }) : undefined
  // Domains folded again in this pass: an interrupted fold that was not is tried again below
  const refolded = new Set<string>(refusedDomains)
  const pullDomain = async (dName: string) => {
    const rejected: SessionSyncResult['rejected'][number][] = []
    let pulledCount = 0
    let domainTouched = false
    // Only skip the initial request. Once a page says `more`, it supersedes the boot tip.
    const tip = session.chainTips.get(dName)
    if (tip !== undefined && !session.divergences.has(dName) && atBootTip(tip, session.cursors.get(dName) ?? 0, boot?.domainStatements[dName]) &&
      (bootChain === undefined || statementInChain(bootChain, tip.statement))) {
      session.locked.delete(dName)
      return { pulledCount, rejected }
    }
    try {
      // Page through what the domain gained since the cursor, along its verified statement chain
      let retried = false
      for (;;) {
        if (session.divergences.has(dName)) {
          rejected.push(session.divergedRejection(dName))
          break
        }
        const cursor = session.cursors.get(dName) ?? 0
        const tipBefore = session.chainTips.get(dName)?.hash
        // A public domain's pull is unsigned, so caches in front of the service may answer it
        const pulled = await session.withHostClock(() => session.host!.pullAfter(session.logId, dName, cursor,
          session.domainSpecs.get(dName)?.label === 'public' ? undefined : { reader: session.request('pull', session.logId, { domain: dName }) }))
        // The service no longer keeps history this device has not read yet (`history_retention`):
        // the domain starts again from a newer checkpoint (`installCheckpoints` with `rebase`)
        const pruned = pulled.entries.find(e => e.position > cursor && e.publicFact === undefined && e.encryptedEnvelope === undefined
          && session.authorityView?.withdrawn(e.factId, Number.MAX_SAFE_INTEGER) !== true)
        if (pruned !== undefined) {
          session.prunedDomains.add(dName)
          rejected.push({ factId: `domain:${dName}`, code: 'HISTORY_PRUNED', reason: `${dName}: the service dropped history from position ${pruned.position}; start again from a checkpoint` })
          break
        }
        const walk = await walkChain(session, dName, cursor, pulled.entries, pulled.statements, pulled.takeovers, true)
        const page = await ingestChainedPage(session, dName, cursor, pulled.entries, walk)
        pulledCount += page.newCount
        if (page.touched) domainTouched = true
        if (page.lockedAt === undefined) session.locked.delete(dName)
        // Stop before the first fact this device cannot read yet: it is pulled again once its key arrives
        if (page.lockedAt !== undefined) break
        if (walk.stop !== null) {
          if (walk.stop.kind === 'diverged') continue
          // A gap (left-out statements or entries, a garbled answer): pull again from the last
          // verified position; only a gap that persists is reported, and the cursor stays put
          const progressed = page.reached > cursor || session.chainTips.get(dName)?.hash !== tipBefore
          if (!progressed && retried) {
            rejected.push({ factId: `domain:${dName}`, code: walk.stop.kind === 'gap' ? 'PULL_GAP' : 'PULL_STATEMENT_INVALID', reason: `${dName}: ${walk.stop.reason}` })
            break
          }
          retried = !progressed
          continue
        }
        if (pulled.more !== true || page.reached === cursor) {
          if (pulled.more !== true) await linkEmptyTail(session, dName, pulled.tipHeight, pulled.takeovers)
          break
        }
      }
    } catch (err) {
      if (err instanceof Error && (err.message.startsWith('PULL_UNAUTHORIZED') || err.message.startsWith('PULL_STATEMENT_INVALID'))) {
        rejected.push({ factId: `domain:${dName}`, code: err.message.split(':')[0]!, reason: err.message })
      } else {
        throw err
      }
    } finally {
      if (domainTouched) {
        await session.rebuildDomainEngine(dName)
        refolded.add(dName)
      }
    }
    return { pulledCount, rejected }
  }
  // Drain all in-flight domains even on a transport failure, then report in domain order.
  const results = await Promise.all([...session.domainSpecs.keys()].map(domain => pullDomain(domain).catch((error: unknown) => ({ error }))))
  let pulledCount = 0
  for (const result of results) {
    if ('error' in result) throw result.error
    pulledCount += result.pulledCount
    rejected.push(...result.rejected)
  }

  // A domain statement may link an authority height settled after the authority was pulled above
  // (a write after a quiet spell settles a fresh one): pull it, so those commands fold settled now
  const authorityHeight = session.authorityReached()
  const waiting = [...session.chainTips].filter(([d, t]) => d !== AUTHORITY_DOMAIN && t.statement.links.authorityHeight > authorityHeight).map(([d]) => d)
  if (waiting.length > 0 && !session.divergences.has(AUTHORITY_DOMAIN)) {
    await session.pullAuthority()
    for (const d of waiting) {
      await session.rebuildDomainEngine(d)
      refolded.add(d)
    }
  }

  // A fold stopped before a fact on a fault of this device goes on once the fault is gone (the
  // content became fetchable, the sandbox recovered): every sync tries it again
  for (const d of [...session.interrupted.keys()]) if (!refolded.has(d)) await session.rebuildDomainEngine(d)

  await session.store?.flush()
  return { pulledCount, pushedCount, rewrappedCount, rejected }
}

/**
 * The statements of a page that settle its entries: each signed by the sequencer of its epoch
 * (following the log's takeovers), and its delta root recomputed from the page's entries in its
 * range. Entries without such a statement are not taken as settled.
 */
export async function settlingStatements(session: LogSessionSyncAccess,
  domain: string,
  entries: readonly StoredLogEntry[],
  statements: readonly DomainSettlementStatement[],
  takeovers: readonly SequencerTakeover[],
): Promise<Map<number, DomainSettlementStatement>> {
  const chain = sequencerChainOf(await session.logGenesis(), takeovers, { nowMs: session.now() })
  const byHeight = new Map<number, StoredLogEntry[]>()
  for (const e of entries) {
    const list = byHeight.get(e.statementHeight) ?? []
    list.push(e)
    byHeight.set(e.statementHeight, list)
  }
  const out = new Map<number, DomainSettlementStatement>()
  const scratch = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const st of statements) {
    const covered = byHeight.get(st.height)
    if (covered === undefined || st.domain !== domain || !statementInChain(chain, st)) continue
    if (covered.length !== st.to - st.from + 1 || covered.some(e => e.position < st.from || e.position > st.to || e.domain !== domain)) continue
    // Every id the statement commits to must be the one this device derives from the entry; an
    // entry without its body only for a fact the log withdrew (its id is all the delta needs)
    const withdrawnBody = (e: StoredLogEntry) => e.publicFact === undefined && e.encryptedEnvelope === undefined
      && domain !== AUTHORITY_DOMAIN && session.authorityView?.withdrawn(e.factId, Number.MAX_SAFE_INTEGER) === true
    if (covered.some(e => e.factId !== entryFactId(e) && !withdrawnBody(e))) continue
    const root = await buildProllyTree(scratch, covered.map(deltaEntryOf), { keyMode: 'hash-keyed', domain: `delta:${domain}` })
    if (root === st.delta) out.set(st.height, st)
  }
  return out
}
