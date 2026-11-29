import { bytesToHex } from '@chronolog/canonical'
import { decodeRecord, encodeRecord, evidenceDigest, type AdmissionEvidence } from '@chronolog/authority'
import { decodeSignedOperation, encryptedEnvelopeDigest, operationIdDigest } from '@chronolog/protocol'
import type { ApplicationSession, FactScope, FactsDelta } from './session.js'
import { FactIdSet } from './reconcile.js'
import { createHttpSyncClient, type HttpSyncClientOptions, type HttpSyncFactItem, type HttpSyncReconcileResult, type HttpSyncScope } from './http-sync.js'
import type { MirrorCasNode } from './cas-mirror.js'

/** `FactsDelta` source tag of facts delivered by an HTTP sync link. */
export const HTTP_SYNC_SOURCE = 'http-sync'

const SCOPES: Readonly<Record<FactScope, HttpSyncScope>> = { public: 'control', private: 'mailbox' }

/**
 * The fact id a sync-v3 store must index `bytes` under, matching session fact ids: public
 * scope (`control`) holds signed operations (op id) and encoded admission evidence (evidence
 * digest); private scope (`mailbox`) holds encrypted envelopes (envelope digest).
 */
export async function httpSyncFactId(scope: HttpSyncScope, bytes: Uint8Array): Promise<string> {
  if (scope === 'mailbox') return bytesToHex(encryptedEnvelopeDigest(bytes))
  try { return bytesToHex(operationIdDigest(decodeSignedOperation(bytes).coreBytes)) } catch { /* evidence */ }
  return evidenceDigest(decodeRecord<AdmissionEvidence>(bytes))
}

export interface HttpSyncLinkOptions extends HttpSyncClientOptions {
  /** Base URL of a `createHttpSyncHandler` endpoint (without `/sync/<scope>`). */
  readonly baseUrl: string
  /**
   * `'fallback'` (default): synchronize automatically (on local facts and every `intervalMs`)
   * only while the session has no peer link. `'always'`: regardless of peer links.
   * `synchronize()` always runs.
   */
  readonly mode?: 'fallback' | 'always'
  /** Poll period in ms (default 15 000; 0 disables polling). */
  readonly intervalMs?: number
  /** Debounce for pushing new local facts, in ms (default 50). */
  readonly pushDelayMs?: number
  readonly signal?: AbortSignal
}

export interface HttpSyncLinkResult {
  readonly control: HttpSyncReconcileResult
  readonly mailbox?: HttpSyncReconcileResult
}

export interface HttpSyncLink {
  readonly signal: AbortSignal
  /** Result of the last completed synchronization, or null. */
  readonly last: HttpSyncLinkResult | null
  /**
   * Facts this session authored locally that this link has not yet delivered to its host:
   * added when authored, removed when a completed round pushed them (or the host refused them).
   * Stays above zero while the host is unreachable, which is how a caller detects the first
   * undeliverable write. Facts delivered only to peers still count until a round completes.
   */
  readonly pendingDelivery: number
  /** Called with the new `pendingDelivery` whenever it changes. Returns an unsubscribe function. */
  onPendingDelivery(listener: (count: number) => void): () => void
  /** Reconcile both scopes now (coalesced with a running synchronization). */
  synchronize(): Promise<HttpSyncLinkResult>
  /**
   * Offer the facts the host refused for good (`HttpSyncReconcileResult.refused`) again from the
   * next round. The link does this itself when this device's membership or roles change.
   */
  resetRefused(): void
  /**
   * Ask again for the ids the host reported it cannot serve (`HttpSyncReconcileResult.unavailable`)
   * from the next round. The link does this itself when this device's membership or roles change.
   */
  resetUnavailable(): void
  close(): void
}

/**
 * Use a sync-v3 HTTP endpoint as a fact source for `session`: public facts reconcile over
 * `/sync/control`, encrypted envelopes over `/sync/mailbox` (private logs, readers only).
 * Received bytes are verified by `session.mergeFacts` and only accepted ids count as held;
 * CAS nodes replay reports missing are pulled with `casWant`. Facts the link delivers are
 * tagged `HTTP_SYNC_SOURCE`, so they are not pushed back.
 *
 * Ids the host lists but cannot serve (tombstones) and the envelopes an adopted, unsettled snapshot
 * covers count as held (`HttpSyncReconcileResult.unavailable`, `HttpSyncLocalFacts.settled`).
 */
export function connectHttpSync(session: ApplicationSession, options: HttpSyncLinkOptions): HttpSyncLink {
  const client = createHttpSyncClient(options.baseUrl, options)
  const lifetime = new AbortController()
  const signal = AbortSignal.any([lifetime.signal, session.signal, ...(options.signal === undefined ? [] : [options.signal])])
  const mode = options.mode ?? 'fallback', intervalMs = options.intervalMs ?? 15_000, pushDelayMs = options.pushDelayMs ?? 50
  let last: HttpSyncLinkResult | null = null
  let running: Promise<HttpSyncLinkResult> | undefined, again = false
  let pushTimer: ReturnType<typeof setTimeout> | undefined
  /** Facts authored locally since the last completed round of their scope: certainly not on the host yet. */
  const fresh: Record<FactScope, Set<string>> = { public: new Set(), private: new Set() }
  const pendingListeners = new Set<(count: number) => void>()
  const pendingDelivery = (): number => fresh.public.size + fresh.private.size
  let reportedPending = 0
  const reportPending = (): void => {
    const count = pendingDelivery()
    if (count === reportedPending) return
    reportedPending = count
    for (const listener of [...pendingListeners]) { try { listener(count) } catch { /* observers do not control sync */ } }
  }

  const getFacts = (scope: FactScope) => async (ids: readonly string[]): Promise<readonly HttpSyncFactItem[]> => {
    const out: HttpSyncFactItem[] = []
    for (const id of ids) {
      const facts = await session.exportFactsById(scope, [id])
      const raw = facts.publicOps[0] ?? facts.encryptedEnvelopes[0]
      if (raw !== undefined) out.push({ id, bytes: raw })
      else if (facts.evidence[0] !== undefined) out.push({ id, bytes: encodeRecord(facts.evidence[0]) })
    }
    return out
  }

  const onReceive = (scope: FactScope) => async (items: readonly HttpSyncFactItem[], casNodes: readonly MirrorCasNode[]): Promise<readonly string[]> => {
    const publicOps: Uint8Array[] = [], encryptedEnvelopes: Uint8Array[] = [], evidence: AdmissionEvidence[] = []
    for (const item of items) {
      if (scope === 'private') { encryptedEnvelopes.push(item.bytes); continue }
      try { decodeSignedOperation(item.bytes); publicOps.push(item.bytes); continue } catch { /* evidence */ }
      try { evidence.push(decodeRecord<AdmissionEvidence>(item.bytes)) } catch { /* rejected */ }
    }
    try {
      await session.mergeFacts({
        publicOps, encryptedEnvelopes, evidence, retentions: [],
        casNodes: casNodes.map(node => ({ hash: node.hash, bytes: node.bytes, partition: 'public' as const })),
      }, { source: HTTP_SYNC_SOURCE })
    } catch { /* a bad batch is reported below by what the session now holds */ }
    const held = session.factIds(scope)
    return items.filter(item => held.has(item.id)).map(item => item.id)
  }

  const reconcileScope = async (scope: FactScope): Promise<HttpSyncReconcileResult> => {
    const reconcile = async (casWant?: readonly string[]) => {
      // A private copy: the client adds ids as it accepts them; the session's own set is
      // updated by mergeFacts.
      const ids = new FactIdSet()
      for (const id of session.factIds(scope).ids('')) ids.add(id)
      const optimisticPush = [...fresh[scope]]
      const settled = session.snapshotCoveredFactIds(scope)
      const result = await client.reconcile(SCOPES[scope], {
        ids, signal, getFacts: getFacts(scope), onReceive: onReceive(scope),
        ...(optimisticPush.length > 0 ? { optimisticPush } : {}),
        ...(settled.length > 0 ? { settled } : {}),
        ...(casWant === undefined ? {} : { casWant }),
      })
      // The round completed: those facts were delivered or reported refused.
      for (const id of optimisticPush) fresh[scope].delete(id)
      reportPending()
      return result
    }
    let result = await reconcile()
    const requested = new Set<string>()
    for (let attempt = 0; attempt < 8 && !signal.aborted; attempt++) {
      const missing = session.missingCasDependencies().filter(hash => !requested.has(hash)).slice(0, 256)
      if (missing.length === 0) break
      for (const hash of missing) requested.add(hash)
      result = await reconcile(missing)
    }
    return result
  }

  // The host refuses some facts for good (`auth`: a read-only member's write), and lists some it
  // cannot serve (tombstones); the client leaves both out of later rounds. A change of this
  // device's membership or roles may change either, so it offers and asks for them again.
  const standing = (): string => {
    const pk = session.device.identity.publicKey
    return JSON.stringify([session.isBlockedAuthor(pk), session.member(pk)])
  }
  let lastStanding = standing()
  const syncOnce = async (): Promise<HttpSyncLinkResult> => {
    signal.throwIfAborted()
    const now = standing()
    if (now !== lastStanding) { lastStanding = now; client.resetRefused(); client.resetUnavailable() }
    const reader = (): boolean => session.genesis.privateLog && session.isReader(session.device.identity.publicKey)
    // Both scopes run concurrently when this device already reads; a device that becomes a reader
    // through the control round reconciles the mailbox after it.
    const early = reader() ? reconcileScope('private') : undefined
    // Mark the concurrent mailbox round handled now: if it fails before the control round
    // settles it must not surface as an unhandled rejection. `await early` still rethrows.
    early?.catch(() => undefined)
    const control = await reconcileScope('public')
    const mailbox = early !== undefined ? await early : reader() ? await reconcileScope('private') : undefined
    return last = { control, ...(mailbox === undefined ? {} : { mailbox }) }
  }

  const synchronize = (): Promise<HttpSyncLinkResult> => {
    if (running !== undefined) { again = true; return running }
    running = (async () => {
      try {
        let result = await syncOnce()
        while (again && !signal.aborted) { again = false; result = await syncOnce() }
        return result
      } finally { running = undefined; again = false }
    })()
    return running
  }

  const automatic = (): boolean => !signal.aborted && (mode === 'always' || session.diagnostics().length === 0)
  // A busy or unavailable host (429/503) gets backoff: automatic rounds pause until its
  // `Retry-After` (or an exponential delay, 1 s doubling to 60 s) plus jitter, then retry once.
  // Explicit `synchronize()` calls are never delayed.
  let backoffUntil = 0, backoffMs = 0
  let retryTimer: ReturnType<typeof setTimeout> | undefined
  const onBackgroundFailure = (err: unknown): void => {
    const failure = err as { status?: number; retryAfterMs?: number } | null
    if (signal.aborted || (failure?.status !== 429 && failure?.status !== 503)) return
    backoffMs = Math.min(60_000, backoffMs === 0 ? 1_000 : backoffMs * 2)
    const delay = Math.max(failure.retryAfterMs ?? 0, backoffMs) * (1 + Math.random() * 0.5)
    backoffUntil = Date.now() + delay
    clearTimeout(retryTimer)
    retryTimer = setTimeout(() => { retryTimer = undefined; backoffUntil = 0; background() }, delay)
    ;(retryTimer as { unref?(): void }).unref?.()
  }
  const background = (): void => {
    if (!automatic() || Date.now() < backoffUntil) return
    void synchronize().then(() => { backoffMs = 0 }, onBackgroundFailure)
  }

  const stopFacts = session.onFacts((delta: FactsDelta) => {
    for (const item of delta.items) if (item.source === undefined) fresh[item.scope].add(item.id)
    reportPending()
    if (!delta.items.some(item => item.source !== HTTP_SYNC_SOURCE)) return
    if (pushTimer !== undefined || !automatic()) return
    pushTimer = setTimeout(() => { pushTimer = undefined; background() }, pushDelayMs)
  })
  const poll = intervalMs > 0 ? setInterval(background, intervalMs) : undefined
  ;(poll as { unref?(): void } | undefined)?.unref?.()

  const close = (): void => {
    if (lifetime.signal.aborted) return
    lifetime.abort(new Error('HTTP_SYNC_CLOSED'))
    stopFacts()
    clearInterval(poll)
    clearTimeout(pushTimer)
    clearTimeout(retryTimer)
    pendingListeners.clear()
  }
  signal.addEventListener('abort', close, { once: true })
  background()

  return {
    signal,
    get last() { return last },
    get pendingDelivery() { return pendingDelivery() },
    onPendingDelivery(listener) {
      if (signal.aborted) return () => {}
      pendingListeners.add(listener)
      return () => { pendingListeners.delete(listener) }
    },
    synchronize,
    resetRefused: () => client.resetRefused(),
    resetUnavailable: () => client.resetUnavailable(),
    close,
  }
}
