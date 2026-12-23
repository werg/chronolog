/**
 * Shared durable, checkpoint-first Release Channel follower pool (`ChannelFollowerPool`,
 * docs/SOVEREIGN_UPDATES.md §5.4–§5.6).
 *
 * - Shares ONE durable `BytesStore` + `ContentAddressedStore` and ONE checkpointed replica per
 *   `(sourceLogId, viewName)` across all N local pages and sessions on a device/profile.
 * - Supports both public channels and private (key-group encrypted) org channels (enforcing §4.1).
 * - Supports Standard `mode: 'push'` (Layer-1 export wakeup notices + untrusted `notifyHint()` +
 *   WebRTC `import-cut` gossip) AND Paranoid `mode: 'poll'` (zero host watches, zero host hints).
 * - Enforces multi-hop chain depth (`MAX_CHANNEL_HOPS`) and cycle detection.
 * - Provides deterministic presence-ranked relay backoff (`computeRelayBackoffMs`) to avoid
 *   thundering-herd relays on popular pages, plus `channel_stale` diagnostics.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeProllyProof, encodeProllyRangeProof } from '@chronolog/prolly'
import { ContentAddressedStore, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import {
  isWellFormedObservationCut,
  verifyExportedViewCutQuorum,
  type ExportedViewCut,
  type QuorumState,
  briefCut,
} from './log-signatures.js'
import {
  deriveInitialQuorumFromGenesis, parseReleaseChannelEntry,
  MAX_CHANNEL_HOPS,
  verifyImportProofBundle, verifyPrivateChannelTrackPayload,
  type ImportProofBundle,
  type TrackRule,
} from './release-track.js'
import { collectReleaseEvidence, verifyReleaseEvidence } from './release-observation.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { encodeLogWire, decodeLogWire } from './log-wire.js'
import { computeGenesisLogId } from './log-session-genesis.js'
import type { LogApplicationSession } from './log-application.js'
import { signHostRequest, domainPrivacyAt, importSigners, type SourceGenesis } from './datalog-authority.js'

export interface PrivateChannelEpoch {
  readonly group: string
  readonly epoch: bigint
  readonly key: Uint8Array
}

type SealedChannelPayload = Awaited<ReturnType<typeof encryptEpochPayload>>
interface ChannelCheckpoint {
  readonly genesis: DomainLogGenesis
  readonly cut: ExportedViewCut
  readonly proofs?: ImportProofBundle
}

function channelAad(source: string, view: string, group: string): Uint8Array {
  return utf8(encodeLogWire(['chronolog-channel/v1', source, view, group]))
}

/** Seal a complete proof bundle for transport or bridge it to another group epoch. */
export async function sealChannelPayload(epoch: PrivateChannelEpoch, payload: ChannelCheckpoint): Promise<SealedChannelPayload> {
  const { logId, viewName } = payload.cut
  return encryptEpochPayload(epoch.key, epoch.epoch, utf8(encodeLogWire(payload)), channelAad(logId, viewName, epoch.group))
}

export interface ChannelFollowSpec {
  readonly sourceLogId: string
  readonly sourceGenesis?: DomainLogGenesis
  readonly viewName: string
  readonly host?: LogServiceApi
  /** Optional untrusted HTTPS CAS mirror URLs for verified artifact prefetch. */
  readonly mirrorUrls?: readonly string[]
  /** `'push'` subscribes to Layer-1 notices & hints; `'poll'` is Paranoid (zero host watches/hints). */
  readonly mode: 'push' | 'poll' | 'manual'
  readonly pollIntervalMs?: number
  /** Keys/prefixes to prove from the view (`['std/*', 'advisory/*', 'template/notes']`). */
  readonly keys?: readonly string[]
  /** Expected publication cadence for `channel_stale` diagnostics (ms). */
  readonly expectedCadenceMs?: number
  /** Optional private org key-group label when following a private encrypted channel. */
  readonly privateGroupId?: string
  readonly privateEpoch?: PrivateChannelEpoch
  readonly readEncrypted?: () => Promise<SealedChannelPayload | null>
  readonly sourceDomain?: string
  /** Multi-hop ancestry chain (for cycle & depth checks). */
  readonly ancestry?: readonly string[]
  /** Optional auth policy override (`'quorum' | 'observation'`). */
  readonly authPolicy?: 'quorum' | 'observation'
}

export interface ChannelCutSnapshot {
  readonly sourceLogId: string
  readonly viewName: string
  readonly cut: ExportedViewCut | null
  readonly quorumState: QuorumState | null
  readonly proofs: ImportProofBundle | null
  readonly entries: ReadonlyMap<string, Uint8Array | null>
  readonly ranges: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
  readonly checkedAtMs: number
  readonly staleChannel: boolean
  readonly lastError: string | null
}

export interface ChannelHandle {
  readonly key: string
  readonly sourceLogId: string
  readonly viewName: string
  snapshot(): ChannelCutSnapshot
  relayTo(page: LogApplicationSession, trackId: string): Promise<void>
  checkNow(): Promise<ChannelCutSnapshot>
  /** Accept an untrusted external wakeup hint (ignored in Paranoid `mode: 'poll'`). */
  notifyHint(hint?: { readonly cutTimeMs?: number; readonly viewRoot?: string }): void
  /** Ingest a verified cut gossiped from a WebRTC peer (`import-cut`). */
  ingestEncrypted(payload: SealedChannelPayload): Promise<boolean>
  ingestGossipedCut(cut: ExportedViewCut, proofs?: ImportProofBundle): Promise<boolean>
  subscribe(listener: (snapshot: ChannelCutSnapshot) => void): () => void
  release(): void
}

/**
 * Deterministic presence-ranked relay backoff (docs/SOVEREIGN_UPDATES.md §5.6):
 * orders online readers deterministically by `SHA-256(viewRoot || ':' || principalHex)` so rank 0
 * relays at ~250ms, rank 1 at ~2000ms, and higher ranks at 5–15s—avoiding thundering herds when
 * hundreds of online peers receive a push simultaneously.
 */
export function computeRelayBackoffMs(
  myPrincipalHex: string,
  onlinePrincipals: readonly string[],
  viewRoot: string,
): number {
  const unique = [...new Set([...onlinePrincipals, myPrincipalHex])]
  const ranked = unique
    .map(p => ({ p, score: bytesToHex(sha256Sync(utf8(`${viewRoot}:${p}`))) }))
    .sort((a, b) => (a.score < b.score ? -1 : a.score > b.score ? 1 : 0))
  const rank = ranked.findIndex(r => r.p === myPrincipalHex)
  if (rank <= 0) return 250
  if (rank === 1) return 2_000
  return Math.min(15_000, 3_500 + rank * 1_250)
}

/** Validate multi-hop channel ancestry (max depth `MAX_CHANNEL_HOPS` and zero cycles). */
export function assertValidChannelAncestry(sourceLogId: string, ancestry: readonly string[] = []): readonly string[] {
  if (ancestry.includes(sourceLogId)) {
    throw new Error(`CHANNEL_CYCLE_DETECTED: ${sourceLogId} already appears in channel ancestry`)
  }
  if (ancestry.length >= MAX_CHANNEL_HOPS) {
    throw new Error(`CHANNEL_HOP_LIMIT_EXCEEDED: channel chain exceeds ${MAX_CHANNEL_HOPS} hops`)
  }
  return [...ancestry, sourceLogId]
}

interface PoolEntry {
  readonly key: string
  readonly spec: ChannelFollowSpec
  readonly listeners: Set<(snap: ChannelCutSnapshot) => void>
  readonly keysWanted: Set<string>
  restored: Promise<void> | null
  durable: Uint8Array | null
  refCount: number
  genesis: DomainLogGenesis | null
  quorumState: QuorumState | null
  cut: ExportedViewCut | null
  proofs: ImportProofBundle | null
  entries: Map<string, Uint8Array | null>
  ranges: Map<string, ReadonlyMap<string, Uint8Array>>
  checkedAtMs: number
  lastError: string | null
  subscriptionId: string | null
  timer: ReturnType<typeof setInterval> | null
  inflight: Promise<ChannelCutSnapshot> | null
}

/**
 * Shared per-device/profile Release Channel follower pool.
 * Keeps one durable checkpointed replica + shared CAS per `(sourceLogId, viewName)` across all
 * pages and sessions on the device.
 */
export class ChannelFollowerPool {
  readonly store: BytesStore
  readonly cas: ContentAddressedStore
  readonly #identity: LogPrincipalIdentity
  readonly #now: () => number
  readonly #entries = new Map<string, PoolEntry>()
  #closed = false
  readonly #connections = new Set<() => void>()
  /** The cut listeners of attached peer links (`attachPeerGossip`): every entry, current and later, has them. */
  readonly #gossip = new Set<(snap: ChannelCutSnapshot) => void>()

  constructor(options: {
    readonly store?: BytesStore
    readonly cas?: ContentAddressedStore
    readonly identity?: LogPrincipalIdentity
    readonly now?: () => number
  } = {}) {
    this.store = options.store ?? new MemoryBytesStore()
    this.cas = options.cas ?? new ContentAddressedStore({ store: this.store })
    this.#identity = options.identity ?? createLogIdentity()
    this.#now = options.now ?? Date.now
  }

  /** Number of deduplicated shared source channel entries currently active in this pool. */
  get size(): number { return this.#entries.size }

  follow(spec: ChannelFollowSpec): ChannelHandle {
    if (this.#closed) throw new Error('CHANNEL_FOLLOWER_POOL_CLOSED')
    assertValidChannelAncestry(spec.sourceLogId, spec.ancestry)
    if (spec.sourceGenesis && computeGenesisLogId(spec.sourceGenesis) !== spec.sourceLogId) throw new Error('CHANNEL_GENESIS_MISMATCH')
    if (spec.privateGroupId !== spec.privateEpoch?.group) throw new Error('CHANNEL_PRIVATE_EPOCH_REQUIRED')
    // Subscribers share storage but never a weaker auth policy, discovery mode or proof subscription.
    const key = 'channel/v1/' + bytesToHex(sha256Sync(utf8(encodeLogWire([
      spec.sourceLogId, spec.sourceDomain, spec.viewName, spec.privateGroupId, spec.privateEpoch?.epoch, spec.privateEpoch && bytesToHex(sha256Sync(spec.privateEpoch.key)),
      spec.mode, spec.authPolicy, spec.pollIntervalMs, spec.expectedCadenceMs, [...new Set(spec.keys)].sort(),
    ]))))
    let entry = this.#entries.get(key)
    if (entry === undefined) {
      entry = {
        key,
        spec,
        listeners: new Set(),
        keysWanted: new Set(spec.keys ?? []),
        restored: null, durable: null, refCount: 0,
        genesis: spec.sourceGenesis ?? null,
        quorumState: spec.sourceGenesis ? deriveInitialQuorumFromGenesis(spec.sourceGenesis, spec.viewName) : null,
        cut: null,
        proofs: null,
        entries: new Map(),
        ranges: new Map(),
        checkedAtMs: 0,
        lastError: null,
        subscriptionId: null,
        timer: null,
        inflight: null,
      }
      this.#entries.set(key, entry)
      for (const gossip of this.#gossip) entry.listeners.add(gossip)
      if (spec.mode === 'poll' && (spec.pollIntervalMs ?? 0) > 0) {
        entry.timer = setInterval(() => { void this.#check(entry!).catch(() => {}) }, Math.max(500, spec.pollIntervalMs!))
        ;(entry.timer as { unref?: () => void }).unref?.()
      }
    } else {
      for (const k of spec.keys ?? []) entry.keysWanted.add(k)
    }
    entry.refCount += 1

    const target = entry
    let released = false
    return {
      key,
      sourceLogId: spec.sourceLogId,
      viewName: spec.viewName,
      snapshot: () => this.#snapshot(target),
      checkNow: () => this.#check(target),
      relayTo: async (page, id) => {
        await this.#restore(target)
        await relayChannel(page, id, target)
      },
      notifyHint: () => {
        // Paranoid silence: `mode: 'poll'` NEVER acts on external untrusted host hints!
        if (target.spec.mode !== 'push') return
        void this.#check(target).catch(() => {})
      },
      ingestEncrypted: async payload => {
        await this.#restore(target)
        return this.#openPrivate(target, payload).catch(() => false)
      },
      ingestGossipedCut: async (cut, proofs) => {
        if (target.spec.privateGroupId !== undefined) return false
        await this.#restore(target)
        return this.#applyVerifiedCut(target, cut, proofs)
      },
      subscribe: listener => {
        target.listeners.add(listener)
        return () => { target.listeners.delete(listener) }
      },
      release: () => {
        if (released) return
        released = true
        target.refCount = Math.max(0, target.refCount - 1)
        if (target.refCount === 0) {
          this.#disposeEntry(target)
        }
      },
    }
  }

  /** Follow one governed page track until released. Recheck soak maturity even on an unchanged source. */
  async connectTrack(page: LogApplicationSession, id: string, options: Parameters<ChannelFollowerPool['followTrack']>[1] & {
    readonly intervalMs?: number
    readonly onError?: (error: unknown) => void
  }) {
    await page.sync()
    const { rule } = destinationTrack(page, id)
    const handle = this.followTrack(rule, options)
    let closed = false
    let pending: Promise<void> | undefined
    const refresh = () => pending ??= (async () => {
      if (closed) return
      const snapshot = await handle.checkNow()
      if (closed) return
      if (!snapshot.cut) throw new Error(snapshot.lastError ?? 'CHANNEL_CUT_UNAVAILABLE')
      const current = destinationTrack(page, id)
      if (encodeLogWire(current.rule) !== encodeLogWire(rule)) throw new Error('CHANNEL_TRACK_CHANGED')
      if (current.committed?.root !== snapshot.cut.viewRoot || current.committed.cutTimeMs !== snapshot.cut.cutTimeMs ||
          (current.group && !await readPrivateTrack(page, id).catch(() => null))) {
        await handle.relayTo(page, id)
        await page.sync()
      }
      await activateMatureTracks(page, id)
    })().finally(() => { pending = undefined })
    const run = () => { void refresh().catch(error => options.onError?.(error)) }
    const unsubscribe = handle.subscribe(run)
    const timer = setInterval(run, Math.max(500, options.intervalMs ?? 60_000))
    ;(timer as { unref?: () => void }).unref?.()
    const release = () => {
      closed = true
      clearInterval(timer)
      unsubscribe()
      handle.release()
      this.#connections.delete(release)
    }
    this.#connections.add(release)
    try { await refresh() } catch (error) { release(); throw error }
    return { refresh, release, snapshot: () => handle.snapshot() }
  }

  /** Helper: follow a governed `TrackRule` directly. */
  followTrack(rule: TrackRule, options: {
    readonly host?: LogServiceApi
    readonly sourceGenesis?: DomainLogGenesis
    readonly paranoid?: boolean
    readonly mirrorUrls?: readonly string[]
    readonly ancestry?: readonly string[]
    readonly privateGroupId?: string
    readonly privateEpoch?: PrivateChannelEpoch
    readonly readEncrypted?: () => Promise<SealedChannelPayload | null>
  } = {}): ChannelHandle {
    if (rule.targetPrivateDomain !== undefined && !options.privateEpoch) throw new Error('CHANNEL_PRIVATE_EPOCH_REQUIRED')
    return this.follow({
      sourceLogId: rule.sourceLogId,
      sourceDomain: rule.sourceDomain,
      ...(options.privateEpoch ? { privateEpoch: options.privateEpoch } : {}),
      ...(options.readEncrypted ? { readEncrypted: options.readEncrypted } : {}),
      ...(options.sourceGenesis !== undefined ? { sourceGenesis: options.sourceGenesis } : {}),
      viewName: rule.viewName,
      ...(options.host !== undefined ? { host: options.host } : {}),
      ...(options.mirrorUrls !== undefined ? { mirrorUrls: options.mirrorUrls } : {}),
      mode: options.paranoid === true ? 'poll' : 'push',
      keys: rule.keys,
      authPolicy: rule.authPolicy,
      ...(rule.expectedCadenceMs !== undefined ? { expectedCadenceMs: rule.expectedCadenceMs } : {}),
      ...(options.privateGroupId !== undefined ? { privateGroupId: options.privateGroupId } : {}),
      ...(options.ancestry !== undefined ? { ancestry: options.ancestry } : {}),
    })
  }

  #snapshot(entry: PoolEntry): ChannelCutSnapshot {
    const now = this.#now()
    const cadence = entry.spec.expectedCadenceMs
    const staleChannel = cadence !== undefined && (
      entry.cut === null
        ? (entry.checkedAtMs > 0 && now - entry.checkedAtMs > cadence)
        : now - entry.cut.cutTimeMs > cadence
    )
    return {
      sourceLogId: entry.spec.sourceLogId,
      viewName: entry.spec.viewName,
      cut: entry.cut,
      quorumState: entry.quorumState,
      proofs: entry.proofs,
      entries: new Map(entry.entries),
      ranges: new Map(entry.ranges),
      checkedAtMs: entry.checkedAtMs,
      staleChannel,
      lastError: entry.lastError,
    }
  }

  #emit(entry: PoolEntry): void {
    const snap = this.#snapshot(entry)
    for (const listener of entry.listeners) {
      try { listener(snap) } catch { /* listener errors must not disrupt pool */ }
    }
  }

  async #ensurePushWatch(entry: PoolEntry): Promise<void> {
    // Strictly skipped in Paranoid `mode: 'poll'` or `mode: 'manual'`!
    if (entry.spec.mode !== 'push' || entry.subscriptionId !== null || !entry.spec.host) return
    try {
      const sub = await entry.spec.host.registerSubscription(signHostRequest({
        logId: entry.spec.sourceLogId,
        action: 'subscribe',
        body: { group: `export:${entry.spec.viewName}`, opaqueTags: [], layer1Wakeups: true },
        signer: this.#identity,
        issuedAtMs: this.#now(),
      }))
      entry.subscriptionId = sub.subscriptionId
    } catch {
      // Non-fatal: e.g. anonymous visitor on a host where Layer-1 subscribe requires membership
    }
  }

  async #openPrivate(entry: PoolEntry, payload: SealedChannelPayload, restoring = false): Promise<boolean> {
    const { privateEpoch, sourceLogId, viewName } = entry.spec
    if (!privateEpoch || payload.epoch !== privateEpoch.epoch) return false
    const plain = await decryptEpochPayload(privateEpoch.key, payload, channelAad(sourceLogId, viewName, privateEpoch.group))
    return this.#acceptCheckpoint(entry, decodeLogWire(new TextDecoder().decode(plain)) as ChannelCheckpoint, restoring)
  }

  async #acceptCheckpoint(entry: PoolEntry, saved: ChannelCheckpoint, restoring: boolean): Promise<boolean> {
    if (saved.genesis.logId !== entry.spec.sourceLogId || computeGenesisLogId(saved.genesis) !== entry.spec.sourceLogId) return false
    entry.genesis ??= saved.genesis
    return this.#applyVerifiedCut(entry, saved.cut, saved.proofs, restoring)
  }

  #restore(entry: PoolEntry): Promise<void> {
    return entry.restored ??= (async () => {
      const bytes = await this.store.get(entry.key)
      if (!bytes) return
      entry.durable = bytes
      const record = decodeLogWire(new TextDecoder().decode(bytes))
      const ok = entry.spec.privateEpoch
        ? await this.#openPrivate(entry, record as SealedChannelPayload, true)
        : await this.#acceptCheckpoint(entry, record as ChannelCheckpoint, true)
      if (!ok) throw new Error('CHANNEL_CHECKPOINT_INVALID')
    })()
  }

  async #check(entry: PoolEntry): Promise<ChannelCutSnapshot> {
    if (entry.inflight !== null) return entry.inflight
    entry.inflight = (async () => {
      try {
        await this.#restore(entry)
        if (entry.spec.privateEpoch) {
          const encrypted = await entry.spec.readEncrypted?.()
          if (encrypted && !await this.#openPrivate(entry, encrypted)) throw new Error('CHANNEL_PRIVATE_INVALID')
          entry.checkedAtMs = this.#now()
          entry.lastError = null
          return this.#snapshot(entry)
        }
        const host = entry.spec.host
        if (!host) {
          entry.checkedAtMs = this.#now()
          return this.#snapshot(entry)
        }
        if (entry.genesis === null) {
          const genesis = await host.genesisOf(entry.spec.sourceLogId)
          if (genesis.logId !== entry.spec.sourceLogId || computeGenesisLogId(genesis) !== entry.spec.sourceLogId) throw new Error('CHANNEL_GENESIS_MISMATCH')
          entry.genesis = genesis
          entry.quorumState = deriveInitialQuorumFromGenesis(entry.genesis, entry.spec.viewName)
        }
        await this.#ensurePushWatch(entry)

        // Read the latest exported view cut and fetch selective proofs for all wanted keys/prefixes
        const page = await host.readExportedView(entry.spec.sourceLogId, entry.spec.viewName, { limit: 1 })
        const cut = page.cut
        if (entry.cut !== null && cut.cutTimeMs === entry.cut.cutTimeMs && cut.viewRoot === entry.cut.viewRoot) {
          entry.checkedAtMs = this.#now()
          entry.lastError = null
          return this.#snapshot(entry)
        }

        const entryProofs: { key: string; proof: Uint8Array }[] = []
        const rangeProofs: { prefix: string; proof: Uint8Array }[] = []
        for (const spec of [...entry.keysWanted].sort()) {
          if (spec.endsWith('*')) {
            const prefix = spec.slice(0, -1)
            const bundle = await host.proveExportedViewRange(entry.spec.sourceLogId, entry.spec.viewName, { prefix: utf8(prefix) }, cut.cutTimeMs)
            rangeProofs.push({ prefix, proof: encodeProllyRangeProof(bundle.proof) })
          } else {
            const bundle = await host.proveExportedViewLookup(entry.spec.sourceLogId, entry.spec.viewName, utf8(spec), cut.cutTimeMs)
            entryProofs.push({ key: spec, proof: encodeProllyProof(bundle.proof) })
          }
        }
        const proofs: ImportProofBundle = { entries: entryProofs, ranges: rangeProofs }

        const accepted = await this.#applyVerifiedCut(entry, cut, proofs)
        if (!accepted) {
          entry.lastError = 'cut failed cryptographic verification'
        } else {
          entry.lastError = null
        }
        entry.checkedAtMs = this.#now()
        return this.#snapshot(entry)
      } catch (err) {
        entry.checkedAtMs = this.#now()
        entry.lastError = err instanceof Error ? err.message : String(err)
        return this.#snapshot(entry)
      } finally {
        entry.inflight = null
      }
    })()
    return entry.inflight
  }

  /**
   * Wire a peer fact link (`PeerFactLink` or compatible `{ sendImportCut }`) into this pool so:
   * - Incoming `import-cut` gossip messages feed every matching public channel handle via `ingestGossipedCut`.
   * - Newly verified public cuts on handles in this pool are gossiped out over `link.sendImportCut`.
   */
  attachPeerGossip(
    link: { readonly sendImportCut: (payload: { readonly alias: string; readonly sourceLogId: string; readonly viewName: string; readonly cut: ExportedViewCut; readonly proofs?: ImportProofBundle }) => void },
    options: { readonly alias?: string } = {},
  ): {
    readonly onImportCut: (payload: { readonly sourceLogId: string; readonly viewName: string; readonly cut: ExportedViewCut; readonly proofs?: ImportProofBundle }) => Promise<number>
    readonly broadcastCurrent: () => void
    readonly detach: () => void
  } {
    const alias = options.alias ?? 'release'
    // The cut last sent per entry: cuts only move forward, so one key per followed channel bounds it
    const gossipSent = new Map<string, string>()
    const sendEntry = (entry: PoolEntry) => {
      if (entry.spec.privateGroupId !== undefined || entry.cut === null) return
      const sent = `${entry.cut.cutTimeMs}|${entry.cut.viewRoot}`
      if (gossipSent.get(entry.key) === sent) return
      gossipSent.set(entry.key, sent)
      if (gossipSent.size > this.#entries.size) for (const key of gossipSent.keys()) if (!this.#entries.has(key)) gossipSent.delete(key)
      try {
        link.sendImportCut({
          alias,
          sourceLogId: entry.spec.sourceLogId,
          viewName: entry.spec.viewName,
          cut: entry.cut,
          ...(entry.proofs !== null ? { proofs: entry.proofs } : {}),
        })
      } catch { /* link may have closed */ }
    }
    const listener = (snap: ChannelCutSnapshot) => {
      for (const entry of this.#entries.values()) {
        if (entry.spec.sourceLogId === snap.sourceLogId && entry.spec.viewName === snap.viewName) sendEntry(entry)
      }
    }
    // Channels followed after the link attached are gossiped too (`follow` adds the listener)
    this.#gossip.add(listener)
    for (const entry of this.#entries.values()) entry.listeners.add(listener)
    return {
      onImportCut: async payload => {
        let accepted = 0
        for (const entry of this.#entries.values()) {
          if (entry.spec.privateGroupId !== undefined) continue
          if (entry.spec.sourceLogId !== payload.sourceLogId || entry.spec.viewName !== payload.viewName) continue
          await this.#restore(entry)
          // The link that brought the cut holds it: taking it does not send it back over this link
          const prior = gossipSent.get(entry.key)
          gossipSent.set(entry.key, `${payload.cut.cutTimeMs}|${payload.cut.viewRoot}`)
          if (await this.#applyVerifiedCut(entry, payload.cut, payload.proofs)) accepted++
          else if (prior === undefined) gossipSent.delete(entry.key)
          else gossipSent.set(entry.key, prior)
        }
        return accepted
      },
      broadcastCurrent: () => {
        for (const entry of this.#entries.values()) sendEntry(entry)
      },
      detach: () => {
        this.#gossip.delete(listener)
        for (const entry of this.#entries.values()) entry.listeners.delete(listener)
        gossipSent.clear()
      },
    }
  }

  /** Verify a cut (from host or WebRTC `import-cut` gossip) monotonically before accepting it. */
  async #applyVerifiedCut(entry: PoolEntry, cut: ExportedViewCut, proofs?: ImportProofBundle, restoring = false): Promise<boolean> {
    if (!entry.genesis || (entry.spec.sourceDomain !== undefined && cut.domain !== entry.spec.sourceDomain)) return false
    const previous = entry.cut
    if (cut.logId !== entry.spec.sourceLogId || cut.viewName !== entry.spec.viewName) return false
    if (entry.cut !== null && (cut.cutTimeMs < entry.cut.cutTimeMs || (cut.cutTimeMs === entry.cut.cutTimeMs && cut.viewRoot !== entry.cut.viewRoot))) {
      return false
    }
    const authPolicy = entry.spec.authPolicy
    let nextQuorum = entry.quorumState
    if (cut.v !== 2) return false
    if (cut.auth.kind === 'quorum') {
      if (authPolicy === 'observation') return false
      const held = entry.quorumState ?? (entry.genesis ? deriveInitialQuorumFromGenesis(entry.genesis, entry.spec.viewName) : null)
      if (!held) return false
      const verified = verifyExportedViewCutQuorum(cut, held)
      if (!verified.ok) return false
      nextQuorum = verified.state
    } else if (cut.auth.kind === 'observation') {
      if (!isWellFormedObservationCut(cut)) return false
      if (!proofs?.observation && !entry.spec.privateEpoch && entry.spec.host) {
        await fetchPublicRoots(this.cas, entry.spec.host, cut.logId, new Set([cut.auth.certificateRef.slice('cas:sha256-'.length)]))
      }
      const observation = proofs?.observation ?? await collectReleaseEvidence(this.cas, cut.auth.certificateRef)
      if (await verifyReleaseEvidence(observation, entry.spec.sourceLogId, cut) === null) return false
      proofs = { ...proofs, observation }
    } else {
      return false
    }

    const nextEntries = new Map<string, Uint8Array | null>()
    const nextRanges = new Map<string, ReadonlyMap<string, Uint8Array>>()
    if (proofs !== undefined && (proofs.entries !== undefined || proofs.ranges !== undefined)) {
      const verifiedProofs = verifyImportProofBundle(cut.viewRoot, entry.spec.viewName, proofs)
      if (!verifiedProofs.ok) return false
      for (const [k, v] of verifiedProofs.entries) nextEntries.set(k, v)
      for (const [p, m] of verifiedProofs.ranges) nextRanges.set(p, m)
    }

    for (const key of entry.keysWanted) {
      if (key.endsWith('*') ? !nextRanges.has(key.slice(0, -1)) :
        !nextEntries.has(key) && ![...nextRanges.keys()].some(prefix => key.startsWith(prefix))) return false
    }
    if (previous !== entry.cut) return false
    if (!restoring) {
      // Retain a contiguous rotation transcript so a cold reader verifies from the pinned genesis.
      if (cut.v === 2 && cut.auth.kind === 'quorum' && previous?.v === 2 && previous.auth.kind === 'quorum') {
        const prior = previous.auth
        const rotationChain = [...prior.rotationChain, ...cut.auth.rotationChain.filter(r => r.authoritySeq > prior.authoritySeq)]
        cut = { ...cut, auth: { ...cut.auth, rotationChain } }
      }
      const record = { genesis: entry.genesis, cut, ...(proofs ? { proofs } : {}) }
      const bytes = utf8(encodeLogWire(entry.spec.privateEpoch ? await sealChannelPayload(entry.spec.privateEpoch, record) : record))
      if (previous !== entry.cut) return false
      if (this.store.compareAndSwap) {
        if (!await this.store.compareAndSwap(entry.key, entry.durable, bytes)) {
          entry.restored = null
          return false
        }
      } else await this.store.put(entry.key, bytes)
      entry.durable = bytes
    }
    entry.cut = cut
    entry.quorumState = nextQuorum
    entry.proofs = proofs ?? null
    entry.entries = nextEntries
    entry.ranges = nextRanges
    entry.checkedAtMs = this.#now()
    this.#emit(entry)
    return true
  }

  #disposeEntry(entry: PoolEntry): void {
    if (entry.timer !== null) clearInterval(entry.timer)
    if (entry.subscriptionId !== null && entry.spec.host) {
      void entry.spec.host.unregisterSubscription(signHostRequest({
        logId: entry.spec.sourceLogId,
        action: 'unsubscribe',
        body: { subscriptionId: entry.subscriptionId },
        signer: this.#identity,
        issuedAtMs: this.#now(),
      })).catch(() => {})
    }
    entry.listeners.clear()
    this.#entries.delete(entry.key)
  }

  async close(): Promise<void> {
    this.#closed = true
    for (const release of this.#connections) release()
    for (const entry of [...this.#entries.values()]) {
      this.#disposeEntry(entry)
    }
  }
}

function destinationTrack(page: LogApplicationSession, id: string) {
  const regs = page.session.authority?.latest().registers
  const rule = regs?.tracks?.get(id)?.rule
  if (!regs || !rule || rule.policy === 'off') throw new Error('CHANNEL_TRACK_UNAVAILABLE')
  const domain = rule.targetPrivateDomain
  const content = domain && domainPrivacyAt(regs, domain, Number.MAX_SAFE_INTEGER)?.content
  if (domain && (!content || content === 'public')) throw new Error('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN')
  const group = content && content !== 'public' ? content.group : undefined
  return { rule, domain, group, topic: 'chronolog.track.' + group, committed: regs.imports.get(rule.alias) }
}

async function fetchPublicRoots(cas: ContentAddressedStore, host: LogServiceApi, logId: string, roots: Set<string>) {
  const seen = new Set<string>()
  const pending = new Set(roots)
  while (pending.size) {
    if (seen.size >= 32768) throw new Error('CHANNEL_CONTENT_LIMIT')
    const batch = [...pending].slice(0, 256)
    const absent: string[] = []
    for (const hash of batch) if (!await cas.get(hash, 'public')) absent.push(hash)
    if (absent.length) {
      const { nodes } = await host.getContent(logId, absent)
      await cas.putManyVerified(nodes.filter(n => n.partition === 'public' && absent.includes(n.hash))
        .map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))
    }
    const before = seen.size
    for (const hash of batch) {
      const node = await cas.get(hash, 'public')
      if (!node) continue
      seen.add(hash)
      pending.delete(hash)
      for (const link of node.links) if (!seen.has(link)) pending.add(link)
    }
    if (seen.size === before) throw new Error('TRACK_CONTENT_MISSING')
  }
}

async function relayChannel(page: LogApplicationSession, id: string, entry: PoolEntry): Promise<void> {
  const { rule, domain, group, topic } = destinationTrack(page, id)
  const { cut, proofs, genesis } = entry
  if (!cut || !proofs || !genesis || cut.logId !== rule.sourceLogId || cut.domain !== rule.sourceDomain ||
      cut.viewName !== rule.viewName) throw new Error('CHANNEL_CUT_UNAVAILABLE')
  const sourceGroupId = entry.spec.privateGroupId
  if (sourceGroupId && !group && !rule.declassify) throw new Error('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN')
  if (!sourceGroupId && !group && rule.policy === 'auto' && entry.spec.host) {
    // Transfer only public artifacts selected by this rule. Verify bytes before traversing links.
    const roots = new Set<string>()
    const add = (key: string, value: Uint8Array | null) => {
      if (!value || !rule.keys.some(k => k.endsWith('*') ? key.startsWith(k.slice(0, -1)) : key === k) ||
          !rule.scopes.some(scope => key.startsWith(scope + '/'))) return
      const item = parseReleaseChannelEntry(value)
      if (!item || item.revoked) return
      for (const ref of [item.pkgRef, item.ref, item.treeRoot, item.migrationProgram?.pkgRef, item.migrationProgram?.testPkgRef]) {
        if (ref) roots.add(ref.slice('cas:sha256-'.length))
      }
    }
    const verified = verifyImportProofBundle(cut.viewRoot, cut.viewName, proofs)
    if (!verified.ok) throw new Error(verified.reason)
    for (const [k,v] of verified.entries) add(k,v)
    for (const range of verified.ranges.values()) for (const [k,v] of range) add(k,v)
    if (roots.size) {
      await fetchPublicRoots(page.cas, entry.spec.host, cut.logId, roots)
      await page.session.publishContent([...roots])
    }
  }
  let sealed: string | undefined
  if (domain && group) {
    if (!sourceGroupId || !/^(?:default|[0-9a-f]{64})$/u.test(sourceGroupId) || proofs.observation) throw new Error('CHANNEL_PRIVATE_SOURCE_REQUIRED')
    const held = page.session.getGroupKey(group)
    if (!held) throw new Error('CHANNEL_PRIVATE_EPOCH_REQUIRED')
    const verified = verifyPrivateChannelTrackPayload({ committedViewRoot: cut.viewRoot, viewName: cut.viewName, rule, bundle: proofs })
    if (!verified.ok) throw new Error(verified.reason)
    const bound = page.session.bindings().find(b => b.topic === topic)
    if (!bound) {
      const { seedStandardModules } = await import('@chronolog/materializer')
      const module = (await seedStandardModules(page.cas))['chronolog/private-track']!
      await page.session.publishContent([module.slice('cas:sha256-'.length)])
      const result = await page.session.bindTopic({ domain, topic, module, initialState: {} })
      if (!result.ok) throw new Error(result.reason)
    } else if (bound.domain !== domain) throw new Error('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN')
    sealed = encodeLogWire(await sealChannelPayload({ group, epoch: BigInt(held.epoch), key: held.key }, { genesis, cut, proofs }))
  }
  const result = await page.session.submitAuthority([{
    relation: 'import', alias: rule.alias, viewName: rule.viewName, sourceLogId: rule.sourceLogId,
    sourceGenesis: genesis as unknown as SourceGenesis,
    cut: briefCut(cut, importSigners(page.session.authority!.latest().registers, rule, genesis)!),
    proofs: group && sourceGroupId ? { opaquePrivateCommitment: { sourceGroupId } } : proofs,
  }])
  if (!result.ok) throw new Error(result.reason)
  if (sealed) {
    const write = await page.submit({ updates: [{ topic, command: 'publish', input: { id, sealed } }] })
    if ((await write.materialized()).outcome !== 'accepted') throw new Error('CHANNEL_PRIVATE_WRITE_FAILED')
  }
}

/** A stale, reordered or substituted mailbox record cannot authorize reads of another cut. */
export async function readPrivateTrack(page: LogApplicationSession, id: string) {
  const { rule, group, topic, committed } = destinationTrack(page, id)
  if (!group || !committed?.opaqueGroupId) throw new Error('CHANNEL_PRIVATE_CUT_REQUIRED')
  const raw = await page.query<string | null>(topic, { id })
  if (!raw) throw new Error('CHANNEL_PRIVATE_PROOFS_MISSING')
  const encrypted = decodeLogWire(raw) as SealedChannelPayload
  const held = page.session.getGroupKey(group, Number(encrypted.epoch))
  if (!held) throw new Error('CHANNEL_PRIVATE_EPOCH_REQUIRED')
  const bytes = await decryptEpochPayload(held.key, encrypted, channelAad(rule.sourceLogId, rule.viewName, group))
  const { cut, proofs } = decodeLogWire(new TextDecoder().decode(bytes)) as ChannelCheckpoint
  if (!proofs || cut.logId !== rule.sourceLogId || cut.domain !== rule.sourceDomain || cut.viewName !== rule.viewName ||
      committed.sourceLogId !== cut.logId || committed.sourceDomain !== cut.domain || committed.viewName !== cut.viewName ||
      cut.cutTimeMs !== committed.cutTimeMs || cut.viewRoot !== committed.root) throw new Error('CHANNEL_PRIVATE_CUT_MISMATCH')
  const verified = verifyPrivateChannelTrackPayload({ committedViewRoot: committed.root, viewName: rule.viewName, rule, bundle: proofs })
  if (!verified.ok) throw new Error(verified.reason)
  return verified
}

/** Relays can submit only the sequences now due under this page's authenticated authority time. */
export async function activateMatureTracks(page: LogApplicationSession, id: string): Promise<void> {
  const track = page.session.authority?.latest().registers.tracks?.get(id)
  if (!track?.soaking.size || track.rule.policy !== 'auto') return
  const domain = 'authority'
  const through = page.session.finality(domain).finalThroughMs
  if (through == null) return
  const due = [...track.soaking].filter(([, item]) => item.readyAtMs <= through)
  if (!due.length) return
  const { certifyDomain } = await import('./finality-certificate.js')
  const authorityStatements = page.session.anchorStatements(domain)
  const anchor = await certifyDomain(page.cas, {
    genesis: page.genesis, domain, facts: [], authorityFacts: page.session.heldFacts(domain) ?? [],
    statements: [], authorityStatements,
  })
  const finality = await collectReleaseEvidence(page.cas, anchor.ref)
  for (const [key, { seq }] of due) {
    const reply = await page.session.submitAuthority([{ relation: 'track_activate', trackId: id, key, seq, finality }])
    if (!reply.ok) throw new Error(reply.reason)
  }
}
