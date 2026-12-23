import type { JsonValue } from '@chronolog/protocol'
import type { DomainProgram, EncryptedFactEnvelope, SignedFact } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, LogSession, domainLabel, type AnchorStatement, type DomainLogGenesis, type LogPrincipalIdentity, type LogServiceApi, type SequenceCertificate, stateRootOf } from '@chronolog/peer-session'
import { TraceRecorder } from './tla.js'

/** Deterministic Mulberry32 PRNG for 100% seed-reproducible simulations. */
export class DeterministicRng {
  #state: number
  constructor(readonly seed: number) {
    this.#state = seed >>> 0
  }

  /** Uniform float in `[0, 1)`. */
  next(): number {
    this.#state = (this.#state + 0x6D2B79F5) | 0
    let t = Math.imul(this.#state ^ (this.#state >>> 15), 1 | this.#state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }

  int(minInclusive: number, maxExclusive: number): number {
    return minInclusive + Math.floor(this.next() * (maxExclusive - minInclusive))
  }

  chance(p: number): boolean {
    return this.next() < p
  }

  pick<T>(items: readonly T[]): T {
    if (items.length === 0) throw new Error('DST_PICK_EMPTY')
    return items[this.int(0, items.length)]!
  }

  shuffle<T>(items: readonly T[]): T[] {
    const out = items.slice()
    for (let i = out.length - 1; i > 0; i--) {
      const j = this.int(0, i + 1)
      const tmp = out[i]!
      out[i] = out[j]!
      out[j] = tmp
    }
    return out
  }
}

export interface DstInFlightPacket {
  readonly id: number
  readonly from: string
  readonly to: string
  readonly deliverAtTick: number
  readonly facts: DstFacts
}

export interface DstNetworkConfig {
  readonly dropRate?: number
  readonly duplicateRate?: number
  readonly maxDelayTicks?: number
}

/**
 * Partitionable, lossy, reordering, deterministic virtual network over `DstFacts`.
 */
export class DstNetwork {
  readonly #rng: DeterministicRng
  readonly #cfg: Required<DstNetworkConfig>
  readonly #partitions = new Set<string>()
  readonly #queue: DstInFlightPacket[] = []
  #nextId = 1
  #tick = 0

  constructor(rng: DeterministicRng, config: DstNetworkConfig = {}) {
    this.#rng = rng
    this.#cfg = {
      dropRate: config.dropRate ?? 0,
      duplicateRate: config.duplicateRate ?? 0,
      maxDelayTicks: config.maxDelayTicks ?? 3,
    }
  }

  get tick(): number { return this.#tick }
  get pendingCount(): number { return this.#queue.length }

  #linkKey(a: string, b: string): string {
    return `${a}->${b}`
  }

  /** Sever communication between `a` and `b` (symmetric unless `directed: true`). */
  partition(a: string, b: string, directed = false): void {
    this.#partitions.add(this.#linkKey(a, b))
    if (!directed) this.#partitions.add(this.#linkKey(b, a))
  }

  /** Heal link between `a` and `b`. */
  heal(a: string, b: string, directed = false): void {
    this.#partitions.delete(this.#linkKey(a, b))
    if (!directed) this.#partitions.delete(this.#linkKey(b, a))
  }

  healAll(): void {
    this.#partitions.clear()
  }

  isPartitioned(from: string, to: string): boolean {
    return this.#partitions.has(this.#linkKey(from, to))
  }

  /** The same bundle with every domain's facts, envelopes, anchors and certificates in a fresh random order. */
  shuffleFacts(facts: DstFacts): DstFacts {
    return this.#rng.shuffle(facts).map(d => ({
      domain: d.domain,
      facts: this.#rng.shuffle(d.facts),
      envelopes: this.#rng.shuffle(d.envelopes),
      anchors: this.#rng.shuffle(d.anchors),
      certificates: this.#rng.shuffle(d.certificates),
    }))
  }

  enqueue(from: string, to: string, facts: DstFacts): void {
    if (this.isPartitioned(from, to)) return
    if (this.#rng.chance(this.#cfg.dropRate)) return
    const shuffled = this.shuffleFacts(facts)
    const delay = this.#rng.int(0, this.#cfg.maxDelayTicks + 1)
    this.#queue.push({
      id: this.#nextId++,
      from,
      to,
      deliverAtTick: this.#tick + delay,
      facts: shuffled,
    })
    if (this.#rng.chance(this.#cfg.duplicateRate)) {
      this.#queue.push({
        id: this.#nextId++,
        from,
        to,
        deliverAtTick: this.#tick + this.#rng.int(0, this.#cfg.maxDelayTicks + 2),
        facts: this.shuffleFacts(facts),
      })
    }
  }

  advanceTick(): DstInFlightPacket[] {
    this.#tick++
    const due: DstInFlightPacket[] = []
    for (let i = this.#queue.length - 1; i >= 0; i--) {
      const pkt = this.#queue[i]!
      if (pkt.deliverAtTick <= this.#tick) {
        this.#queue.splice(i, 1)
        if (!this.isPartitioned(pkt.from, pkt.to)) due.push(pkt)
      }
    }
    return this.#rng.shuffle(due)
  }

  drainAll(): DstInFlightPacket[] {
    const out = this.#queue.splice(0, this.#queue.length)
    return this.#rng.shuffle(out)
  }
}

/** What one peer sends another: per readable domain, the facts (plaintext or sealed), anchors and batch certificates it holds. */
export type DstFacts = readonly {
  readonly domain: string
  readonly facts: readonly SignedFact[]
  readonly envelopes: readonly EncryptedFactEnvelope[]
  readonly anchors: readonly AnchorStatement[]
  /** On the `settled-sequence` lane; empty for a domain in authored order. */
  readonly certificates: readonly SequenceCertificate[]
}[]

export interface DstPeerOptions {
  readonly id: string
  readonly identity: LogPrincipalIdentity
  /** The key this peer orders with (`LogSession.orderingKey`). */
  readonly orderingKey?: LogPrincipalIdentity
  /** The page's service, used only while the peer is online (`DstCluster.setOnline`). */
  readonly host: LogServiceApi
  readonly genesis: DomainLogGenesis
  readonly programs?: readonly DomainProgram[]
  readonly initialBindings?: readonly { readonly domain: string; readonly topic: string; readonly programHash: string; readonly initialState?: unknown }[]
  /** Group keys this peer holds (`[label, epoch, key]`). A peer without a domain's key is blind to it. */
  readonly groupKeys?: readonly (readonly [string, number, Uint8Array])[]
  readonly store?: MemoryBytesStore
  readonly clockSkewMs?: number
}

export interface DstPeerNode {
  readonly id: string
  readonly store: MemoryBytesStore
  readonly clockSkewMs: number
  session: LogSession
  crashed: boolean
}

/**
 * Multi-replica Deterministic Simulation Testing (DST) over page-log `LogSession`s: virtual clocks
 * with per-peer skew, partitions, drops, duplicates and reordering of peer fact bundles, crash and
 * cold reopen from the durable store, peers blind to private domains, and `TraceRecorder` export
 * for closed-loop TLA+ trace validation. Peers exchange facts peer to peer (`peerFacts` /
 * `ingestPeerFacts`); the service is reached only while a peer is online.
 */
export class DstCluster {
  readonly rng: DeterministicRng
  readonly network: DstNetwork
  readonly peers = new Map<string, DstPeerNode>()
  readonly #configs = new Map<string, DstPeerOptions & { readonly store: MemoryBytesStore }>()
  #virtualTimeMs: number
  readonly traces: TraceRecorder[] = []

  constructor(seed: number, options: { readonly startTimeMs?: number; readonly network?: DstNetworkConfig } = {}) {
    this.rng = new DeterministicRng(seed)
    this.network = new DstNetwork(this.rng, options.network)
    this.#virtualTimeMs = options.startTimeMs ?? 1_700_000_000_000
  }

  get virtualTimeMs(): number { return this.#virtualTimeMs }

  advanceTime(deltaMs: number): number {
    this.#virtualTimeMs += deltaMs
    return this.#virtualTimeMs
  }

  peerTime(peerId: string): number {
    return this.#virtualTimeMs + (this.peers.get(peerId)?.clockSkewMs ?? 0)
  }

  async #open(config: DstPeerOptions & { readonly store: MemoryBytesStore }): Promise<LogSession> {
    const session = await LogSession.open({
      logId: config.genesis.logId,
      identity: config.identity,
      ...(config.orderingKey === undefined ? {} : { orderingKey: config.orderingKey }),
      host: config.host,
      genesis: config.genesis,
      domains: config.genesis.domains,
      store: config.store,
      now: () => this.peerTime(config.id),
      ...(config.programs === undefined ? {} : { programs: config.programs }),
      ...(config.initialBindings === undefined ? {} : { initialBindings: config.initialBindings }),
    })
    for (const [label, epoch, key] of config.groupKeys ?? []) session.setGroupKey(label, epoch, key)
    return session
  }

  async addPeer(options: DstPeerOptions): Promise<DstPeerNode> {
    const config = { ...options, store: options.store ?? new MemoryBytesStore() }
    this.#configs.set(options.id, config)
    const node: DstPeerNode = { id: options.id, store: config.store, clockSkewMs: options.clockSkewMs ?? 0, session: undefined as unknown as LogSession, crashed: false }
    this.peers.set(options.id, node)
    node.session = await this.#open(config)
    return node
  }

  /** Take every live peer on or off its service; offline peers reach each other only through `network`. */
  setOnline(online: boolean): void {
    for (const peer of this.peers.values()) if (!peer.crashed) peer.session.setOnline(online)
  }

  /** Closing sessions of crashed peers, awaited before a restart reopens the store. */
  readonly #closing = new Map<string, Promise<void>>()

  /**
   * Sudden crash: the session is closed at once (`LogSession.close`). It takes nothing more from
   * the network or the test, and the store keeps only what it had taken before the crash.
   */
  crashPeer(peerId: string): void {
    const peer = this.peers.get(peerId)
    if (peer === undefined || peer.crashed) return
    peer.session.setOnline(false)
    peer.crashed = true
    // A crash reports nothing: a failed store write shows as missing state after the restart
    this.#closing.set(peerId, peer.session.close().catch(() => undefined))
  }

  /** Cold-reopen a peer from its durable store (offline, like the rest of the simulation). */
  async restartPeer(peerId: string): Promise<DstPeerNode> {
    const peer = this.peers.get(peerId)
    const config = this.#configs.get(peerId)
    if (peer === undefined || config === undefined) throw new Error(`DST_PEER_NOT_FOUND:${peerId}`)
    // The old session lets go of the store before the new one reads it
    await (this.#closing.get(peerId) ?? peer.session.close())
    this.#closing.delete(peerId)
    peer.session = await this.#open(config)
    peer.session.setOnline(false)
    peer.crashed = false
    return peer
  }

  /** Everything `peerId` holds and may send: facts, anchors and certificates of each domain it shares with peers. */
  async factsOf(peerId: string): Promise<DstFacts> {
    const session = this.peers.get(peerId)!.session
    const out: DstFacts[number][] = []
    for (const spec of session.peerDomains()) {
      const ids = session.exportNegentropyItems(spec.domain).map(item => item.id)
      const { facts, envelopes } = await session.peerFacts(spec.domain, ids)
      const anchors = session.peerAnchors(spec.domain, session.peerAnchorItems(spec.domain).map(item => item.id))
      out.push({ domain: spec.domain, facts, envelopes, anchors, certificates: session.sequenceCertificates(spec.domain) })
    }
    return out
  }

  /** As the peer fact protocol decides (`reconcilePeerSessions`): a domain goes only to a peer that reads it, and the rights of a private log only to those on it. */
  static reads(session: LogSession, domain: string): boolean {
    const spec = session.peerDomain(domain)
    if (domain === AUTHORITY_DOMAIN && session.outside !== null) return false
    return spec !== undefined && (domainLabel(spec) === 'public' || session.getGroupKey(domainLabel(spec)) !== null)
  }

  async #deliver(peer: DstPeerNode, facts: DstFacts): Promise<void> {
    for (const d of facts) {
      if (!DstCluster.reads(peer.session, d.domain)) continue
      if (d.facts.length > 0) await peer.session.ingestPeerFacts(d.domain, d.facts)
      if (d.envelopes.length > 0) await peer.session.ingestPeerEnvelopes(d.domain, d.envelopes)
      if (d.anchors.length > 0) await peer.session.ingestPeerAnchors(d.domain, d.anchors)
      if (d.certificates.length > 0) await peer.session.ingestCertificates(d.certificates)
    }
  }

  /** Queue `fromId`'s facts for `toId` through the simulated network. */
  async gossip(fromId: string, toId: string): Promise<void> {
    const from = this.peers.get(fromId)
    const to = this.peers.get(toId)
    if (from === undefined || to === undefined || from.crashed || to.crashed) return
    this.network.enqueue(fromId, toId, await this.factsOf(fromId))
  }

  /** Advance one virtual tick and deliver all due non-partitioned packets to live peers. */
  async stepNetwork(): Promise<number> {
    let delivered = 0
    for (const pkt of this.network.advanceTick()) {
      const target = this.peers.get(pkt.to)
      if (target === undefined || target.crashed) continue
      await this.#deliver(target, pkt.facts)
      delivered++
    }
    return delivered
  }

  /** Heal all partitions, deliver what is in flight, and gossip all pairs until every peer holds everything. */
  async healAndConverge(rounds = 3): Promise<void> {
    this.network.healAll()
    for (const pkt of this.network.drainAll()) {
      const target = this.peers.get(pkt.to)
      if (target !== undefined && !target.crashed) await this.#deliver(target, pkt.facts)
    }
    const live = [...this.peers.values()].filter(p => !p.crashed)
    for (let r = 0; r < rounds; r++) {
      for (const a of live) {
        const facts = await this.factsOf(a.id)
        for (const b of live) if (a.id !== b.id) await this.#deliver(b, this.network.shuffleFacts(facts))
      }
    }
  }

  /**
   * Every live peer that reads a domain has the same state root for it (for the authority domain,
   * the same authority facts). A peer without a private domain's key is checked on the domains it reads.
   */
  assertPartitionParity(): void {
    const roots = new Map<string, Map<string, string>>()
    for (const peer of this.peers.values()) {
      if (peer.crashed) continue
      for (const spec of peer.session.peerDomains()) {
        if (!DstCluster.reads(peer.session, spec.domain)) continue
        let byPeer = roots.get(spec.domain)
        if (byPeer === undefined) roots.set(spec.domain, byPeer = new Map<string, string>())
        // The authority domain has no fold engine: its state is the set of authority facts held
        byPeer.set(peer.id, spec.domain === 'authority'
          ? [...(peer.session.authority?.facts().keys() ?? [])].sort().join(',')
          : stateRootOf(peer.session.getEngine(spec.domain)))
      }
    }
    for (const [domain, byPeer] of roots) {
      if (new Set(byPeer.values()).size > 1) throw new Error(`DST_DOMAIN_DIVERGENCE:${domain}:${JSON.stringify([...byPeer])}`)
    }
  }

  createTrace(schema: string, init: Readonly<Record<string, JsonValue>>): TraceRecorder {
    const rec = new TraceRecorder(schema, init)
    this.traces.push(rec)
    return rec
  }

  async close(): Promise<void> {
    for (const peer of this.peers.values()) {
      if (peer.crashed) continue
      peer.session.setOnline(false)
      try { await peer.session.close() } catch { /* ignore */ }
    }
    await Promise.all(this.#closing.values())
    this.#closing.clear()
  }
}
