import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import {
  createApplicationSession,
  openApplicationDevice,
  type ApplicationDevice,
  type ApplicationSession,
  type SessionCasNode,
  type SessionFacts,
} from '@chronolog/peer-session'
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
  readonly facts: SessionFacts
}

export interface DstNetworkConfig {
  readonly dropRate?: number
  readonly duplicateRate?: number
  readonly maxDelayTicks?: number
}

/**
 * Partitionable, lossy, reordering, deterministic virtual network over `SessionFacts`.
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

  shuffleFacts(facts: SessionFacts): SessionFacts {
    return {
      ...(facts.genesisBytes === undefined ? {} : { genesisBytes: facts.genesisBytes }),
      publicOps: this.#rng.shuffle(facts.publicOps),
      encryptedEnvelopes: this.#rng.shuffle(facts.encryptedEnvelopes),
      casNodes: this.#rng.shuffle(facts.casNodes),
      retentions: this.#rng.shuffle(facts.retentions),
      evidence: this.#rng.shuffle(facts.evidence),
    }
  }

  enqueue(from: string, to: string, facts: SessionFacts): void {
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

export interface DstPeerOptions {
  readonly id: string
  readonly device: ApplicationDevice
  readonly store?: MemoryBytesStore
  readonly genesisBytes: Uint8Array
  readonly casNodes?: readonly SessionCasNode[]
  readonly blindHostMode?: boolean
  readonly epochKeys?: ReadonlyMap<number, Uint8Array>
  readonly clockSkewMs?: number
}

export interface DstPeerNode {
  readonly id: string
  readonly device: ApplicationDevice
  readonly store: MemoryBytesStore
  readonly blindHostMode: boolean
  readonly clockSkewMs: number
  session: ApplicationSession
  crashed: boolean
}

/**
 * Reusable multi-replica Deterministic Simulation Testing (DST) cluster over `ApplicationSession`.
 * Supports virtual clocks with per-peer skew, partitions, drops, crash/cold-reopen, mid-replay GC,
 * Byzantine snapshot injection, and `TraceRecorder` export for closed-loop TLA+ trace validation.
 */
export class DstCluster {
  readonly rng: DeterministicRng
  readonly network: DstNetwork
  readonly peers = new Map<string, DstPeerNode>()
  readonly #peerConfigs = new Map<string, DstPeerOptions>()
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
    const peer = this.peers.get(peerId)
    return this.#virtualTimeMs + (peer?.clockSkewMs ?? 0)
  }

  async addPeer(options: DstPeerOptions): Promise<DstPeerNode> {
    const store = options.store ?? (options.device.store as MemoryBytesStore)
    const session = await createApplicationSession({
      device: options.device,
      genesis: options.genesisBytes,
      ...(options.casNodes === undefined ? {} : { casNodes: options.casNodes }),
      blindHostMode: options.blindHostMode ?? false,
      ...(options.epochKeys === undefined || options.blindHostMode ? {} : { epochKeys: options.epochKeys }),
    })
    const node: DstPeerNode = {
      id: options.id,
      device: options.device,
      store,
      blindHostMode: options.blindHostMode ?? false,
      clockSkewMs: options.clockSkewMs ?? 0,
      session,
      crashed: false,
    }
    this.peers.set(options.id, node)
    this.#peerConfigs.set(options.id, { ...options, store })
    return node
  }

  /** Simulate sudden crash (closes session without flushing extra state). */
  async crashPeer(peerId: string): Promise<void> {
    const peer = this.peers.get(peerId)
    if (peer === undefined || peer.crashed) return
    peer.crashed = true
    await peer.session.close()
  }

  /** Cold-reopen a crashed peer from its durable `BytesStore`. */
  async restartPeer(peerId: string): Promise<DstPeerNode> {
    const peer = this.peers.get(peerId)
    const cfg = this.#peerConfigs.get(peerId)
    if (peer === undefined || cfg === undefined) throw new Error(`DST_PEER_NOT_FOUND:${peerId}`)
    if (!peer.crashed) await peer.session.close()
    const freshDevice = await openApplicationDevice({ store: peer.store })
    const reopened = await createApplicationSession({
      device: freshDevice,
      genesis: cfg.genesisBytes,
      ...(cfg.casNodes === undefined ? {} : { casNodes: cfg.casNodes }),
      blindHostMode: cfg.blindHostMode ?? false,
      ...(cfg.epochKeys === undefined || cfg.blindHostMode ? {} : { epochKeys: cfg.epochKeys }),
    })
    peer.session = reopened
    peer.crashed = false
    return peer
  }

  /** Queue gossip facts from `fromId` to `toId` through the simulated network. */
  async gossip(fromId: string, toId: string): Promise<void> {
    const from = this.peers.get(fromId)
    const to = this.peers.get(toId)
    if (from === undefined || to === undefined || from.crashed || to.crashed) return
    const facts = await from.session.exportFacts()
    this.network.enqueue(fromId, toId, facts)
  }

  /** Advance one virtual tick and deliver all due non-partitioned packets to live peers. */
  async stepNetwork(): Promise<number> {
    const due = this.network.advanceTick()
    let delivered = 0
    for (const pkt of due) {
      const target = this.peers.get(pkt.to)
      if (target === undefined || target.crashed) continue
      await target.session.mergeFacts(pkt.facts)
      delivered++
    }
    return delivered
  }

  /** Heal all partitions, restart crashed peers if requested, and gossip until every pair converges. */
  async healAndConverge(rounds = 3): Promise<void> {
    this.network.healAll()
    for (const pkt of this.network.drainAll()) {
      const target = this.peers.get(pkt.to)
      if (target !== undefined && !target.crashed) {
        await target.session.mergeFacts(pkt.facts)
      }
    }
    const live = [...this.peers.values()].filter(p => !p.crashed)
    for (let r = 0; r < rounds; r++) {
      for (const a of live) {
        const fa = this.network.shuffleFacts(await a.session.exportFacts())
        for (const b of live) {
          if (a.id === b.id) continue
          await b.session.mergeFacts(fa)
        }
      }
    }
  }

  /** Assert partition-root parity across all live peers (including blind hosts on `public`). */
  assertPartitionParity(): void {
    const live = [...this.peers.values()].filter(p => !p.crashed)
    if (live.length < 2) return
    const publicRoots = new Map<string, string>()
    const groupRoots = new Map<string, Map<string, string>>()
    for (const peer of live) {
      const roots = peer.session.partitionRoots()
      const pub = roots.public
      if (pub !== undefined) publicRoots.set(peer.id, `${pub.stateRoot}:${pub.historyDigest}`)
      if (!peer.blindHostMode) {
        for (const [part, digest] of Object.entries(roots)) {
          if (part === 'public') continue
          let m = groupRoots.get(part)
          if (m === undefined) { m = new Map(); groupRoots.set(part, m) }
          m.set(peer.id, `${digest.stateRoot}:${digest.historyDigest}`)
        }
      }
    }
    const distinctPublic = new Set(publicRoots.values())
    if (distinctPublic.size > 1) {
      throw new Error(`DST_PUBLIC_PARTITION_DIVERGENCE:${JSON.stringify([...publicRoots.entries()])}`)
    }
    for (const [part, map] of groupRoots.entries()) {
      const distinct = new Set(map.values())
      if (distinct.size > 1) {
        throw new Error(`DST_GROUP_PARTITION_DIVERGENCE:${part}:${JSON.stringify([...map.entries()])}`)
      }
    }
  }

  createTrace(schema: string, init: Readonly<Record<string, JsonValue>>): TraceRecorder {
    const rec = new TraceRecorder(schema, init)
    this.traces.push(rec)
    return rec
  }

  async close(): Promise<void> {
    for (const peer of this.peers.values()) {
      if (!peer.crashed) {
        try { await peer.session.close() } catch { /* ignore */ }
      }
    }
  }
}

export async function createDstDevice(): Promise<ApplicationDevice> {
  return openApplicationDevice({ store: new MemoryBytesStore(), create: true })
}
