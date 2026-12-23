/**
 * Metering for page-log bench checks: a log service in process whose every call a member makes is
 * counted with its wire size (the HTTP codec's, `encodeLogWire`), each member's pushed stream
 * (`watchSignals`, a hibernating WebSocket in a deployment), counting byte stores (store reads and
 * writes of the service and of each member device) and the in-memory WebRTC links' frames.
 */
import { MemoryBytesStore, type BytesStoreEntry, type BytesStoreMutation, type BytesStoreCondition, type BytesStoreWriteOptions } from '../../packages/records/src/index.js'
import { LOG_SERVICE_METHODS, type LogService, type LogServiceApi, type RelayedSignal } from '../../packages/peer-session/src/log-session.js'
import { encodeLogWire } from '../../packages/peer-session/src/log-wire.js'
import { createMemoryRtcNetwork } from '../../packages/peer-session/src/memory-rtc.js'

/** A `MemoryBytesStore` that counts reads and writes (calls and bytes). */
export class CountingBytesStore extends MemoryBytesStore {
  reads = 0
  readBytes = 0
  writes = 0
  writeBytes = 0
  override async get(key: string): Promise<Uint8Array | null> {
    const v = await super.get(key)
    this.reads += 1
    this.readBytes += v?.length ?? 0
    return v
  }
  override async put(key: string, bytes: Uint8Array): Promise<void> {
    this.writes += 1
    this.writeBytes += bytes.length
    return super.put(key, bytes)
  }
  override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
    this.writes += changes.length
    for (const c of changes) this.writeBytes += c.value?.length ?? 0
    return super.conditionalBatch(condition, changes, options)
  }
  override async putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    this.writes += entries.length
    for (const e of entries) this.writeBytes += e.value.length
    return super.putMany(entries)
  }
  override async *iteratePrefix(prefix: string, options?: { readonly after?: string; readonly before?: string; readonly limit?: number }): AsyncIterable<BytesStoreEntry> {
    for await (const e of super.iteratePrefix(prefix, options)) {
      this.reads += 1
      this.readBytes += e.value.length
      yield e
    }
  }
  snapshot(): { reads: number; readBytes: number; writes: number; writeBytes: number } {
    return { reads: this.reads, readBytes: this.readBytes, writes: this.writes, writeBytes: this.writeBytes }
  }
  resetCounts(): void { this.reads = 0; this.readBytes = 0; this.writes = 0; this.writeBytes = 0 }
}

/** What one member's connection to the service did. */
export interface Meter {
  readonly requests: Map<string, number>
  /** Request and response bytes on the HTTP wire, per method. */
  readonly sent: Map<string, number>
  readonly received: Map<string, number>
  upgrades: number
  sockets: number
  maxSockets: number
  /** Batches pushed down the member's stream, and their bytes. */
  pushed: number
  pushedBytes: number
  /** Plain calls unanswered past `HELD_AFTER_MS` now, and the most at once. */
  held: number
  maxHeld: number
  /** Signal frames sent up the member's stream (`relaySignalFrame`: rendezvous, presence, signals), and their bytes. */
  relayed: number
  relayedBytes: number
}

/** A plain call still unanswered after this long counts as a held connection (none should be). */
export const HELD_AFTER_MS = 1_000

export const newMeter = (): Meter => ({ requests: new Map(), sent: new Map(), received: new Map(), upgrades: 0, sockets: 0, maxSockets: 0, pushed: 0, pushedBytes: 0, held: 0, maxHeld: 0, relayed: 0, relayedBytes: 0 })

export function resetMeter(m: Meter): void {
  m.requests.clear(); m.sent.clear(); m.received.clear(); m.upgrades = 0; m.pushed = 0; m.pushedBytes = 0; m.relayed = 0; m.relayedBytes = 0; m.maxHeld = m.held; m.maxSockets = m.sockets
}

const add = (map: Map<string, number>, k: string, n: number) => map.set(k, (map.get(k) ?? 0) + n)
const wireBytes = (value: unknown): number => {
  try { return encodeLogWire(value).length } catch { return 0 }
}

type Watchers = Set<{ logId: string; signerId: string; push: (signals: readonly RelayedSignal[]) => void }>

/** The service's pushed streams, as a deployed host serves them over sockets. */
export function pushHub(service: LogService): Watchers {
  const watchers: Watchers = new Set()
  service.signalListener = (logId, signal) => {
    for (const w of watchers) if (w.logId === logId && signal.from !== w.signerId && (signal.to === null || signal.to === w.signerId)) w.push([signal])
  }
  return watchers
}

export interface HostOptions {
  /** Answer `putAnchors` with this instead of storing (a notary or signer that never anchors). */
  readonly putAnchors?: (...args: unknown[]) => unknown
  /** Answer `anchorsAfter` with this (e.g. never any anchors). */
  readonly anchorsAfter?: (...args: unknown[]) => unknown
  /** While `paused`, fact pulls are refused (whatever the member gets then came over a link). */
  readonly gate?: { paused: boolean }
}

const PULLS = new Set<string>(['pullAfter', 'getEntriesByFactIds', 'reconcileUnsequenced', 'boot'])

/** A service connection that counts every request with its wire bytes and each stream opened. */
export function meteredHost(service: LogService, watchers: Watchers, m: Meter, options: HostOptions = {}): LogServiceApi {
  const methods: Record<string, unknown> = Object.fromEntries(LOG_SERVICE_METHODS.map(name => [name, async (...args: unknown[]) => {
    if (options.gate?.paused === true && PULLS.has(name)) {
      add(m.requests, `${name}(refused)`, 1)
      throw new Error('PULL_PAUSED')
    }
    add(m.requests, name, 1)
    add(m.sent, name, wireBytes(args))
    const override = name === 'putAnchors' ? options.putAnchors : name === 'anchorsAfter' ? options.anchorsAfter : undefined
    let held = false
    const timer = setTimeout(() => { held = true; m.held += 1; m.maxHeld = Math.max(m.maxHeld, m.held) }, HELD_AFTER_MS)
    try {
      const result = override !== undefined ? await override(...args) : await (service[name as keyof LogService] as (...a: unknown[]) => unknown).apply(service, args)
      add(m.received, name, wireBytes({ result }))
      return result
    } finally {
      clearTimeout(timer)
      if (held) m.held -= 1
    }
  }]))
  // Frames go up the member's signal stream, the only signal channel (057f37dc): without it no
  // rendezvous reaches a peer and no link forms. Metered as stream frames, not HTTP requests
  methods.relaySignalFrame = async (logId: string, frame: Uint8Array, to: string | null = null) => {
    m.relayed += 1
    // The stream message the client sends (log-service.ts `relaySignalFrame`): the frame and its recipient
    m.relayedBytes += wireBytes({ relay: m.relayed, args: [logId, frame, to] })
    return service.relaySignalFrame(logId, frame, to)
  }
  methods.watchSignals = async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
    m.upgrades += 1
    add(m.requests, 'watchSignals', 1)
    add(m.sent, 'watchSignals', wireBytes(request))
    const first = await service.authorizeSignalWatch(request)
    m.sockets += 1
    m.maxSockets = Math.max(m.maxSockets, m.sockets)
    try {
      m.pushedBytes += wireBytes(first)
      onSignals(first)
      let cursor = first.cursor
      const w = {
        logId: request.logId, signerId: first.signerId,
        push: (signals: readonly RelayedSignal[]) => {
          m.pushed += 1
          cursor = Math.max(cursor, ...signals.map(x => x.seq))
          const batch = { ring: first.ring, cursor, signals }
          m.pushedBytes += wireBytes(batch)
          setTimeout(() => onSignals(batch), 0)
        },
      }
      watchers.add(w)
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
      watchers.delete(w)
    } finally {
      m.sockets -= 1
    }
  }
  return { ...methods, address: service.address } as unknown as LogServiceApi
}

export function meterTotals(meters: readonly Meter[]) {
  const byMethod: Record<string, number> = {}
  let requests = 0, sent = 0, received = 0, pushed = 0, pushedBytes = 0, upgrades = 0, maxSockets = 0, maxHeld = 0, relayed = 0, relayedBytes = 0
  for (const m of meters) {
    for (const [k, v] of m.requests) { byMethod[k] = (byMethod[k] ?? 0) + v; requests += v }
    for (const v of m.sent.values()) sent += v
    for (const v of m.received.values()) received += v
    pushed += m.pushed
    pushedBytes += m.pushedBytes
    upgrades += m.upgrades
    relayed += m.relayed
    relayedBytes += m.relayedBytes
    maxSockets = Math.max(maxSockets, m.maxSockets)
    maxHeld = Math.max(maxHeld, m.maxHeld)
  }
  return { maxHeld, requests, sentBytes: sent, receivedBytes: received, pushed, pushedBytes, relayed, relayedBytes, upgrades, maxSockets, byMethod: Object.fromEntries(Object.entries(byMethod).sort((a, b) => b[1] - a[1])) }
}

/** Frames and bytes the in-memory WebRTC data channels carried, by channel label. */
export interface LinkMeter { frames: number; bytes: number; byLabel: Map<string, { frames: number; bytes: number }> }

/** An in-memory WebRTC network whose data channels count what they send. */
export function meteredRtcNetwork(): { readonly network: ReturnType<typeof createMemoryRtcNetwork>; readonly links: LinkMeter } {
  const network = createMemoryRtcNetwork()
  const links: LinkMeter = { frames: 0, bytes: 0, byLabel: new Map() }
  // Reach the channel class through a throwaway connection and count on its prototype
  const pc = network.createPeerConnection('__meter')({})
  const channel = pc.createDataChannel('__meter', { negotiated: true, id: 0, ordered: true })
  const proto = Object.getPrototypeOf(channel) as { send(data: ArrayBuffer): void; __metered?: LinkMeter[] }
  if (proto.__metered === undefined) {
    const original = proto.send
    const meters: LinkMeter[] = []
    proto.__metered = meters
    proto.send = function send(this: { label: string }, data: ArrayBuffer) {
      const n = data.byteLength
      for (const lm of meters) {
        lm.frames += 1
        lm.bytes += n
        const row = lm.byLabel.get(this.label) ?? { frames: 0, bytes: 0 }
        row.frames += 1
        row.bytes += n
        lm.byLabel.set(this.label, row)
      }
      return original.call(this, data)
    }
  }
  proto.__metered.push(links)
  pc.close()
  return { network, links }
}

export function resetLinks(l: LinkMeter): void { l.frames = 0; l.bytes = 0; l.byLabel.clear() }
