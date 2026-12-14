/**
 * An in-memory `RTCPeerConnection` for tests: the real negotiation (`openWebRtcConnection`), the
 * real signed rendezvous over a log's signals and the real lane framing run on it, with data
 * channels that deliver in-process. `createPeerConnection` plugs it into `connectLogPeer` and
 * `LogApplicationSession`'s `peers` option.
 *
 * A network can block pairs (their connections never reach `connected`, as with an unreachable
 * peer), cut live links (both ends close, as when a route drops) and hold what an owner sends
 * (`delay`). As in a browser, closing a data channel still sends what it holds, and closing its
 * connection drops it.
 */
import type { RtcDataChannel, RtcDataChannelOptions, RtcPeerConnection } from '@chronolog/transport-webrtc'

export interface MemoryRtcNetwork {
  /** A factory for `createPeerConnection`, tagged with the owning device (any string) for `block` and `cut`. */
  createPeerConnection(owner: string): (configuration: RTCConfiguration) => RtcPeerConnection
  /** Connections between `a` and `b` (either order) fail from now on; `undefined` unblocks. */
  block(a: string, b: string, blocked?: boolean): void
  /** Close every live connection between `a` and `b`, as a dropped route would. */
  cut(a: string, b: string): number
  /**
   * What `owner`'s channels send from now on leaves after `ms` (0: on the next task), counted in
   * their `bufferedAmount` until then (a slow or stuck link).
   */
  delay(owner: string, ms: number): void
  /** Live connected pairs, as `owner|owner` with the lower owner first. */
  links(): readonly string[]
  /** Configurations each owner's connections were created with. */
  readonly configurations: ReadonlyMap<string, readonly RTCConfiguration[]>
}

class MemoryChannel extends EventTarget implements RtcDataChannel {
  readyState: RTCDataChannelState = 'connecting'
  bufferedAmount = 0
  bufferedAmountLowThreshold = 0
  binaryType = 'arraybuffer'
  remote: MemoryChannel | null = null
  readonly maxPacketLifeTime: number | null
  readonly maxRetransmits: number | null
  readonly ordered: boolean
  /** Sends the owner's delay holds (`MemoryRtcNetwork.delay`). */
  readonly #held = new Set<ReturnType<typeof setTimeout>>()
  /** Closed with sends still held: the remote end closes after the last of them. */
  #closingRemote: MemoryChannel | null = null
  constructor(readonly label: string, options: RtcDataChannelOptions, readonly delayMs: () => number = () => 0) {
    super()
    this.ordered = options.ordered
    this.maxRetransmits = options.maxRetransmits ?? null
    this.maxPacketLifeTime = options.maxPacketLifeTime ?? null
  }

  open(): void {
    if (this.readyState !== 'connecting') return
    this.readyState = 'open'
    this.dispatchEvent(new Event('open'))
  }

  send(data: ArrayBuffer): void {
    if (this.readyState !== 'open') throw new Error('MEMORY_RTC_CHANNEL_NOT_OPEN')
    const remote = this.remote
    const copy = data.slice(0)
    const delay = this.delayMs()
    // Delivered on a later task, in order, like an SCTP stream
    if (delay <= 0) {
      setTimeout(() => {
        if (remote?.readyState === 'open') remote.dispatchEvent(new MessageEvent('message', { data: copy }))
      }, 0)
      return
    }
    this.bufferedAmount += copy.byteLength
    const timer = setTimeout(() => {
      this.#held.delete(timer)
      this.bufferedAmount -= copy.byteLength
      if (remote?.readyState === 'open') remote.dispatchEvent(new MessageEvent('message', { data: copy }))
      if (this.#held.size === 0 && this.#closingRemote !== null) {
        const closing = this.#closingRemote
        this.#closingRemote = null
        setTimeout(() => closing.close(), 0)
      }
    }, delay)
    this.#held.add(timer)
  }

  /** Close the channel: what it still holds goes first, then the remote end closes (as delayed as a send). */
  close(): void {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    this.dispatchEvent(new Event('close'))
    const remote = this.remote
    this.remote = null
    if (remote === null) return
    if (this.#held.size > 0) this.#closingRemote = remote
    else setTimeout(() => remote.close(), Math.max(0, this.delayMs()))
  }

  /** The connection closed or failed: what the channel still holds is lost. */
  abort(): void {
    for (const timer of this.#held) clearTimeout(timer)
    this.#held.clear()
    const remote = this.#closingRemote
    this.#closingRemote = null
    if (remote !== null) setTimeout(() => remote.close(), 0)
    this.close()
  }
}

class MemoryPeerConnection extends EventTarget implements RtcPeerConnection {
  localDescription: { readonly type: string; readonly sdp: string } | null = null
  iceGatheringState = 'complete'
  connectionState = 'new'
  signalingState = 'stable'
  iceConnectionState = 'new'
  readonly id = crypto.randomUUID()
  readonly channels = new Map<number, MemoryChannel>()
  remote: MemoryPeerConnection | null = null
  constructor(readonly owner: string, readonly network: Network) { super() }

  createDataChannel(label: string, options: RtcDataChannelOptions): RtcDataChannel {
    if (options.negotiated !== true || options.id === undefined) throw new Error('MEMORY_RTC_NEGOTIATED_ONLY')
    const channel = new MemoryChannel(label, options, () => this.network.delays.get(this.owner) ?? 0)
    this.channels.set(options.id, channel)
    return channel
  }

  createOffer(): Promise<RTCSessionDescriptionInit> { return Promise.resolve({ type: 'offer', sdp: `memory-offer:${this.id}` }) }
  createAnswer(): Promise<RTCSessionDescriptionInit> { return Promise.resolve({ type: 'answer', sdp: `memory-answer:${this.id}` }) }

  setLocalDescription(description?: RTCSessionDescriptionInit | { readonly type: 'rollback' }): Promise<void> {
    if (description !== undefined && description.type !== 'rollback') {
      this.localDescription = { type: description.type, sdp: description.sdp ?? '' }
      this.signalingState = description.type === 'offer' ? 'have-local-offer' : 'stable'
    }
    return Promise.resolve()
  }

  setRemoteDescription(description: RTCSessionDescriptionInit): Promise<void> {
    const sdp = description.sdp ?? ''
    const [, id] = /^memory-(?:offer|answer):(.+)$/u.exec(sdp) ?? []
    const other = id === undefined ? undefined : this.network.connections.get(id)
    if (other === undefined) return Promise.reject(new Error('MEMORY_RTC_DESCRIPTION_UNKNOWN'))
    this.remote = other
    this.signalingState = description.type === 'offer' ? 'have-remote-offer' : 'stable'
    // The offerer applying the answer completes the pair
    if (description.type === 'answer') this.network.pair(this, other)
    return Promise.resolve()
  }

  #setState(state: string): void {
    if (this.connectionState === state || this.connectionState === 'closed') return
    this.connectionState = state
    this.iceConnectionState = state
    this.dispatchEvent(new Event('iceconnectionstatechange'))
    this.dispatchEvent(new Event('connectionstatechange'))
  }

  connect(): void {
    this.#setState('connected')
    for (const channel of this.channels.values()) channel.open()
  }

  fail(): void {
    this.#setState('failed')
    for (const channel of this.channels.values()) channel.abort()
  }

  close(): void {
    if (this.connectionState === 'closed') return
    for (const channel of this.channels.values()) channel.abort()
    this.connectionState = 'closed'
    this.signalingState = 'closed'
    this.network.connections.delete(this.id)
    const remote = this.remote
    this.remote = null
    if (remote !== null && remote.connectionState !== 'closed') setTimeout(() => remote.fail(), 0)
  }
}

class Network implements MemoryRtcNetwork {
  readonly connections = new Map<string, MemoryPeerConnection>()
  readonly #blocked = new Set<string>()
  readonly delays = new Map<string, number>()
  readonly configurations = new Map<string, RTCConfiguration[]>()

  static #key(a: string, b: string): string { return a < b ? `${a}|${b}` : `${b}|${a}` }

  createPeerConnection(owner: string) {
    return (configuration: RTCConfiguration): RtcPeerConnection => {
      const list = this.configurations.get(owner) ?? []
      list.push(configuration)
      this.configurations.set(owner, list)
      const connection = new MemoryPeerConnection(owner, this)
      this.connections.set(connection.id, connection)
      return connection
    }
  }

  pair(offerer: MemoryPeerConnection, answerer: MemoryPeerConnection): void {
    if (answerer.remote !== offerer) return
    setTimeout(() => {
      if (offerer.connectionState === 'closed' || answerer.connectionState === 'closed') return
      // An unreachable pair never connects: negotiation times out on both ends
      if (this.#blocked.has(Network.#key(offerer.owner, answerer.owner))) return
      for (const [id, channel] of offerer.channels) {
        const remote = answerer.channels.get(id)
        if (remote !== undefined) { channel.remote = remote; remote.remote = channel }
      }
      offerer.connect()
      answerer.connect()
    }, 0)
  }

  block(a: string, b: string, blocked = true): void {
    if (blocked) this.#blocked.add(Network.#key(a, b))
    else this.#blocked.delete(Network.#key(a, b))
  }

  cut(a: string, b: string): number {
    let cut = 0
    for (const connection of [...this.connections.values()]) {
      const remote = connection.remote
      if (remote === null || connection.connectionState !== 'connected') continue
      if (Network.#key(connection.owner, remote.owner) !== Network.#key(a, b) || connection.owner !== a) continue
      connection.fail()
      remote.fail()
      cut += 1
    }
    return cut
  }

  delay(owner: string, ms: number): void {
    if (ms > 0) this.delays.set(owner, ms)
    else this.delays.delete(owner)
  }

  links(): readonly string[] {
    const out = new Set<string>()
    for (const connection of this.connections.values()) {
      if (connection.connectionState === 'connected' && connection.remote !== null) out.add(Network.#key(connection.owner, connection.remote.owner))
    }
    return [...out].sort()
  }
}

/** A fresh in-memory network (see `MemoryRtcNetwork`). */
export function createMemoryRtcNetwork(): MemoryRtcNetwork {
  return new Network()
}
