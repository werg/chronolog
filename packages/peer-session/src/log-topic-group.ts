/**
 * Generalized live topic group and ordered reliable signal lane over a Chronolog session.
 *
 * A topic group binds a view or CLI attachment's lifecycle (`open` / `hide` / `close`) to:
 * 1. **Topic affinity (`session.interests`)**: fast direct exchange, mesh peering priority, and
 *    active prefetch while open; sparing background updates once hidden or closed.
 * 2. **Live signals (`session.signals`)**: multiplexed lanes (`send(lane, payload)` / `subscribe`)
 *    and presence viewer discovery (`viewers()`) while open.
 *
 * Works identically on direct `LogApplicationSession` instances (Node/CLI/Worker) and on remote
 * `RemoteLogApplication` handles (browser tabs talking to a Worker owner).
 */
import type { LogPresenceEntry } from './log-signals.js'

const MAX_LANES = 32
const MAX_QUEUE = 64

export interface TopicGroupSignalsSurface {
  readonly available?: boolean
  join?(topic: string): (() => void) | Promise<() => void>
  send(topic: string, payload: unknown): Promise<unknown>
  subscribe(options?: { readonly topics?: readonly string[]; readonly signal?: AbortSignal }): AsyncIterable<{
    readonly topic: string
    readonly payload: unknown
    readonly authorId: string
    readonly via?: string
  }>
}

export interface TopicGroupPresenceSurface {
  readonly available?: boolean
  entries?(): readonly LogPresenceEntry[]
  list?(): readonly LogPresenceEntry[]
}

export interface TopicGroupInterestsSurface {
  join(topic: string): (() => void) | Promise<() => void>
}

export interface TopicGroupSession {
  readonly signal?: AbortSignal
  readonly signals?: TopicGroupSignalsSurface
  readonly presence?: TopicGroupPresenceSurface
  readonly interests?: TopicGroupInterestsSurface
}

export interface TopicGroupSignalFrame {
  readonly topic: string
  readonly payload: unknown
  readonly authorId: string
  readonly via?: string
}

export interface TopicGroupSignals {
  readonly available: boolean
  send(lane: string, payload: unknown): Promise<number>
  subscribe(options?: { readonly topics?: readonly string[]; readonly signal?: AbortSignal }): AsyncIterable<TopicGroupSignalFrame>
}

export interface TopicGroup {
  readonly topic: string
  readonly signalTopic: string
  readonly signals: TopicGroupSignals
  open(): void
  hide(): void
  close(): void
  readonly isOpen: boolean
  viewers(): readonly LogPresenceEntry[]
}

export interface CreateTopicGroupOptions {
  /** Primary topic name (used for both affinity and signals unless `signalTopic` overrides). */
  readonly topic: string
  /** Optional separate signal topic (defaults to `topic`). */
  readonly signalTopic?: string
  /** Join `session.interests` for fast exchange while open (default `true`). */
  readonly interest?: boolean
  /** Require live signals to be available (throw `TOPIC_GROUP_SIGNALS_UNAVAILABLE` if absent; default `false`). */
  readonly requireSignals?: boolean
}

function presenceList(presence: TopicGroupPresenceSurface | undefined): readonly LogPresenceEntry[] {
  if (!presence || presence.available === false) return []
  if (typeof presence.entries === 'function') return presence.entries()
  if (typeof presence.list === 'function') return presence.list()
  return []
}

/** Devices currently online in `topic`'s presence group. */
export function topicPresenceViewers(entries: readonly LogPresenceEntry[], topic: string): LogPresenceEntry[] {
  return entries.filter(entry => entry.online && Array.isArray(entry.topics) && (entry.topics.includes(topic) || entry.topics.includes('*')))
}

/**
 * Join a topic's live interest & signal group on `session`.
 * `open()` joins topic affinity (for fast peer exchange) and live signals (when available);
 * `hide()` leaves both cleanly; `close()` ends the group permanently.
 */
export function createTopicGroup(session: TopicGroupSession, options: CreateTopicGroupOptions): TopicGroup {
  const topic = options.topic
  if (typeof topic !== 'string' || topic.length === 0) throw new TypeError('TOPIC_GROUP_TOPIC_REQUIRED')
  const signalTopic = options.signalTopic ?? topic
  const useInterest = options.interest !== false
  const source = session?.signals
  const hasSignals = Boolean(
    source && source.available !== false && typeof source.join === 'function' && typeof source.subscribe === 'function',
  )
  if (options.requireSignals === true && !hasSignals) {
    throw Object.assign(new Error('This session has no live signals for a topic group'), { code: 'TOPIC_GROUP_SIGNALS_UNAVAILABLE' })
  }

  let joined: AbortController | null = null
  let closed = false
  const waiters = new Set<() => void>()
  const wake = (): void => { for (const fn of [...waiters]) fn() }

  function attachLease(membership: AbortController, starter: () => (() => void) | Promise<() => void>): void {
    void Promise.resolve().then(starter).then(leave => {
      if (membership.signal.aborted) { leave?.(); return }
      membership.signal.addEventListener('abort', () => { leave?.() }, { once: true })
    }, () => undefined)
  }

  function open(): void {
    if (closed || joined !== null) return
    const membership = joined = new AbortController()
    if (useInterest && typeof session?.interests?.join === 'function') {
      attachLease(membership, () => session.interests!.join(topic))
    }
    if (hasSignals) {
      attachLease(membership, () => source!.join!(signalTopic))
    }
    wake()
  }

  function hide(): void {
    if (joined === null) return
    joined.abort()
    joined = null
    wake()
  }

  const lanesOf = (topics: readonly string[] | undefined): Set<string> => {
    const lanes = new Set(topics ?? [])
    if (lanes.size === 0 || lanes.size > MAX_LANES || [...lanes].some(lane => typeof lane !== 'string' || !lane || lane.length > 128)) {
      throw new TypeError(`A topic group subscription names 1-${MAX_LANES} lanes`)
    }
    return lanes
  }

  const signals: TopicGroupSignals = Object.freeze({
    available: hasSignals,
    async send(lane: string, payload: unknown): Promise<number> {
      if (!hasSignals || closed || joined === null || typeof lane !== 'string' || !lane) return 0
      await source!.send(signalTopic, { lane, payload })
      return 1
    },
    async *subscribe({ topics, signal }: { readonly topics?: readonly string[]; readonly signal?: AbortSignal } = {}): AsyncIterable<TopicGroupSignalFrame> {
      const lanes = lanesOf(topics)
      if (!hasSignals) return
      while (!closed && !signal?.aborted) {
        if (joined === null) {
          await new Promise<void>(resolve => {
            const done = (): void => { waiters.delete(done); signal?.removeEventListener('abort', done); resolve() }
            waiters.add(done)
            signal?.addEventListener('abort', done, { once: true })
          })
          continue
        }
        const local = new AbortController()
        const stop = AbortSignal.any([joined.signal, local.signal, ...(signal ? [signal] : [])])
        const queue: TopicGroupSignalFrame[] = []
        let next: (() => void) | null = null
        const wakeQueue = (): void => {
          const fn = next
          if (fn) {
            next = null
            fn()
          }
        }
        const pump = (async () => {
          try {
            for await (const frame of source!.subscribe({ topics: [signalTopic], signal: stop })) {
              const body = frame?.payload as { readonly lane?: unknown; readonly payload?: unknown } | null
              if (!body || typeof body !== 'object' || typeof body.lane !== 'string' || !lanes.has(body.lane)) continue
              if (queue.length >= MAX_QUEUE) queue.shift()
              queue.push(Object.freeze({ topic: body.lane, payload: body.payload, authorId: frame.authorId, ...(frame.via !== undefined ? { via: frame.via } : {}) }))
              wakeQueue()
            }
          } catch { /* The group ended with the session or the membership */ }
          wakeQueue()
        })()
        stop.addEventListener('abort', wakeQueue, { once: true })
        try {
          while (!stop.aborted) {
            if (queue.length > 0) { yield queue.shift()!; continue }
            await new Promise<void>(resolve => { next = resolve })
            next = null
          }
        } finally {
          stop.removeEventListener('abort', wakeQueue)
          local.abort()
        }
        await pump
      }
    },
  })

  function close(): void {
    if (closed) return
    hide()
    closed = true
    session?.signal?.removeEventListener?.('abort', close)
    wake()
  }

  if (session?.signal?.aborted) close()
  else session?.signal?.addEventListener?.('abort', close, { once: true })

  return Object.freeze({
    topic,
    signalTopic,
    signals,
    open,
    hide,
    close,
    get isOpen() { return joined !== null },
    viewers: () => topicPresenceViewers(presenceList(session?.presence), signalTopic),
  })
}

export interface OrderedSignalLaneOptions {
  readonly onMessage: (authorId: string, payload: unknown) => void
  readonly signal?: AbortSignal
  readonly flushMs?: number
  readonly resendMs?: number
  readonly maxPending?: number
  readonly maxBatch?: number
  readonly now?: () => number
}

export interface OrderedSignalLane {
  send(payload: unknown): void
  forget(authorId: string): void
  readonly done: Promise<void>
  close(): void
}

/**
 * An ordered, reliable lane over a topic group's disposable signals, for protocols that must not
 * miss a step. Batches outgoing packets into at most one frame every `flushMs`, resends unacked
 * packets with bounded exponential backoff, and delivers each sender's stream once and in order.
 */
export function createOrderedSignalLane(
  signals: Pick<TopicGroupSignals, 'send' | 'subscribe'>,
  lane: string,
  options: OrderedSignalLaneOptions,
): OrderedSignalLane {
  if (typeof signals?.send !== 'function' || typeof signals.subscribe !== 'function') {
    throw new TypeError('An ordered lane needs group signals')
  }
  const { onMessage, signal, flushMs = 50, resendMs = 300, maxPending = 512, maxBatch = 64, now = () => Date.now() } = options
  if (typeof onMessage !== 'function') throw new TypeError('An ordered lane needs onMessage')
  const stream = crypto.randomUUID().replaceAll('-', '').slice(0, 16)
  const stop = new AbortController()
  const lifetime = signal ? AbortSignal.any([stop.signal, signal]) : stop.signal
  let out = 0
  let ackDue = false
  let timer: ReturnType<typeof setTimeout> | null = null
  const pending = new Map<number, { payload: unknown; at: number | null; tries: number }>()
  const received = new Map<string, { author: string; stream: string; next: number; buffer: Map<number, unknown> }>()
  const ackedBy = new Map<string, { author: string; n: number }>()
  const acks = (): Record<string, number> => Object.fromEntries([...received.values()].map(state => [state.stream, state.next - 1]))

  let soon = false
  function schedule(): void {
    if (lifetime.aborted) return
    const waiting = ackDue || [...pending.values()].some(item => item.at === null)
    if (timer !== null && (soon || !waiting)) return
    if (!waiting && pending.size === 0) return
    if (timer !== null) clearTimeout(timer)
    soon = waiting
    timer = setTimeout(flush, waiting ? flushMs : resendMs)
    ;(timer as { unref?: () => void }).unref?.()
  }

  function flush(): void {
    timer = null
    if (lifetime.aborted) return
    const holders = [...ackedBy.values()]
    if (holders.length > 0) {
      const floor = Math.min(...holders.map(holder => holder.n))
      for (const n of pending.keys()) if (n <= floor) pending.delete(n)
    }
    const at = now()
    const batch: [number, unknown][] = []
    for (const [n, item] of pending) {
      if (batch.length >= maxBatch) break
      const fresh = item.at === null
      if (!fresh && (holders.length === 0 || at - item.at! < resendMs * 2 ** Math.min(item.tries - 1, 3))) continue
      item.at = at
      item.tries += 1
      batch.push([n, item.payload])
    }
    if (batch.length > 0 || ackDue) {
      const first = pending.keys().next().value
      const body = { s: stream, a: acks(), ...(batch.length > 0 ? { f: first, p: batch } : {}) }
      void signals.send(lane, body).catch(() => { /* Resent on a later round */ })
    }
    ackDue = false
    schedule()
  }

  lifetime.addEventListener('abort', () => {
    if (timer !== null) clearTimeout(timer)
    timer = null
  }, { once: true })

  const deliver = (state: { author: string; next: number; buffer: Map<number, unknown> }, n: number, payload: unknown): void => {
    if (n < state.next || state.buffer.has(n) || state.buffer.size >= maxPending) return
    state.buffer.set(n, payload)
    while (state.buffer.has(state.next)) {
      const item = state.buffer.get(state.next)
      state.buffer.delete(state.next)
      state.next += 1
      try { onMessage(state.author, item) } catch { /* A handler's failure is its own */ }
    }
  }

  const receive = (frame: TopicGroupSignalFrame): void => {
    const body = frame.payload as { s?: unknown; a?: Record<string, unknown>; f?: unknown; p?: unknown } | null
    const authorId = frame.authorId
    if (!body || typeof body !== 'object' || typeof body.s !== 'string' || body.s === stream || typeof authorId !== 'string') return
    const key = `${authorId}/${body.s}`
    const ack = body.a && typeof body.a === 'object' ? body.a[stream] : undefined
    ackedBy.set(key, { author: authorId, n: Math.max(Number.isSafeInteger(ack) ? (ack as number) : 0, ackedBy.get(key)?.n ?? 0) })
    const packets = Array.isArray(body.p)
      ? body.p.filter((item): item is [number, unknown] => Array.isArray(item) && Number.isSafeInteger(item[0]) && (item[0] as number) >= 1)
      : []
    if (packets.length === 0) return
    let state = received.get(key)
    if (state === undefined) {
      const lowest = Math.min(...packets.map(item => item[0]))
      const first = Number.isSafeInteger(body.f) && (body.f as number) >= 1 && (body.f as number) <= lowest ? (body.f as number) : lowest
      received.set(key, state = { author: authorId, stream: body.s, next: first, buffer: new Map() })
    }
    for (const [n, payload] of packets) deliver(state, n, payload)
    ackDue = true
    schedule()
  }

  const done = (async () => {
    try {
      for await (const frame of signals.subscribe({ topics: [lane], signal: lifetime })) receive(frame)
    } catch { /* The lane ended with its group */ }
  })()

  return Object.freeze({
    send(payload: unknown): void {
      if (lifetime.aborted) return
      pending.set(++out, { payload, at: null, tries: 0 })
      while (pending.size > maxPending) pending.delete(pending.keys().next().value!)
      schedule()
    },
    forget(authorId: string): void {
      for (const [key, holder] of ackedBy) if (holder.author === authorId) ackedBy.delete(key)
      for (const [key, state] of received) if (state.author === authorId) received.delete(key)
    },
    done,
    close(): void { stop.abort() },
  })
}
