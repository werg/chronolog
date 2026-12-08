import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { LogApplicationSession, LogSignalSendOptions, SnapshotHandle } from './log-application.js'

export type PersistenceTier = 'persistent' | 'ephemeral-shared' | 'ephemeral-local'

export type FramedChannelKind = 'pty' | 'pipe' | 'preview' | 'tool-stream'

export interface ChannelFrame {
  readonly channelId: string
  readonly streamId: string
  readonly seq: number
  readonly supersedesStream?: string | undefined
  /** Immutable captured revision stateRoot that this ephemeral frame is anchored to. */
  readonly anchorStateRoot: string
  readonly kind: FramedChannelKind
  readonly encoding: 'utf8' | 'hex' | 'json'
  readonly data: string | JsonValue
  readonly authorId: string
  readonly sentAtMs: number
}

export interface OpenChannelOptions {
  readonly channelId: string
  readonly kind?: FramedChannelKind
  readonly tier: PersistenceTier
  /** Captured immutable SnapshotHandle anchoring ephemeral frames (`view.revision.stateRoot`). */
  readonly anchor?: SnapshotHandle
  readonly supersedesStream?: string
  /** Optional target device key hex for point-to-point ephemeral-shared channels. */
  readonly to?: string | null
  /** Maximum buffered frames retained in memory for late local listeners (default: 256). */
  readonly maxBufferedFrames?: number
  /** Deliver locally sent `ephemeral-shared` frames to local listeners as well (default: true). */
  readonly echoLocal?: boolean
}

export interface FramedChannel {
  readonly channelId: string
  readonly streamId: string
  readonly kind: FramedChannelKind
  readonly tier: PersistenceTier
  readonly anchorStateRoot: string
  /** Send a text, binary, or JSON frame according to this channel's persistence tier. */
  send(data: string | Uint8Array | JsonValue, options?: { readonly topic?: string; readonly signalOptions?: LogSignalSendOptions }): Promise<ChannelFrame>
  /** Subscribe to incoming frames on this channel (replays buffered frames if `replayBuffer: true`). */
  onFrame(listener: (frame: ChannelFrame) => void, options?: { readonly replayBuffer?: boolean }): () => void
  /** Explicit promotion of an ephemeral preview/stream artifact onto the durable log. */
  promote(topic: string, input: unknown): Promise<{ readonly factId: string }>
  /** Buffered frames currently retained on this channel. */
  buffered(): readonly ChannelFrame[]
  close(): void
}

export interface LiveRuntimeOptions {
  /** Signal topic prefix for `ephemeral-shared` channels (default: `'live/'`). */
  readonly signalPrefix?: string
}

export interface LiveRuntime {
  readonly session: LogApplicationSession
  openChannel(options: OpenChannelOptions): FramedChannel
  close(): void
}

function isChannelFrame(value: unknown): value is ChannelFrame {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const rec = value as Record<string, unknown>
  return typeof rec.channelId === 'string' &&
    typeof rec.streamId === 'string' &&
    typeof rec.seq === 'number' &&
    typeof rec.anchorStateRoot === 'string'
}

/**
 * Create a live-execution runtime over a `LogApplicationSession` unifying:
 * - `'persistent'` (durable on-log mutations via `session.submit`)
 * - `'ephemeral-shared'` (anchored `SignalStream` frames via `session.signals`, never stored in log history)
 * - `'ephemeral-local'` (zero-network local reactive channels for cursors, preview state, local PTYs)
 */
export function createLiveRuntime(session: LogApplicationSession, options: LiveRuntimeOptions = {}): LiveRuntime {
  const signalPrefix = options.signalPrefix ?? 'live/'
  const openChannels = new Set<() => void>()
  let streamCounter = 0

  const openChannel = (spec: OpenChannelOptions): FramedChannel => {
    const kind: FramedChannelKind = spec.kind ?? 'preview'
    const tier = spec.tier
    const maxBuffer = Math.max(1, spec.maxBufferedFrames ?? 256)
    const echoLocal = spec.echoLocal ?? true
    const anchorStateRoot = spec.anchor?.revision.stateRoot ?? session.session.computeStateRoot()
    const streamId = bytesToHex(sha256Sync(utf8(`${session.logId}:${session.publicKeyHex}:${spec.channelId}:${++streamCounter}`))).slice(0, 24)
    const signalTopic = `${signalPrefix}${spec.channelId}`

    const listeners = new Set<(frame: ChannelFrame) => void>()
    const buffer: ChannelFrame[] = []
    let seq = 0
    let closed = false
    const ac = new AbortController()

    const pushLocal = (frame: ChannelFrame): void => {
      if (closed) return
      buffer.push(frame)
      if (buffer.length > maxBuffer) buffer.splice(0, buffer.length - maxBuffer)
      for (const fn of listeners) fn(frame)
    }

    if (tier === 'ephemeral-shared') {
      void (async () => {
        try {
          for await (const sig of session.signals.subscribe({ topics: [signalTopic], signal: ac.signal })) {
            if (closed) break
            if (isChannelFrame(sig.payload) && sig.payload.channelId === spec.channelId) {
              pushLocal(sig.payload)
            }
          }
        } catch {
          // Subscription closed or aborted
        }
      })()
    }

    const close = (): void => {
      if (closed) return
      closed = true
      ac.abort()
      listeners.clear()
      openChannels.delete(close)
    }
    openChannels.add(close)
    session.signal.addEventListener('abort', close, { once: true })

    return {
      channelId: spec.channelId,
      streamId,
      kind,
      tier,
      anchorStateRoot,
      async send(data, sendOpts = {}) {
        if (closed) throw new Error('LIVE_CHANNEL_CLOSED')
        const encoding: ChannelFrame['encoding'] = data instanceof Uint8Array
          ? 'hex'
          : typeof data === 'string'
            ? 'utf8'
            : 'json'
        const encodedData: string | JsonValue = data instanceof Uint8Array ? bytesToHex(data) : data
        const frame: ChannelFrame = {
          channelId: spec.channelId,
          streamId,
          seq: ++seq,
          ...(spec.supersedesStream !== undefined ? { supersedesStream: spec.supersedesStream } : {}),
          anchorStateRoot,
          kind,
          encoding,
          data: encodedData,
          authorId: session.publicKeyHex,
          sentAtMs: Date.now(),
        }

        if (tier === 'ephemeral-local') {
          pushLocal(frame)
          return frame
        }
        if (tier === 'ephemeral-shared') {
          await session.signals.send(signalTopic, frame, {
            ...(spec.to !== undefined ? { to: spec.to } : {}),
            ...sendOpts.signalOptions,
          })
          if (echoLocal) pushLocal(frame)
          return frame
        }
        // tier === 'persistent'
        const targetTopic = sendOpts.topic ?? spec.channelId
        await session.submit({ updates: [{ topic: targetTopic, input: frame }] })
        pushLocal(frame)
        return frame
      },
      onFrame(listener, opts = {}) {
        if (opts.replayBuffer === true) {
          for (const frame of buffer) listener(frame)
        }
        listeners.add(listener)
        return () => { listeners.delete(listener) }
      },
      async promote(topic, input) {
        if (closed) throw new Error('LIVE_CHANNEL_CLOSED')
        const submitted = await session.submit({ updates: [{ topic, input }] })
        return { factId: submitted.id }
      },
      buffered() {
        return buffer.slice()
      },
      close,
    }
  }

  return {
    session,
    openChannel,
    close() {
      for (const closeFn of [...openChannels]) closeFn()
      openChannels.clear()
    },
  }
}

// ---------------------------------------------------------------------------
// Multiplexed Durable Wake Scheduler (one host timer across many logs/procs)
// ---------------------------------------------------------------------------

export interface ScheduledWake {
  readonly id: string
  readonly logId: string
  readonly topic: string
  readonly wakeAtMs: number
  readonly onWake: (nowMs: number) => void | Promise<void>
}

export interface MultiplexedWakeScheduler {
  schedule(entry: ScheduledWake): () => void
  cancel(id: string): boolean
  /** Deterministically fire all wakes with `wakeAtMs <= nowMs` in `(wakeAtMs, id)` order. */
  tick(nowMs?: number): Promise<number>
  start(): void
  stop(): void
  readonly pendingCount: number
}

/**
 * Single multiplexed timer across arbitrarily many logs and suspended process continuations.
 * Never leaks timers when idle: the underlying `setTimeout` is armed ONLY when entries exist
 * and is cleared immediately when the last entry fires or is cancelled.
 */
export function createWakeScheduler(options: { readonly now?: () => number } = {}): MultiplexedWakeScheduler {
  const now = options.now ?? Date.now
  const entries = new Map<string, ScheduledWake>()
  let timer: ReturnType<typeof setTimeout> | null = null
  let running = false

  const clearArm = (): void => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const rearm = (): void => {
    clearArm()
    if (!running || entries.size === 0) return
    let earliest = Infinity
    for (const e of entries.values()) {
      if (e.wakeAtMs < earliest) earliest = e.wakeAtMs
    }
    const delayMs = Math.max(0, earliest - now())
    timer = setTimeout(() => {
      timer = null
      void tick(now())
    }, delayMs)
  }

  const tick = async (currentMs: number = now()): Promise<number> => {
    const due = [...entries.values()]
      .filter(e => e.wakeAtMs <= currentMs)
      .sort((a, b) => (a.wakeAtMs - b.wakeAtMs) || a.id.localeCompare(b.id))
    for (const e of due) entries.delete(e.id)
    for (const e of due) {
      await e.onWake(currentMs)
    }
    rearm()
    return due.length
  }

  return {
    schedule(entry) {
      entries.set(entry.id, entry)
      rearm()
      return () => {
        entries.delete(entry.id)
        rearm()
      }
    },
    cancel(id) {
      const removed = entries.delete(id)
      if (removed) rearm()
      return removed
    },
    tick,
    start() {
      running = true
      rearm()
    },
    stop() {
      running = false
      clearArm()
    },
    get pendingCount() {
      return entries.size
    },
  }
}
